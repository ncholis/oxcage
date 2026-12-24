//! OpenAI-compatible proxy: redact, route with fallback, stream, rehydrate, account.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use oxcage_core::Vault;
use oxcage_core::budget::cost_usd;
use oxcage_core::config::{Config, ProviderConfig};
use serde_json::{Value, json};

use crate::resilience::backoff;
use crate::{AppState, error_response, next_request_id};

#[derive(Clone, Copy, PartialEq)]
enum Endpoint {
    Chat,
    Responses,
    Embeddings,
    Messages,
}

pub async fn chat_completions(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy(st, headers, body, Endpoint::Chat).await
}

pub async fn responses(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy(st, headers, body, Endpoint::Responses).await
}

/// Anthropic-native `/v1/messages`, served only by providers of kind `anthropic`.
pub async fn messages(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy(st, headers, body, Endpoint::Messages).await
}

pub async fn embeddings(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy(st, headers, body, Endpoint::Embeddings).await
}

/// Providers to try, in order, each with the model name to send.
fn candidates<'a>(cfg: &'a Config, model: &str, ep: Endpoint) -> Vec<(&'a ProviderConfig, String)> {
    let providers = &cfg.providers;
    let order: Vec<&ProviderConfig> = if cfg.routing.fallback.is_empty() {
        providers.iter().collect()
    } else {
        cfg.routing
            .fallback
            .iter()
            .filter_map(|n| providers.iter().find(|p| &p.name == n))
            .collect()
    };
    let usable = |p: &ProviderConfig| match ep {
        Endpoint::Chat => true,
        Endpoint::Responses => p.supports_responses(),
        Endpoint::Embeddings => p.supports_embeddings(),
        Endpoint::Messages => p.supports_messages(),
    };

    let mut out = Vec::new();
    // "provider/model" pins the first attempt to one provider.
    if let Some((name, m)) = model.split_once('/')
        && let Some(p) = providers.iter().find(|p| p.name == name)
        && usable(p)
    {
        out.push((p, m.to_string()));
    } else {
        out.extend(
            order
                .iter()
                .filter(|p| p.serves(model) && usable(p))
                .map(|p| (*p, model.to_string())),
        );
    }
    for m in cfg.routing.model_fallbacks.get(model).into_iter().flatten() {
        out.extend(
            order
                .iter()
                .filter(|p| p.serves(m) && usable(p))
                .map(|p| (*p, m.clone())),
        );
    }
    out
}

async fn proxy(st: Arc<AppState>, headers: HeaderMap, body: Bytes, ep: Endpoint) -> Response {
    let started = Instant::now();
    let request_id = next_request_id();
    let key = match st.authorize(&headers) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let live = st.live();
    if let Err(wait) = st.limiter.check(&key, st.budget.limit(&key).max_rpm) {
        st.metrics.add("oxcage_rate_limited_total", &[], 1.0);
        st.audit.log(
            "rate_limited",
            json!({"request_id": request_id, "budget_key": key}),
        );
        let mut resp = error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            &format!(
                "rate limit for '{key}' reached; retry in {}s",
                wait.as_secs() + 1
            ),
        );
        if let Ok(v) = HeaderValue::from_str(&(wait.as_secs() + 1).to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }
    if let Err(e) = st.budget.check(&key) {
        st.metrics.add("oxcage_budget_denied_total", &[], 1.0);
        st.audit.log(
            "budget_denied",
            json!({"request_id": request_id, "budget_key": key}),
        );
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "budget_exceeded",
            &e.to_string(),
        );
    }
    let mut req: Value = match serde_json::from_slice(&body) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "body must be a JSON object",
            );
        }
    };
    let Some(model) = req["model"].as_str().map(str::to_owned) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "missing 'model'",
        );
    };
    let stream = req["stream"].as_bool() == Some(true);
    let mut vault = Vault::default();
    if live.cfg.redaction.enabled {
        live.redactor.redact_json(&mut req, &mut vault);
        for (detector, n) in vault.counts() {
            st.metrics.add(
                "oxcage_redactions_total",
                &[("detector", detector)],
                *n as f64,
            );
        }
    }
    if stream && ep == Endpoint::Chat {
        req["stream_options"]["include_usage"] = Value::Bool(true);
    }

    // Only deterministic requests are cached: non-streaming with an explicit temperature of 0.
    let cache = &live.cfg.cache;
    let cache_key = (cache.enabled && !stream && req["temperature"].as_f64() == Some(0.0))
        .then(|| oxcage_core::audit::sha256_hex(format!("{key}\n{}", req).as_bytes()));
    if let Some(ck) = &cache_key
        && let Some(cached) = st.cache.get(ck, Duration::from_secs(cache.ttl_secs))
    {
        let done = Completion {
            st: st.clone(),
            request_id,
            key,
            provider: "cache".into(),
            model,
            prices: (0.0, 0.0),
            status: 200,
            fallback_from: Vec::new(),
            redactions: serde_json::to_value(vault.counts()).unwrap_or_default(),
            started,
            rehydrate_enabled: live.cfg.redaction.rehydrate_responses,
            cache_key: None,
        };
        let mut body = cached;
        if done.rehydrate_enabled
            && !vault.is_empty()
            && let Ok(mut v) = serde_json::from_slice::<Value>(&body)
        {
            vault.rehydrate_json(&mut v);
            body = Bytes::from(v.to_string());
        }
        done.finish(None, false);
        let mut out = Response::new(Body::from(body));
        out.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        out.headers_mut()
            .insert("x-oxcage-cache", HeaderValue::from_static("hit"));
        return out;
    }

    let routes = candidates(&live.cfg, &model, ep);
    if routes.is_empty() {
        return error_response(
            StatusCode::NOT_FOUND,
            "model_not_found",
            &format!("no configured provider serves '{model}'"),
        );
    }
    let path = match ep {
        Endpoint::Chat => "chat/completions",
        Endpoint::Responses => "responses",
        Endpoint::Embeddings => "embeddings",
        Endpoint::Messages => "messages",
    };
    let timeout = Duration::from_secs(live.cfg.gateway.request_timeout_secs.max(1));
    let routing = &live.cfg.routing;
    let cooldown = Duration::from_secs(routing.breaker_cooldown_secs);
    let mut failed: Vec<String> = Vec::new();
    let mut last: Option<(StatusCode, Bytes)> = None;
    // Providers with an open circuit are skipped, unless that would leave none.
    let skip_open = routes.iter().any(|(p, _)| !st.breaker.is_open(&p.name));

    for (provider, upstream_model) in routes {
        if skip_open && st.breaker.is_open(&provider.name) {
            failed.push(provider.name.clone());
            continue;
        }
        req["model"] = Value::String(upstream_model.clone());
        let url = format!("{}/{path}", provider.base_url().trim_end_matches('/'));
        let mut attempt = 0;
        let sent = loop {
            let mut rb = st.http.post(&url).json(&req).timeout(timeout);
            if let Some(k) = provider.api_key() {
                rb = if ep == Endpoint::Messages {
                    let version = headers
                        .get("anthropic-version")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("2023-06-01");
                    rb.header("x-api-key", k)
                        .header("anthropic-version", version)
                } else {
                    rb.bearer_auth(k)
                };
            }
            let r = rb.send().await;
            let bad = match &r {
                Ok(resp) => {
                    resp.status() == StatusCode::TOO_MANY_REQUESTS
                        || resp.status().is_server_error()
                }
                Err(_) => true,
            };
            if !bad {
                st.breaker.success(&provider.name);
                break r;
            }
            st.metrics.add(
                "oxcage_upstream_failures_total",
                &[("provider", &provider.name)],
                1.0,
            );
            st.breaker
                .failure(&provider.name, routing.breaker_failures, cooldown);
            // A 429 falls through to the next provider at once; retrying it here rarely helps.
            let transient = match &r {
                Ok(resp) => resp.status().is_server_error(),
                Err(_) => true,
            };
            if !transient || attempt >= routing.retries {
                break r;
            }
            tokio::time::sleep(backoff(routing.retry_backoff_ms, attempt)).await;
            attempt += 1;
        };
        match sent {
            Ok(resp)
                if resp.status() == StatusCode::TOO_MANY_REQUESTS
                    || resp.status().is_server_error() =>
            {
                tracing::warn!(provider = %provider.name, status = %resp.status(), "upstream failed, falling back");
                failed.push(provider.name.clone());
                let status = resp.status();
                last = Some((status, resp.bytes().await.unwrap_or_default()));
            }
            Ok(resp) => {
                let done = Completion {
                    st: st.clone(),
                    request_id,
                    key,
                    provider: provider.name.clone(),
                    model: upstream_model,
                    prices: (provider.input_usd_per_mtok, provider.output_usd_per_mtok),
                    status: resp.status().as_u16(),
                    fallback_from: failed,
                    redactions: serde_json::to_value(vault.counts()).unwrap_or_default(),
                    started,
                    rehydrate_enabled: live.cfg.redaction.rehydrate_responses,
                    cache_key: cache_key.clone(),
                };
                return relay(resp, vault, done).await;
            }
            Err(e) => {
                tracing::warn!(provider = %provider.name, error = %e, "upstream unreachable, falling back");
                failed.push(provider.name.clone());
            }
        }
    }

    st.metrics.add(
        "oxcage_llm_requests_total",
        &[("provider", "none"), ("status", "all_providers_failed")],
        1.0,
    );
    st.audit.log(
        "llm_request",
        json!({
            "request_id": request_id, "budget_key": key, "model": model,
            "status": "all_providers_failed", "fallback_from": failed,
            "redactions": vault.counts(), "latency_ms": started.elapsed().as_millis() as u64,
        }),
    );
    match last {
        Some((status, body)) => Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response()),
        None => error_response(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            &format!("all providers failed: {}", failed.join(", ")),
        ),
    }
}

/// Accounting and audit for one successful upstream call. Runs exactly once:
/// directly for buffered bodies, from the stream tap's `Drop` for SSE.
struct Completion {
    st: Arc<AppState>,
    request_id: String,
    key: String,
    provider: String,
    model: String,
    prices: (f64, f64),
    status: u16,
    fallback_from: Vec<String>,
    redactions: Value,
    started: Instant,
    rehydrate_enabled: bool,
    /// Where to store a successful buffered response, when caching applies.
    cache_key: Option<String>,
}

impl Completion {
    fn finish(self, usage: Option<(u64, u64)>, streamed: bool) {
        let (input, output) = usage.unwrap_or_default();
        let usd = cost_usd(input, output, self.prices.0, self.prices.1);
        self.st.budget.record(&self.key, input + output, usd);
        let m = &self.st.metrics;
        let status = self.status.to_string();
        let by_provider = [("provider", self.provider.as_str())];
        m.add(
            "oxcage_llm_requests_total",
            &[("provider", &self.provider), ("status", &status)],
            1.0,
        );
        m.add(
            "oxcage_llm_request_duration_seconds_sum",
            &by_provider,
            self.started.elapsed().as_secs_f64(),
        );
        m.add(
            "oxcage_llm_request_duration_seconds_count",
            &by_provider,
            1.0,
        );
        for (dir, n) in [("input", input), ("output", output)] {
            m.add(
                "oxcage_llm_tokens_total",
                &[("budget_key", &self.key), ("direction", dir)],
                n as f64,
            );
        }
        m.add(
            "oxcage_llm_cost_usd_total",
            &[("budget_key", &self.key)],
            usd,
        );
        self.st.audit.log(
            "llm_request",
            json!({
                "request_id": self.request_id, "budget_key": self.key,
                "provider": self.provider, "model": self.model, "status": self.status,
                "stream": streamed, "input_tokens": input, "output_tokens": output,
                "cost_usd": usd, "fallback_from": self.fallback_from,
                "redactions": self.redactions,
                "latency_ms": self.started.elapsed().as_millis() as u64,
            }),
        );
    }
}

/// Token usage from a chat-completions, responses or stream event body.
fn usage_of(v: &Value) -> Option<(u64, u64)> {
    let u = v
        .get("usage")
        .filter(|u| u.is_object())
        .or_else(|| v.get("response")?.get("usage"))
        .or_else(|| v.get("message")?.get("usage"))?;
    let field = |a: &str, b: &str| u[a].as_u64().or(u[b].as_u64()).unwrap_or(0);
    Some((
        field("prompt_tokens", "input_tokens"),
        field("completion_tokens", "output_tokens"),
    ))
}

async fn relay(resp: reqwest::Response, vault: Vault, done: Completion) -> Response {
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .cloned()
        .unwrap_or(HeaderValue::from_static("application/json"));
    let provider = HeaderValue::from_str(&done.provider).ok();
    let request_id = HeaderValue::from_str(&done.request_id).ok();
    let rehydrate = done.rehydrate_enabled && !vault.is_empty();
    let is_sse = content_type
        .to_str()
        .is_ok_and(|c| c.starts_with("text/event-stream"));

    let body = if is_sse {
        Body::from_stream(sse_tap(
            resp.bytes_stream(),
            SseTap {
                done: Some(done),
                vault,
                rehydrate,
                buf: Vec::new(),
                pending: HashMap::new(),
                last_delta: HashMap::new(),
                usage: None,
            },
        ))
    } else {
        let bytes = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return error_response(StatusCode::BAD_GATEWAY, "upstream_error", &e.to_string());
            }
        };
        if let Some(ck) = &done.cache_key
            && status.is_success()
        {
            let c = &done.st.live().cfg.cache;
            done.st.cache.put(
                ck.clone(),
                bytes.clone(),
                Duration::from_secs(c.ttl_secs),
                c.max_entries,
            );
        }
        let parsed: Option<Value> = serde_json::from_slice(&bytes).ok();
        done.finish(parsed.as_ref().and_then(usage_of), false);
        match parsed {
            Some(mut v) if rehydrate => {
                vault.rehydrate_json(&mut v);
                Body::from(v.to_string())
            }
            _ => Body::from(bytes),
        }
    };

    let mut out = Response::new(body);
    *out.status_mut() = status;
    let h = out.headers_mut();
    h.insert(header::CONTENT_TYPE, content_type);
    if let Some(p) = provider {
        h.insert("x-oxcage-provider", p);
    }
    if let Some(r) = request_id {
        h.insert("x-oxcage-request-id", r);
    }
    out
}

/// Watches an SSE stream for usage and, when the request had redactions,
/// rewrites events to restore original values. Without redactions every
/// upstream chunk is forwarded as the same `Bytes` buffer.
struct SseTap {
    done: Option<Completion>,
    vault: Vault,
    rehydrate: bool,
    buf: Vec<u8>,
    /// Text held back per stream channel because it may end in a partial placeholder.
    pending: HashMap<String, String>,
    /// Last typed delta event of a channel with held-back text, and where its text lives.
    last_delta: HashMap<String, (Value, &'static str)>,
    usage: Option<(u64, u64)>,
}

impl Drop for SseTap {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            done.finish(self.usage, true);
        }
    }
}

fn event_end(buf: &[u8]) -> Option<usize> {
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2);
    let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Start of a trailing fragment that could grow into `[[OXC_..]]`.
fn holdback_start(s: &str) -> usize {
    if let Some(i) = s.rfind("[[") {
        let tail = &s[i..];
        let partial = match tail.strip_prefix("[[OXC_") {
            Some(name) => name
                .strip_suffix(']')
                .unwrap_or(name)
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
            None => "[[OXC_".starts_with(tail),
        };
        if partial {
            return i;
        }
    }
    if s.ends_with('[') {
        s.len() - 1
    } else {
        s.len()
    }
}

impl SseTap {
    fn feed(&mut self, chunk: Bytes) -> Bytes {
        self.buf.extend_from_slice(&chunk);
        let mut out = Vec::new();
        while let Some(end) = event_end(&self.buf) {
            let event: Vec<u8> = self.buf.drain(..end).collect();
            let rewritten = self.event(&event);
            if self.rehydrate {
                out.extend_from_slice(&rewritten);
            }
        }
        if self.rehydrate {
            Bytes::from(out)
        } else {
            chunk
        }
    }

    /// Bytes left after the upstream ended without a final blank line.
    fn finish(&mut self) -> Bytes {
        let rest = std::mem::take(&mut self.buf);
        if self.rehydrate && !rest.is_empty() {
            Bytes::from(self.event(&rest))
        } else {
            Bytes::new()
        }
    }

    fn event(&mut self, event: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(event);
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            let body = line.trim_end_matches(['\r', '\n']);
            let data = body.strip_prefix("data:").map(str::trim_start);
            if let Some(mut v) = data.and_then(|d| serde_json::from_str::<Value>(d).ok()) {
                if let Some(u) = usage_of(&v) {
                    // Anthropic reports input tokens in message_start and output in message_delta.
                    self.usage = Some(self.usage.map_or(u, |(i, o)| (u.0.max(i), u.1.max(o))));
                }
                if self.rehydrate {
                    self.hold_back_chat(&mut v);
                    if let Some(mut held) = self.hold_back_typed(&mut v) {
                        self.vault.rehydrate_json(&mut held);
                        let ty = held["type"].as_str().unwrap_or_default();
                        out.insert_str(0, &format!("event: {ty}\ndata: {held}\n\n"));
                    }
                    self.vault.rehydrate_json(&mut v);
                    out.push_str("data: ");
                    out.push_str(&v.to_string());
                    out.push_str(&line[body.len()..]);
                    continue;
                }
            }
            if self.rehydrate {
                out.push_str(&self.vault.rehydrate(line));
            }
        }
        out.into_bytes()
    }

    /// Appends `text` to what channel `key` held back and leaves in `text` the part that
    /// is safe to send now: everything when `last`, else up to a possible partial placeholder.
    fn hold(&mut self, key: &str, text: &mut String, last: bool) {
        let held = self.pending.entry(key.to_owned()).or_default();
        held.push_str(text);
        let cut = if last {
            held.len()
        } else {
            holdback_start(held)
        };
        *text = held.drain(..cut).collect();
    }

    fn take_held(&mut self, key: &str) -> Option<String> {
        self.pending.remove(key).filter(|s| !s.is_empty())
    }

    /// Chat-completions deltas split placeholders across events; keep a possible partial
    /// placeholder until the next delta, or the finishing chunk, completes it.
    fn hold_back_chat(&mut self, v: &mut Value) {
        let Some(choices) = v.get_mut("choices").and_then(Value::as_array_mut) else {
            return;
        };
        for c in choices {
            let idx = c["index"].as_u64().unwrap_or(0);
            let finished = !c["finish_reason"].is_null();
            if finished && !c["delta"].is_object() {
                c["delta"] = json!({});
            }
            let Some(delta) = c.get_mut("delta").and_then(Value::as_object_mut) else {
                continue;
            };
            for field in ["content", "reasoning_content", "refusal"] {
                let key = format!("{idx}/{field}");
                if let Some(Value::String(s)) = delta.get_mut(field) {
                    self.hold(&key, s, finished);
                } else if finished && let Some(rest) = self.take_held(&key) {
                    delta.insert(field.into(), Value::String(rest));
                }
            }
            let tool_prefix = format!("{idx}/tool/");
            let calls = delta.get_mut("tool_calls").and_then(Value::as_array_mut);
            for t in calls.into_iter().flatten() {
                let key = format!("{tool_prefix}{}", t["index"].as_u64().unwrap_or(0));
                if let Some(Value::String(s)) = t.pointer_mut("/function/arguments") {
                    self.hold(&key, s, finished);
                }
            }
            if finished {
                let mut rest = Vec::new();
                self.pending.retain(|k, text| {
                    let Some(i) = k.strip_prefix(&tool_prefix) else {
                        return true;
                    };
                    if !text.is_empty() {
                        let i: u64 = i.parse().unwrap_or(0);
                        rest.push(json!({"index": i, "function": {"arguments": text}}));
                    }
                    false
                });
                if !rest.is_empty() {
                    let calls = delta.entry("tool_calls").or_insert_with(|| json!([]));
                    if let Some(calls) = calls.as_array_mut() {
                        calls.extend(rest);
                    }
                }
            }
        }
    }

    /// The same for typed events: Anthropic `content_block_*` and OpenAI `response.*`. The
    /// event that closes a block has no text field, so text still held back is returned as
    /// one more delta event to send before it.
    fn hold_back_typed(&mut self, v: &mut Value) -> Option<Value> {
        let ty = v["type"].as_str()?.to_owned();
        let block = format!("block/{}", v["index"]);
        let part = |name: &str, v: &Value| {
            format!(
                "{name}/{}/{}/{}",
                v["output_index"], v["content_index"], v["summary_index"]
            )
        };
        let (key, field) = if ty == "content_block_delta" {
            let field = match v["delta"]["type"].as_str()? {
                "text_delta" => "/delta/text",
                "input_json_delta" => "/delta/partial_json",
                "thinking_delta" => "/delta/thinking",
                _ => return None,
            };
            (block, field)
        } else if let Some(name) = ty.strip_suffix(".delta") {
            (part(name, v), "/delta")
        } else {
            let key = match ty.strip_suffix(".done") {
                Some(name) => part(name, v),
                None if ty == "content_block_stop" => block,
                None => return None,
            };
            let (mut event, field) = self.last_delta.remove(&key)?;
            *event.pointer_mut(field)? = Value::String(self.take_held(&key)?);
            return Some(event);
        };
        if let Some(Value::String(s)) = v.pointer_mut(field) {
            self.hold(&key, s, false);
            if self.pending.get(&key).is_some_and(|p| !p.is_empty()) {
                self.last_delta.insert(key, (v.clone(), field));
            }
        }
        None
    }
}

fn sse_tap<S>(upstream: S, tap: SseTap) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = reqwest::Result<Bytes>> + Send + 'static,
{
    futures_util::stream::unfold(Some((Box::pin(upstream), tap)), |state| async move {
        let (mut up, mut tap) = state?;
        match up.next().await {
            Some(Ok(chunk)) => {
                let out = tap.feed(chunk);
                Some((Ok(out), Some((up, tap))))
            }
            Some(Err(e)) => Some((Err(std::io::Error::other(e)), None)),
            None => {
                let rest = tap.finish();
                (!rest.is_empty()).then_some((Ok(rest), None))
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holdback() {
        assert_eq!(holdback_start("hello"), 5);
        assert_eq!(holdback_start("mail [[OXC_EM"), 5);
        assert_eq!(holdback_start("mail [[OXC_EMAIL_1]] ok"), 23);
        assert_eq!(holdback_start("mail ["), 5);
        assert_eq!(holdback_start("mail [[OXC_EMAIL_1]"), 5);
        // Nested JSON arrays are not placeholders.
        assert_eq!(holdback_start("[[\"a\"]"), 6);
    }

    #[test]
    fn usage_shapes() {
        assert_eq!(
            usage_of(&json!({"usage": {"prompt_tokens": 3, "completion_tokens": 4}})),
            Some((3, 4))
        );
        assert_eq!(
            usage_of(&json!({"response": {"usage": {"input_tokens": 5, "output_tokens": 6}}})),
            Some((5, 6))
        );
        assert_eq!(usage_of(&json!({"usage": null})), None);
    }
}
