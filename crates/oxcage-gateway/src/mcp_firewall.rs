//! MCP policy firewall. Every `tools/call` is checked against allow/deny
//! rules and audited; allowed calls go to the upstream MCP server, sandbox
//! tools run locally under `oxcage up`, denied calls get a JSON-RPC error.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::StreamExt;
use oxcage_core::config::{McpConfig, PolicyAction, ScanMode, glob_match};
use oxcage_sandbox::{StdioMode, run};
use serde_json::{Value, json};

use crate::approvals::Gate;
use crate::{AppState, next_request_id};

const PROTOCOL_VERSION: &str = "2025-06-18";
const FORWARDED_HEADERS: [&str; 3] = ["mcp-session-id", "mcp-protocol-version", "last-event-id"];

#[derive(Debug, PartialEq)]
pub enum Decision {
    Allow,
    Sandbox,
    Deny(String),
}

/// Deny rules win, then sandbox tools, then allow rules, then the default.
pub fn decide(cfg: &McpConfig, sandbox_enabled: bool, tool: &str) -> Decision {
    if let Some(p) = cfg.deny.iter().find(|p| glob_match(p, tool)) {
        return Decision::Deny(format!("matches deny rule '{p}'"));
    }
    if cfg.sandbox_tools.iter().any(|p| glob_match(p, tool)) {
        return if sandbox_enabled {
            Decision::Sandbox
        } else {
            Decision::Deny("sandbox tool; start with `oxcage up`".into())
        };
    }
    if cfg.allow.iter().any(|p| glob_match(p, tool)) {
        return Decision::Allow;
    }
    match cfg.default_action {
        PolicyAction::Allow => Decision::Allow,
        PolicyAction::Deny => Decision::Deny("not in allow list".into()),
    }
}

fn lookup<'a>(args: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(args, |v, k| v.get(k))
}

fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}

/// First `[[mcp.rules]]` violation in the call's arguments, if any.
pub fn check_args(cfg: &McpConfig, tool: &str, args: &Value) -> Option<String> {
    for r in cfg.rules.iter().filter(|r| glob_match(&r.tool, tool)) {
        let Some(v) = lookup(args, &r.arg) else {
            continue;
        };
        let mut found = Vec::new();
        strings(v, &mut found);
        for s in found {
            if r.max_len > 0 && s.len() > r.max_len {
                return Some(format!("argument '{}' is longer than {}", r.arg, r.max_len));
            }
            if let Some(p) = r.deny_match.iter().find(|p| glob_match(p, s)) {
                return Some(format!("argument '{}' matches deny pattern '{p}'", r.arg));
            }
            if !r.allow_match.is_empty() && !r.allow_match.iter().any(|p| glob_match(p, s)) {
                return Some(format!(
                    "argument '{}' is outside the allowed patterns",
                    r.arg
                ));
            }
        }
    }
    None
}

fn rpc_result(id: Value, result: Value) -> Response {
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

fn rpc_error(id: Value, code: i64, message: &str) -> Response {
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}))
        .into_response()
}

fn exec_tool_schema(name: &str) -> Value {
    json!({
        "name": name,
        "description": "Run a command or code snippet inside the oxcage sandbox: ephemeral directory, scrubbed environment, no network unless the profile allows hosts, hard timeout.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "array", "items": {"type": "string"}, "description": "argv, e.g. [\"python3\", \"-c\", \"print(1)\"]"},
                "language": {"type": "string", "enum": ["python", "node", "bash", "sh", "powershell"]},
                "code": {"type": "string"}
            }
        }
    })
}

/// Concrete (non-glob) sandbox tool names, advertised in `tools/list`.
fn local_tools(st: &AppState) -> Vec<Value> {
    if !st.sandbox_tools {
        return Vec::new();
    }
    let live = st.live();
    live.cfg
        .mcp
        .sandbox_tools
        .iter()
        .filter(|t| {
            !t.contains('*') && !matches!(decide(&live.cfg.mcp, true, t), Decision::Deny(_))
        })
        .map(|t| exec_tool_schema(t))
        .collect()
}

pub async fn handle(State(st): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    let key = match st.authorize(&headers) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return rpc_error(Value::Null, -32700, "parse error"),
    };
    if msg.is_array() {
        return rpc_error(
            Value::Null,
            -32600,
            "JSON-RPC batches are not supported (removed in MCP 2025-06-18)",
        );
    }
    let id = msg.get("id").cloned();
    let method = msg["method"].as_str().unwrap_or_default().to_string();
    let live = st.live();
    let upstream = live.cfg.mcp.upstream.trim();

    if method == "tools/call" {
        let tool = msg["params"]["name"].as_str().unwrap_or_default();
        let mut decision = decide(&live.cfg.mcp, st.sandbox_tools, tool);
        if !matches!(decision, Decision::Deny(_)) {
            if let Some(why) = check_args(&live.cfg.mcp, tool, &msg["params"]["arguments"]) {
                decision = Decision::Deny(why);
            } else if decision == Decision::Allow
                && !live.cfg.mcp.pin_file.is_empty()
                && st.pins.is_changed(tool)
            {
                decision = Decision::Deny("definition changed since it was pinned".into());
            }
        }
        if !matches!(decision, Decision::Deny(_))
            && live
                .cfg
                .mcp
                .require_approval
                .iter()
                .any(|p| glob_match(p, tool))
        {
            match st.approvals.gate(tool, &msg["params"]["arguments"]) {
                Gate::Allowed => {}
                Gate::Pending { id, new } => {
                    if new {
                        st.audit.log(
                            "mcp_approval_requested",
                            json!({"id": id, "tool": tool, "budget_key": key}),
                        );
                    }
                    decision = Decision::Deny(format!(
                        "needs operator approval (id {id}): run `oxcage approvals approve {id}`, then retry the same call"
                    ));
                }
                Gate::Denied(id) => {
                    decision = Decision::Deny(format!("approval {id} was denied by the operator"));
                }
            }
        }
        let request_id = next_request_id();
        let (label, reason) = match &decision {
            Decision::Allow => ("allow", None),
            Decision::Sandbox => ("sandbox", None),
            Decision::Deny(r) => ("deny", Some(r.as_str())),
        };
        st.metrics
            .add("oxcage_mcp_decisions_total", &[("decision", label)], 1.0);
        st.audit.log(
            "mcp_tool_call",
            json!({"request_id": request_id, "budget_key": key, "tool": tool, "decision": label, "reason": reason}),
        );
        let call_id = id.clone().unwrap_or(Value::Null);
        match decision {
            Decision::Deny(reason) => {
                return rpc_error(
                    call_id,
                    -32001,
                    &format!("oxcage: tool '{tool}' blocked by policy ({reason})"),
                );
            }
            Decision::Sandbox => {
                return sandbox_call(&st, call_id, &msg["params"]["arguments"]).await;
            }
            Decision::Allow => {}
        }
    }

    if !live.cfg.mcp.servers.is_empty() {
        return multi(&st, id, &method, &msg).await;
    }
    if upstream.is_empty() {
        return local_server(&st, id, &method);
    }
    let call_tool = if method == "tools/call" {
        msg["params"]["name"].as_str().unwrap_or_default()
    } else {
        ""
    };
    forward(&st, upstream, &headers, body, id, &method, call_tool).await
}

/// Minimal MCP server used when no upstream is configured: serves the sandbox tools only.
fn local_server(st: &AppState, id: Option<Value>, method: &str) -> Response {
    let Some(id) = id else {
        return StatusCode::ACCEPTED.into_response(); // notification
    };
    match method {
        "initialize" => rpc_result(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "oxcage", "version": env!("CARGO_PKG_VERSION")}
            }),
        ),
        "ping" => rpc_result(id, json!({})),
        "tools/list" => rpc_result(id, json!({"tools": local_tools(st)})),
        "tools/call" => rpc_error(id, -32002, "no MCP upstream configured for this tool"),
        _ => rpc_error(id, -32601, &format!("method '{method}' not found")),
    }
}

/// Applies pinning, policy and the injection scan to a tool list, then adds the sandbox tools.
fn filter_tools(st: &AppState, tools: &mut Vec<Value>) {
    let live = st.live();
    let pin = live.cfg.mcp.pin_file.trim();
    let changed = if pin.is_empty() {
        Vec::new()
    } else {
        st.pins.observe(pin, tools)
    };
    if !changed.is_empty() {
        st.audit.log("mcp_tool_changed", json!({"tools": changed}));
    }
    tools.retain(|t| {
        let name = t["name"].as_str().unwrap_or_default();
        let flagged = scan_hit(st, &live, "tool_definition", name, t);
        decide(&live.cfg.mcp, false, name) == Decision::Allow
            && !changed.iter().any(|c| c == name)
            && !(flagged && live.cfg.mcp.scan == ScanMode::Block)
    });
    tools.extend(local_tools(st));
}

/// Several upstream servers: the gateway answers the handshake itself, merges `tools/list`
/// with `<server>__` prefixes and routes `tools/call` by that prefix.
async fn multi(st: &AppState, id: Option<Value>, method: &str, msg: &Value) -> Response {
    let Some(id) = id else {
        return StatusCode::ACCEPTED.into_response();
    };
    let live = st.live();
    let servers = &live.cfg.mcp.servers;
    match method {
        "tools/list" => {
            let mut tools = Vec::new();
            for s in servers {
                let reply = st
                    .mcp_pool
                    .get(s, &st.http)
                    .request("tools/list", json!({}))
                    .await;
                match reply {
                    Ok(r) => {
                        for t in r["result"]["tools"].as_array().into_iter().flatten() {
                            let mut t = t.clone();
                            t["name"] = json!(format!(
                                "{}__{}",
                                s.name,
                                t["name"].as_str().unwrap_or_default()
                            ));
                            tools.push(t);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(server = %s.name, error = %e, "MCP server unavailable")
                    }
                }
            }
            filter_tools(st, &mut tools);
            rpc_result(id, json!({"tools": tools}))
        }
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or_default();
            let Some((srv, tool)) = name.split_once("__") else {
                return rpc_error(id, -32602, "tool names are <server>__<tool>");
            };
            let Some(s) = servers.iter().find(|s| s.name == srv) else {
                return rpc_error(id, -32602, &format!("unknown MCP server '{srv}'"));
            };
            let mut params = msg["params"].clone();
            params["name"] = json!(tool);
            match st
                .mcp_pool
                .get(s, &st.http)
                .request("tools/call", params)
                .await
            {
                Ok(mut reply) => {
                    if let Some(r) = reply.get("result")
                        && scan_hit(st, &live, "tool_result", name, r)
                        && live.cfg.mcp.scan == ScanMode::Block
                    {
                        return rpc_error(
                            id,
                            -32005,
                            &format!(
                                "oxcage: result of '{name}' withheld: possible prompt injection"
                            ),
                        );
                    }
                    reply["id"] = id;
                    axum::Json(reply).into_response()
                }
                Err(e) => rpc_error(id, -32003, &format!("MCP server '{srv}': {e}")),
            }
        }
        _ => local_server(st, Some(id), method),
    }
}

/// Scans `value` unless scanning is off; audits and counts any hit. True when something matched.
fn scan_hit(st: &AppState, live: &crate::Live, place: &str, tool: &str, value: &Value) -> bool {
    if live.cfg.mcp.scan == ScanMode::Off {
        return false;
    }
    let hits = live.scanner.scan_json(value);
    if hits.is_empty() {
        return false;
    }
    let action = if live.cfg.mcp.scan == ScanMode::Block {
        "block"
    } else {
        "warn"
    };
    st.metrics.add(
        "oxcage_mcp_injection_total",
        &[("where", place), ("action", action)],
        1.0,
    );
    st.audit.log(
        "mcp_injection",
        json!({"where": place, "tool": tool, "matches": hits, "action": action}),
    );
    true
}

/// Applies the policy to one upstream message: hides denied, changed or flagged tools in a
/// `tools/list` result and advertises the sandbox tools; replaces a flagged `tools/call`
/// result with an error when `mcp.scan` is `block`. Other messages stay as they are.
fn inspect_reply(st: &AppState, method: &str, tool: &str, msg: &mut Value) {
    if let Some(batch) = msg.as_array_mut() {
        for m in batch {
            inspect_reply(st, method, tool, m);
        }
        return;
    }
    if method == "tools/list" {
        if let Some(tools) = msg
            .pointer_mut("/result/tools")
            .and_then(Value::as_array_mut)
        {
            filter_tools(st, tools);
        }
    } else if let Some(result) = msg.get("result") {
        let live = st.live();
        if scan_hit(st, &live, "tool_result", tool, result) && live.cfg.mcp.scan == ScanMode::Block
        {
            *msg = json!({"jsonrpc": "2.0", "id": msg["id"], "error": {
                "code": -32005,
                "message": format!("oxcage: result of '{tool}' withheld: possible prompt injection"),
            }});
        }
    }
}

/// Runs `inspect_reply` on every event of an SSE reply, one event at a time so progress
/// notifications still arrive live.
struct McpSse {
    st: Arc<AppState>,
    method: String,
    tool: String,
    /// Unfinished event, with line endings normalised to `\n`.
    buf: Vec<u8>,
    after_cr: bool,
}

impl McpSse {
    fn feed(&mut self, chunk: &[u8]) -> Bytes {
        let mut out = Vec::new();
        for &b in chunk {
            // SSE lines end in CRLF, LF or CR; reading only one form would let a reply
            // that the client understands slip past the policy.
            let second_half = b == b'\n' && self.after_cr;
            self.after_cr = b == b'\r';
            if second_half {
                continue;
            }
            self.buf.push(if b == b'\r' { b'\n' } else { b });
            if self.buf.ends_with(b"\n\n") {
                let event = std::mem::take(&mut self.buf);
                out.extend_from_slice(&self.event(&event));
            }
        }
        Bytes::from(out)
    }

    fn event(&self, event: &[u8]) -> Bytes {
        let text = String::from_utf8_lossy(event);
        let mut data: Vec<&str> = Vec::new();
        let mut out = String::new();
        for line in text.trim_start_matches('\u{feff}').lines() {
            if let Some(d) = line.strip_prefix("data:") {
                data.push(d);
            } else if !line.is_empty() {
                out.push_str(line);
                out.push('\n');
            }
        }
        let Ok(mut msg) = serde_json::from_str::<Value>(&data.join("\n")) else {
            return Bytes::copy_from_slice(event);
        };
        inspect_reply(&self.st, &self.method, &self.tool, &mut msg);
        out.push_str(&format!("data: {msg}\n\n"));
        Bytes::from(out)
    }
}

async fn forward(
    st: &Arc<AppState>,
    upstream: &str,
    headers: &HeaderMap,
    body: Bytes,
    id: Option<Value>,
    method: &str,
    call_tool: &str,
) -> Response {
    let accept = headers
        .get(header::ACCEPT)
        .cloned()
        .unwrap_or(HeaderValue::from_static(
            "application/json, text/event-stream",
        ));
    let mut rb = st
        .http
        .post(upstream)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, accept)
        .body(body);
    for name in FORWARDED_HEADERS {
        if let Some(v) = headers.get(name) {
            rb = rb.header(name, v);
        }
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            return rpc_error(
                id.unwrap_or(Value::Null),
                -32003,
                &format!("MCP upstream unreachable: {e}"),
            );
        }
    };
    let status = resp.status();
    let mut passthrough = HeaderMap::new();
    for name in [header::CONTENT_TYPE.as_str(), "mcp-session-id"] {
        if let Some(v) = resp.headers().get(name) {
            passthrough.insert(header::HeaderName::from_static(name), v.clone());
        }
    }
    let content_type = passthrough
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let inspected = method == "tools/list"
        || (method == "tools/call" && st.live().cfg.mcp.scan != ScanMode::Off);
    let body = if inspected && content_type.starts_with("application/json") {
        let bytes = resp.bytes().await.unwrap_or_default();
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(mut v) => {
                inspect_reply(st, method, call_tool, &mut v);
                Body::from(v.to_string())
            }
            Err(_) => Body::from(bytes),
        }
    } else if inspected && content_type.starts_with("text/event-stream") {
        let tap = McpSse {
            st: st.clone(),
            method: method.to_string(),
            tool: call_tool.to_string(),
            buf: Vec::new(),
            after_cr: false,
        };
        let events = futures_util::stream::unfold(
            Some((Box::pin(resp.bytes_stream()), tap)),
            |state| async move {
                let (mut up, mut tap) = state?;
                match up.next().await {
                    Some(Ok(chunk)) => Some((Ok(tap.feed(&chunk)), Some((up, tap)))),
                    Some(Err(e)) => Some((Err(std::io::Error::other(e)), None)),
                    None => {
                        let rest = std::mem::take(&mut tap.buf);
                        (!rest.is_empty()).then(|| (Ok(tap.event(&rest)), None))
                    }
                }
            },
        );
        Body::from_stream(events)
    } else {
        Body::from_stream(resp.bytes_stream())
    };
    let mut out = Response::new(body);
    *out.status_mut() = status;
    out.headers_mut().extend(passthrough);
    out
}

async fn sandbox_call(st: &AppState, id: Value, args: &Value) -> Response {
    let argv: Vec<String> = if let Some(cmd) = args["command"].as_array() {
        cmd.iter()
            .filter_map(|a| a.as_str().map(str::to_owned))
            .collect()
    } else {
        let code = args["code"].as_str().unwrap_or_default().to_string();
        let (prog, flag) = match args["language"].as_str().unwrap_or("python") {
            "python" if cfg!(windows) => ("python", "-c"),
            "python" => ("python3", "-c"),
            "node" => ("node", "-e"),
            "bash" => ("bash", "-c"),
            "sh" => ("sh", "-c"),
            "powershell" => ("pwsh", "-Command"),
            other => {
                return rpc_error(id, -32602, &format!("unsupported language '{other}'"));
            }
        };
        vec![prog.into(), flag.into(), code]
    };
    if argv.is_empty() {
        return rpc_error(id, -32602, "provide 'command' or 'language' + 'code'");
    }
    let live = st.live();
    let spec = match live.cfg.profile(live.cfg.mcp.sandbox_profile.as_deref()) {
        Ok(s) => s,
        Err(e) => return rpc_error(id, -32603, &e.to_string()),
    };
    match run(&spec, &argv, StdioMode::Capture, &st.audit).await {
        Ok(out) => {
            let text = format!(
                "exit_code: {}{}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                out.exit_code.map_or("none".into(), |c| c.to_string()),
                if out.timed_out { " (timed out)" } else { "" },
                out.stdout,
                out.stderr
            );
            let is_error = out.timed_out || out.exit_code != Some(0);
            rpc_result(
                id,
                json!({
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": out,
                    "isError": is_error
                }),
            )
        }
        Err(e) => rpc_result(
            id,
            json!({"content": [{"type": "text", "text": format!("sandbox error: {e:#}")}], "isError": true}),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_order() {
        let cfg = McpConfig {
            allow: vec!["read_*".into(), "run_shell".into()],
            deny: vec!["*shell*".into()],
            ..Default::default()
        };
        assert_eq!(decide(&cfg, false, "read_file"), Decision::Allow);
        assert!(matches!(
            decide(&cfg, false, "run_shell"),
            Decision::Deny(_)
        ));
        assert!(matches!(
            decide(&cfg, false, "write_file"),
            Decision::Deny(_)
        ));
        assert!(matches!(
            decide(&cfg, false, "oxcage_exec"),
            Decision::Deny(_)
        ));
        assert_eq!(decide(&cfg, true, "oxcage_exec"), Decision::Sandbox);
    }
}
