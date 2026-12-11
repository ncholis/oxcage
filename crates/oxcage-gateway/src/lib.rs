//! HTTP gateway: OpenAI-compatible LLM proxy plus MCP policy firewall.

pub mod approvals;
pub mod cache;
pub mod llm_proxy;
pub mod mcp_firewall;
pub mod mcp_upstream;
pub mod metrics;
pub mod pins;
pub mod resilience;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use oxcage_core::injection::Scanner;
use oxcage_core::{AuditLogger, BudgetTracker, Config, RateLimiter, Redactor};
use serde_json::{Map, json};
use tokio::net::TcpListener;

use crate::approvals::Approvals;
use crate::cache::Cache;
use crate::metrics::{Metrics, gauge};
use crate::pins::Pins;
use crate::resilience::Breaker;

/// The part of the configuration a running gateway can swap without a restart.
/// `gateway.listen`, `audit.path` and `budget.state_file` need a restart.
pub struct Live {
    pub cfg: Config,
    pub redactor: Redactor,
    pub scanner: Scanner,
    clients: Vec<(String, String)>,
    admin_key: Option<String>,
}

impl Live {
    fn build(cfg: Config) -> Result<Self> {
        let mut clients = Vec::new();
        for c in &cfg.gateway.clients {
            let key = std::env::var(&c.key_env)
                .ok()
                .filter(|k| !k.is_empty())
                .with_context(|| format!("gateway client key env {} is not set", c.key_env))?;
            clients.push((key, c.budget_key.clone()));
        }
        let admin_key = match cfg.gateway.admin_key_env.trim() {
            "" => None,
            name => Some(
                std::env::var(name)
                    .ok()
                    .filter(|k| !k.is_empty())
                    .with_context(|| format!("gateway.admin_key_env {name} is not set"))?,
            ),
        };
        Ok(Self {
            redactor: Redactor::new(&cfg.redaction)?,
            scanner: Scanner::new(&cfg.mcp.scan_patterns)?,
            clients,
            admin_key,
            cfg,
        })
    }
}

pub struct AppState {
    live: RwLock<Arc<Live>>,
    pub budget: BudgetTracker,
    pub limiter: RateLimiter,
    pub breaker: Breaker,
    pub metrics: Metrics,
    pub pins: Pins,
    pub approvals: Approvals,
    pub cache: Cache,
    pub mcp_pool: mcp_upstream::Pool,
    pub audit: AuditLogger,
    pub http: reqwest::Client,
    /// Set by `oxcage up`: MCP sandbox tools run locally instead of being refused.
    pub sandbox_tools: bool,
}

impl AppState {
    pub fn new(cfg: Config, sandbox_tools: bool) -> Result<Arc<Self>> {
        let live = Live::build(cfg)?;
        Ok(Arc::new(Self {
            budget: BudgetTracker::open(live.cfg.budget.clone())?,
            audit: AuditLogger::open_with(
                &live.cfg.audit.path,
                live.cfg.audit.max_bytes,
                live.cfg.audit.keep_files,
            )?,
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .build()?,
            limiter: RateLimiter::default(),
            breaker: Breaker::default(),
            metrics: Metrics::default(),
            pins: Pins::default(),
            approvals: Approvals::default(),
            cache: Cache::default(),
            mcp_pool: Default::default(),
            sandbox_tools,
            live: RwLock::new(Arc::new(live)),
        }))
    }

    /// Snapshot of the current configuration; a request keeps one for its whole life.
    pub fn live(&self) -> Arc<Live> {
        self.live.read().expect("config lock").clone()
    }

    /// Swaps in a new configuration. On error the running one stays.
    pub fn reload(&self, cfg: Config) -> Result<()> {
        let live = Live::build(cfg)?;
        self.budget.reconfigure(live.cfg.budget.clone());
        *self.live.write().expect("config lock") = Arc::new(live);
        Ok(())
    }

    /// Authenticates the caller and returns the budget key to charge.
    pub fn authorize(&self, headers: &HeaderMap) -> Result<String, Response> {
        let live = self.live();
        if live.clients.is_empty() {
            return Ok(headers
                .get("x-oxcage-budget-key")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .unwrap_or("default")
                .to_string());
        }
        let presented = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        live.clients
            .iter()
            .find(|(key, _)| constant_time_eq(key.as_bytes(), presented.as_bytes()))
            .map(|(_, budget)| budget.clone())
            .ok_or_else(|| {
                error_response(
                    StatusCode::UNAUTHORIZED,
                    "authentication_error",
                    "missing or unknown oxcage client key",
                )
            })
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// OpenAI-style error body.
pub fn error_response(status: StatusCode, kind: &str, message: &str) -> Response {
    (
        status,
        axum::Json(json!({"error": {"type": kind, "message": message}})),
    )
        .into_response()
}

pub fn next_request_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "oxc-{:x}-{:x}",
        oxcage_core::audit::now_ms(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// Usage per budget key. With client keys configured a caller sees only its own.
async fn usage(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let key = match st.authorize(&headers) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let restricted = !st.live().clients.is_empty();
    let mut all = st.budget.all_usage();
    if restricted {
        all.retain(|k, _| *k == key);
        all.entry(key.clone())
            .or_insert_with(|| st.budget.usage(&key));
    }
    let keys: Map<String, serde_json::Value> = all
        .into_iter()
        .map(|(k, u)| {
            let l = st.budget.limit(&k);
            (
                k,
                json!({
                    "tokens": u.tokens, "usd": u.usd, "requests": u.requests,
                    "limit": {"max_tokens": l.max_tokens, "max_usd": l.max_usd, "max_rpm": l.max_rpm},
                }),
            )
        })
        .collect();
    axum::Json(json!({"period": st.budget.period(), "keys": keys})).into_response()
}

/// Prometheus scrape endpoint.
async fn metrics_text(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = st.authorize(&headers) {
        return r;
    }
    let mut out = st.metrics.render();
    out.push_str("# TYPE oxcage_provider_circuit_open gauge\n");
    for p in st.breaker.open_providers() {
        gauge(
            &mut out,
            "oxcage_provider_circuit_open",
            &[("provider", &p)],
            1.0,
        );
    }
    out.push_str("# TYPE oxcage_budget_tokens_used gauge\n# TYPE oxcage_budget_usd_used gauge\n");
    for (k, u) in st.budget.all_usage() {
        gauge(
            &mut out,
            "oxcage_budget_tokens_used",
            &[("budget_key", &k)],
            u.tokens as f64,
        );
        gauge(
            &mut out,
            "oxcage_budget_usd_used",
            &[("budget_key", &k)],
            u.usd,
        );
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response()
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/usage", get(usage))
        .route("/metrics", get(metrics_text))
        .route("/v1/chat/completions", post(llm_proxy::chat_completions))
        .route("/v1/responses", post(llm_proxy::responses))
        .route("/v1/embeddings", post(llm_proxy::embeddings))
        .route("/v1/messages", post(llm_proxy::messages))
        .route("/v1/models", get(models))
        .route("/admin/approvals", get(approvals_list))
        .route("/admin/approvals/{id}/approve", post(approve))
        .route("/admin/approvals/{id}/deny", post(deny))
        .route("/mcp", post(mcp_firewall::handle))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(state)
}

/// Background upkeep: saves budget usage and, when `reload_from` is set, reloads
/// that file whenever its modification time or size changes. A file that fails to
/// parse or validate is logged and the running configuration stays.
pub fn spawn_maintenance(state: Arc<AppState>, reload_from: Option<PathBuf>, every: Duration) {
    let stamp = |p: &PathBuf| {
        std::fs::metadata(p)
            .ok()
            .map(|m| (m.modified().ok(), m.len()))
    };
    let mut seen = reload_from.as_ref().and_then(stamp);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        loop {
            tick.tick().await;
            if let Err(e) = state.budget.flush() {
                tracing::warn!("{e:#}");
            }
            let Some(path) = &reload_from else { continue };
            let now = stamp(path);
            if now.is_none() || now == seen {
                continue;
            }
            seen = now;
            match Config::load(path).and_then(|c| state.reload(c)) {
                Ok(()) => {
                    tracing::info!("reloaded {}", path.display());
                    state.audit.log(
                        "config_reload",
                        json!({"path": path.display().to_string(), "ok": true}),
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "keeping previous config, {} is invalid: {e:#}",
                        path.display()
                    );
                    state.audit.log(
                        "config_reload",
                        json!({"path": path.display().to_string(), "ok": false, "error": format!("{e:#}")}),
                    );
                }
            }
        }
    });
}

/// Binds `cfg.gateway.listen` and serves until Ctrl-C. `reload_from` is the
/// config file to watch for changes.
pub async fn serve(cfg: Config, sandbox_tools: bool, reload_from: Option<PathBuf>) -> Result<()> {
    let addr: SocketAddr = cfg
        .gateway
        .listen
        .parse()
        .with_context(|| format!("gateway.listen '{}'", cfg.gateway.listen))?;
    if !addr.ip().is_loopback() && cfg.gateway.clients.is_empty() {
        bail!(
            "refusing to listen on {addr} without [[gateway.clients]] keys; bind 127.0.0.1 or add client keys"
        );
    }
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {addr}"))?;
    let state = AppState::new(cfg, sandbox_tools)?;
    spawn_maintenance(state.clone(), reload_from, Duration::from_secs(2));
    tracing::info!(
        "oxcage gateway on http://{addr} (LLM: /v1/chat/completions, /v1/responses; MCP: /mcp; /usage, /metrics; sandbox tools: {})",
        if sandbox_tools { "on" } else { "off" }
    );
    axum::serve(listener, router(state.clone()))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    state.budget.flush()?;
    Ok(())
}

/// Concrete model names the configuration can serve. Glob patterns (`gpt-*`) cannot be
/// listed, so a provider that only has patterns contributes nothing.
async fn models(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = st.authorize(&headers) {
        return r;
    }
    let live = st.live();
    let mut seen = std::collections::BTreeSet::new();
    let mut data = Vec::new();
    for p in &live.cfg.providers {
        for m in p.models.iter().filter(|m| !m.contains('*')) {
            if seen.insert(m.clone()) {
                data.push(json!({"id": m, "object": "model", "created": 0, "owned_by": p.name}));
            }
        }
    }
    axum::Json(json!({"object": "list", "data": data})).into_response()
}

fn admin_check(st: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let live = st.live();
    let Some(key) = &live.admin_key else {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "approvals are not enabled",
        ));
    };
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if constant_time_eq(key.as_bytes(), presented.as_bytes()) {
        Ok(())
    } else {
        Err(error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "missing or wrong admin key",
        ))
    }
}

async fn approvals_list(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = admin_check(&st, &headers) {
        return r;
    }
    axum::Json(json!({"pending": st.approvals.list()})).into_response()
}

fn settle(st: &AppState, headers: &HeaderMap, id: &str, approve: bool) -> Response {
    if let Err(r) = admin_check(st, headers) {
        return r;
    }
    if !st.approvals.decide(id, approve) {
        return error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "no pending approval with that id",
        );
    }
    st.audit.log(
        "mcp_approval",
        json!({"id": id, "decision": if approve { "approved" } else { "denied" }}),
    );
    axum::Json(json!({"id": id, "decision": if approve { "approved" } else { "denied" }}))
        .into_response()
}

async fn approve(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    settle(&st, &headers, &id, true)
}

async fn deny(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    settle(&st, &headers, &id, false)
}
