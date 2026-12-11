//! HTTP gateway: OpenAI-compatible LLM proxy plus MCP policy firewall.

pub mod llm_proxy;
pub mod mcp_firewall;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use oxcage_core::{AuditLogger, BudgetTracker, Config, Redactor};
use serde_json::json;
use tokio::net::TcpListener;

pub struct AppState {
    pub cfg: Config,
    pub redactor: Redactor,
    pub budget: BudgetTracker,
    pub audit: AuditLogger,
    pub http: reqwest::Client,
    /// Set by `oxcage up`: MCP sandbox tools run locally instead of being refused.
    pub sandbox_tools: bool,
    clients: Vec<(String, String)>,
}

impl AppState {
    pub fn new(cfg: Config, sandbox_tools: bool) -> Result<Arc<Self>> {
        let mut clients = Vec::new();
        for c in &cfg.gateway.clients {
            let key = std::env::var(&c.key_env)
                .ok()
                .filter(|k| !k.is_empty())
                .with_context(|| format!("gateway client key env {} is not set", c.key_env))?;
            clients.push((key, c.budget_key.clone()));
        }
        Ok(Arc::new(Self {
            redactor: Redactor::new(&cfg.redaction)?,
            budget: BudgetTracker::new(cfg.budget.clone()),
            audit: AuditLogger::open(&cfg.audit.path)?,
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .build()?,
            sandbox_tools,
            clients,
            cfg,
        }))
    }

    /// Authenticates the caller and returns the budget key to charge.
    pub fn authorize(&self, headers: &HeaderMap) -> Result<String, Response> {
        if self.clients.is_empty() {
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
        self.clients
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

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/chat/completions", post(llm_proxy::chat_completions))
        .route("/v1/responses", post(llm_proxy::responses))
        .route("/mcp", post(mcp_firewall::handle))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(state)
}

/// Binds `cfg.gateway.listen` and serves until Ctrl-C.
pub async fn serve(cfg: Config, sandbox_tools: bool) -> Result<()> {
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
    tracing::info!(
        "oxcage gateway on http://{addr} (LLM: /v1/chat/completions, /v1/responses; MCP: /mcp; sandbox tools: {})",
        if sandbox_tools { "on" } else { "off" }
    );
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
