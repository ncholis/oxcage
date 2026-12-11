//! Upstream MCP servers behind the firewall: Streamable-HTTP or a stdio child.
//! Each server keeps one connection and handles one request at a time.
// shortcut: no pagination of tools/list, no server-initiated requests, one in-flight
// request per server. Upgrade when a server needs them.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use oxcage_core::config::McpServer;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const PROTOCOL_VERSION: &str = "2025-06-18";
const TIMEOUT: Duration = Duration::from_secs(60);

enum Conn {
    Idle,
    Http { session: Option<String> },
    Stdio(Box<StdioConn>),
}

struct StdioConn {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

pub struct Server {
    cfg: McpServer,
    http: reqwest::Client,
    conn: tokio::sync::Mutex<(Conn, u64)>,
}

/// Servers by name; a server whose config changed is replaced (its child is killed on drop).
#[derive(Default)]
pub struct Pool {
    servers: Mutex<HashMap<String, Arc<Server>>>,
}

impl Pool {
    pub fn get(&self, cfg: &McpServer, http: &reqwest::Client) -> Arc<Server> {
        let mut m = self.servers.lock().expect("mcp pool lock");
        if let Some(s) = m.get(&cfg.name)
            && s.cfg == *cfg
        {
            return s.clone();
        }
        let s = Arc::new(Server {
            cfg: cfg.clone(),
            http: http.clone(),
            conn: tokio::sync::Mutex::new((Conn::Idle, 0)),
        });
        m.insert(cfg.name.clone(), s.clone());
        s
    }
}

impl Server {
    /// Sends one request and returns the whole JSON-RPC response (`result` or `error`).
    /// Any transport failure drops the connection so the next call starts clean.
    pub async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let mut guard = self.conn.lock().await;
        let out = tokio::time::timeout(TIMEOUT, self.exchange(&mut guard, method, params)).await;
        match out {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                guard.0 = Conn::Idle;
                Err(e)
            }
            Err(_) => {
                guard.0 = Conn::Idle;
                bail!(
                    "no answer from MCP server '{}' within {TIMEOUT:?}",
                    self.cfg.name
                )
            }
        }
    }

    async fn exchange(
        &self,
        state: &mut (Conn, u64),
        method: &str,
        params: Value,
    ) -> Result<Value> {
        if matches!(state.0, Conn::Idle) {
            state.0 = self.connect().await?;
            let init = json!({
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                "clientInfo": {"name": "oxcage", "version": env!("CARGO_PKG_VERSION")}
            });
            let reply = self.send(state, Some("initialize"), init).await?;
            if let Some(e) = reply.get("error") {
                bail!("initialize failed: {e}");
            }
            self.notify(state, "notifications/initialized").await?;
        }
        self.send(state, Some(method), params).await
    }

    async fn connect(&self) -> Result<Conn> {
        if !self.cfg.command.is_empty() {
            let mut cmd = Command::new(&self.cfg.command[0]);
            cmd.args(&self.cfg.command[1..])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let basics = [
                "PATH",
                "SystemRoot",
                "HOME",
                "USERPROFILE",
                "TMPDIR",
                "TEMP",
            ];
            for name in basics
                .iter()
                .map(|s| s.to_string())
                .chain(self.cfg.env_allow.clone())
            {
                if let Ok(v) = std::env::var(&name) {
                    cmd.env(name, v);
                }
            }
            cmd.envs(&self.cfg.env);
            let mut child = cmd
                .spawn()
                .with_context(|| format!("starting MCP server '{}'", self.cfg.name))?;
            let stdin = child.stdin.take().context("child stdin")?;
            let stdout = BufReader::new(child.stdout.take().context("child stdout")?);
            Ok(Conn::Stdio(Box::new(StdioConn {
                _child: child,
                stdin,
                stdout,
            })))
        } else {
            Ok(Conn::Http { session: None })
        }
    }

    async fn notify(&self, state: &mut (Conn, u64), method: &str) -> Result<()> {
        let msg = json!({"jsonrpc": "2.0", "method": method});
        match &mut state.0 {
            Conn::Stdio(c) => write_line(&mut c.stdin, &msg).await,
            Conn::Http { session } => {
                let mut rb = self.http.post(&self.cfg.url).json(&msg);
                if let Some(s) = session {
                    rb = rb.header("mcp-session-id", s.as_str());
                }
                rb.send().await?.error_for_status()?;
                Ok(())
            }
            Conn::Idle => Err(anyhow!("not connected")),
        }
    }

    async fn send(
        &self,
        state: &mut (Conn, u64),
        method: Option<&str>,
        params: Value,
    ) -> Result<Value> {
        state.1 += 1;
        let id = state.1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        match &mut state.0 {
            Conn::Stdio(c) => {
                let StdioConn { stdin, stdout, .. } = &mut **c;
                write_line(stdin, &msg).await?;
                let mut line = String::new();
                loop {
                    line.clear();
                    if stdout.read_line(&mut line).await? == 0 {
                        bail!("MCP server '{}' closed its output", self.cfg.name);
                    }
                    if let Ok(v) = serde_json::from_str::<Value>(line.trim())
                        && v["id"] == json!(id)
                    {
                        return Ok(v);
                    }
                }
            }
            Conn::Http { session } => {
                let mut rb = self
                    .http
                    .post(&self.cfg.url)
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", PROTOCOL_VERSION)
                    .json(&msg);
                if let Some(s) = session.as_deref() {
                    rb = rb.header("mcp-session-id", s);
                }
                let resp = rb.send().await?.error_for_status()?;
                if let Some(s) = resp
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                {
                    *session = Some(s.to_string());
                }
                let sse = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|c| c.starts_with("text/event-stream"));
                let text = resp.text().await?;
                if sse {
                    text.lines()
                        .filter_map(|l| l.strip_prefix("data:"))
                        .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
                        .find(|v| v["id"] == json!(id))
                        .context("no reply in the event stream")
                } else {
                    serde_json::from_str(&text).context("reply is not JSON")
                }
            }
            Conn::Idle => Err(anyhow!("not connected")),
        }
    }
}

async fn write_line(stdin: &mut ChildStdin, msg: &Value) -> Result<()> {
    let mut line = msg.to_string();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await?;
    stdin.flush().await?;
    Ok(())
}
