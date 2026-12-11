//! `oxcage`: AI & MCP security gateway and cross-platform agent sandbox.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use oxcage_core::config::{Backend, DEFAULT_CONFIG};
use oxcage_core::{AuditLogger, Config};
use oxcage_sandbox::{StdioMode, run};

#[derive(Parser)]
#[command(name = "oxcage", version, about, long_about = None)]
struct Cli {
    /// Config file. Built-in defaults apply when it does not exist.
    #[arg(
        short,
        long,
        global = true,
        default_value = "oxcage.toml",
        env = "OXCAGE_CONFIG"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a documented oxcage.toml.
    Init {
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Run the LLM proxy and MCP firewall. Sandbox tools are refused.
    Gateway {
        /// Override gateway.listen, e.g. 127.0.0.1:8787.
        #[arg(long)]
        listen: Option<String>,
    },
    /// Sandbox commands.
    Sandbox {
        #[command(subcommand)]
        command: SandboxCmd,
    },
    /// Run the gateway with MCP sandbox tools executed in the sandbox.
    Up {
        #[arg(long)]
        listen: Option<String>,
    },
    /// Print the audit log.
    Audit {
        /// Only records of this kind (llm_request, mcp_tool_call, sandbox_run, egress, budget_denied).
        #[arg(long)]
        kind: Option<String>,
        /// Show the last N records.
        #[arg(short = 'n', long, default_value_t = 50)]
        tail: usize,
        /// Print raw JSONL.
        #[arg(long)]
        json: bool,
        /// Log file. Defaults to audit.path from the config.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Check the hash chain instead of printing records; exit 1 if it is broken.
        #[arg(long)]
        verify: bool,
    },
    /// List, approve or deny MCP calls waiting for an operator (needs gateway.admin_key_env).
    Approvals {
        #[command(subcommand)]
        command: Option<ApprovalCmd>,
    },
}

#[derive(Subcommand)]
enum ApprovalCmd {
    /// Show pending approvals (the default).
    List,
    Approve {
        id: String,
    },
    Deny {
        id: String,
    },
}

#[derive(Subcommand)]
enum SandboxCmd {
    /// Run a command inside the sandbox: oxcage sandbox run [OPTIONS] -- <CMD>...
    Run(RunArgs),
}

#[derive(Args)]
struct RunArgs {
    /// Sandbox profile from the config.
    #[arg(short, long)]
    profile: Option<String>,
    /// Allow egress to a host (repeatable). "*.example.com" matches subdomains.
    #[arg(long = "allow-net", value_name = "HOST")]
    allow_net: Vec<String>,
    /// Make a host path read-only inside the sandbox (repeatable).
    #[arg(long = "ro", value_name = "PATH")]
    ro_mounts: Vec<PathBuf>,
    /// Pass a host environment variable through (repeatable).
    #[arg(long = "env-allow", value_name = "NAME")]
    env_allow: Vec<String>,
    /// Fixed working directory instead of a temporary one.
    #[arg(long)]
    workdir: Option<PathBuf>,
    /// Wall-clock limit in seconds.
    #[arg(long)]
    timeout: Option<u64>,
    /// Memory limit in MiB (0 = unlimited).
    #[arg(long)]
    memory: Option<u64>,
    #[arg(long, value_enum)]
    backend: Option<BackendArg>,
    /// Print the applied isolation layers to stderr.
    #[arg(short, long)]
    verbose: bool,
    /// Command and arguments.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum BackendArg {
    Auto,
    Native,
    Container,
    None,
}

impl From<BackendArg> for Backend {
    fn from(b: BackendArg) -> Self {
        match b {
            BackendArg::Auto => Backend::Auto,
            BackendArg::Native => Backend::Native,
            BackendArg::Container => Backend::Container,
            BackendArg::None => Backend::Unconfined,
        }
    }
}

fn load_config(path: &Path) -> Result<Config> {
    if path.exists() {
        Config::load(path)
    } else {
        Config::parse(DEFAULT_CONFIG)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("oxcage: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(dispatch(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("oxcage: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Cmd::Init { force } => {
            if cli.config.exists() && !force {
                bail!("{} exists; pass --force to overwrite", cli.config.display());
            }
            std::fs::write(&cli.config, DEFAULT_CONFIG)
                .with_context(|| format!("writing {}", cli.config.display()))?;
            println!("wrote {}", cli.config.display());
            println!("next: export OPENAI_API_KEY=... and run `oxcage up`");
        }
        Cmd::Gateway { listen } => serve(&cli.config, listen, false).await?,
        Cmd::Up { listen } => serve(&cli.config, listen, true).await?,
        Cmd::Sandbox {
            command: SandboxCmd::Run(args),
        } => return sandbox_run(&cli.config, args).await,
        Cmd::Approvals { command } => {
            approvals(&cli.config, command.unwrap_or(ApprovalCmd::List)).await?
        }
        Cmd::Audit {
            kind,
            tail,
            json,
            file,
            verify,
        } => {
            let path = match file {
                Some(f) => f,
                None => PathBuf::from(load_config(&cli.config)?.audit.path),
            };
            if path.as_os_str().is_empty() {
                bail!("audit logging is disabled (audit.path is empty)");
            }
            if verify {
                let v = oxcage_core::audit::verify_log(&path)?;
                return Ok(match v.broken_at {
                    None => {
                        println!(
                            "chain intact: {} records ({} unchained)",
                            v.records, v.unchained
                        );
                        ExitCode::SUCCESS
                    }
                    Some(line) => {
                        println!("chain BROKEN at line {line} of {} records", v.records);
                        ExitCode::FAILURE
                    }
                });
            }
            let records: Vec<_> = oxcage_core::audit::read_log(&path)?
                .into_iter()
                .filter(|r| kind.as_deref().is_none_or(|k| r.kind == k))
                .collect();
            for r in &records[records.len().saturating_sub(tail)..] {
                if json {
                    println!("{}", serde_json::to_string(r)?);
                } else {
                    println!(
                        "{}  {:<14} {}",
                        r.ts,
                        r.kind,
                        serde_json::Value::Object(r.fields.clone())
                    );
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn approvals(config: &Path, cmd: ApprovalCmd) -> Result<()> {
    let cfg = load_config(config)?;
    let var = cfg.gateway.admin_key_env.trim();
    if var.is_empty() {
        bail!("gateway.admin_key_env is not set in the config");
    }
    let key =
        std::env::var(var).with_context(|| format!("environment variable {var} is not set"))?;
    let base = format!("http://{}/admin/approvals", cfg.gateway.listen);
    let client = reqwest::Client::new();
    let req = match &cmd {
        ApprovalCmd::List => client.get(&base),
        ApprovalCmd::Approve { id } => client.post(format!("{base}/{id}/approve")),
        ApprovalCmd::Deny { id } => client.post(format!("{base}/{id}/deny")),
    };
    let resp = req
        .bearer_auth(key)
        .send()
        .await
        .context("is the gateway running?")?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        bail!(
            "{status}: {}",
            body["error"]["message"]
                .as_str()
                .unwrap_or("request failed")
        );
    }
    match cmd {
        ApprovalCmd::List => {
            let pending = body["pending"].as_array().cloned().unwrap_or_default();
            if pending.is_empty() {
                println!("nothing pending");
            }
            for p in pending {
                println!(
                    "{}  {}  {}",
                    p["id"].as_str().unwrap_or(""),
                    p["tool"].as_str().unwrap_or(""),
                    p["arguments"].as_str().unwrap_or("")
                );
            }
        }
        _ => println!("{}", body["decision"].as_str().unwrap_or("done")),
    }
    Ok(())
}

async fn serve(config: &Path, listen: Option<String>, sandbox_tools: bool) -> Result<()> {
    let mut cfg = load_config(config)?;
    if let Some(l) = listen {
        cfg.gateway.listen = l;
    }
    let reload_from = config.exists().then(|| config.to_path_buf());
    oxcage_gateway::serve(cfg, sandbox_tools, reload_from).await
}

async fn sandbox_run(config: &Path, a: RunArgs) -> Result<ExitCode> {
    let cfg = load_config(config)?;
    let mut spec = cfg.profile(a.profile.as_deref())?;
    spec.allow_net_hosts.extend(a.allow_net);
    spec.ro_mounts.extend(a.ro_mounts);
    spec.env_allowlist.extend(a.env_allow);
    if a.workdir.is_some() {
        spec.work_dir = a.workdir;
    }
    if let Some(t) = a.timeout {
        spec.timeout_secs = t;
    }
    if let Some(m) = a.memory {
        spec.max_memory_mb = m;
    }
    if let Some(b) = a.backend {
        spec.backend = b.into();
    }
    let audit = AuditLogger::open(&cfg.audit.path)?;
    let out = run(&spec, &a.command, StdioMode::Inherit, &audit).await?;
    if a.verbose {
        eprintln!(
            "oxcage: exit={} timed_out={} {}ms isolation=[{}]",
            out.exit_code.map_or("none".into(), |c| c.to_string()),
            out.timed_out,
            out.duration_ms,
            out.isolation.join(", ")
        );
    }
    if out.timed_out {
        eprintln!("oxcage: killed after {}s timeout", spec.timeout_secs);
        return Ok(ExitCode::from(124));
    }
    Ok(match out.exit_code {
        Some(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
        None => ExitCode::from(137),
    })
}
