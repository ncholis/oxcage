//! `oxcage.toml` schema. Every section is optional; omitted keys take the
//! defaults implemented here, which match `DEFAULT_CONFIG`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// The documented template written by `oxcage init`.
pub const DEFAULT_CONFIG: &str = include_str!("default_config.toml");

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub gateway: GatewayConfig,
    pub audit: AuditConfig,
    pub redaction: RedactionConfig,
    pub providers: Vec<ProviderConfig>,
    pub routing: RoutingConfig,
    pub budget: BudgetConfig,
    pub cache: CacheConfig,
    pub mcp: McpConfig,
    pub sandbox: SandboxConfig,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for p in &self.providers {
            if !seen.insert(p.name.as_str()) {
                bail!("duplicate provider name '{}'", p.name);
            }
            if p.kind == ProviderKind::OpenaiCompatible && p.base_url.is_none() {
                bail!("provider '{}' (openai_compatible) needs base_url", p.name);
            }
        }
        for name in &self.routing.fallback {
            if !seen.contains(name.as_str()) {
                bail!("routing.fallback names unknown provider '{name}'");
            }
        }
        if !self.mcp.servers.is_empty() && !self.mcp.upstream.trim().is_empty() {
            bail!("mcp.upstream and [[mcp.servers]] cannot be combined");
        }
        let mut names = std::collections::HashSet::new();
        for s in &self.mcp.servers {
            let ok = !s.name.is_empty()
                && !s.name.contains("__")
                && s.name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-');
            if !ok {
                bail!(
                    "mcp.servers name '{}' must be letters, digits or '-', without '__'",
                    s.name
                );
            }
            if !names.insert(s.name.as_str()) {
                bail!("duplicate mcp server '{}'", s.name);
            }
            if s.url.trim().is_empty() == s.command.is_empty() {
                bail!(
                    "mcp server '{}' needs exactly one of url or command",
                    s.name
                );
            }
        }
        if !self.mcp.require_approval.is_empty() && self.gateway.admin_key_env.is_empty() {
            bail!(
                "mcp.require_approval needs gateway.admin_key_env, or the agent could approve its own calls"
            );
        }
        if !self
            .sandbox
            .profiles
            .contains_key(&self.sandbox.default_profile)
        {
            bail!(
                "sandbox.default_profile '{}' is not defined",
                self.sandbox.default_profile
            );
        }
        Ok(())
    }

    /// Named sandbox profile, or the default profile when `name` is `None`.
    pub fn profile(&self, name: Option<&str>) -> Result<SandboxProfile> {
        let name = name.unwrap_or(&self.sandbox.default_profile);
        self.sandbox
            .profiles
            .get(name)
            .cloned()
            .with_context(|| format!("sandbox profile '{name}' is not defined"))
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayConfig {
    pub listen: String,
    /// When non-empty, every request must carry one of these keys as a bearer token.
    pub clients: Vec<ClientKey>,
    pub request_timeout_secs: u64,
    /// Environment variable holding the key for `/admin/*` (MCP approvals). Required when
    /// `mcp.require_approval` is set, so the agent cannot approve its own calls.
    pub admin_key_env: String,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8787".into(),
            clients: Vec::new(),
            request_timeout_secs: 300,
            admin_key_env: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientKey {
    /// Environment variable holding the client's key. Keys never live in the config file.
    pub key_env: String,
    /// Budget bucket charged for this client's requests.
    pub budget_key: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// JSONL file path. Empty string disables the audit log.
    pub path: String,
    /// Rotate once the file would pass this size. 0 means never.
    pub max_bytes: u64,
    /// Rotated files kept (`path.1` is the newest).
    pub keep_files: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: "oxcage-audit.jsonl".into(),
            max_bytes: 0,
            keep_files: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactionConfig {
    pub enabled: bool,
    pub rehydrate_responses: bool,
    pub detectors: Vec<String>,
    pub custom: Vec<CustomDetector>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rehydrate_responses: true,
            detectors: crate::redactor::BUILTIN_DETECTORS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            custom: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomDetector {
    pub name: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Openai,
    Anthropic,
    Gemini,
    Ollama,
    OpenaiCompatible,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub name: String,
    pub kind: ProviderKind,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// Model name patterns this provider serves (`*` wildcard). Empty means all.
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub input_usd_per_mtok: f64,
    #[serde(default)]
    pub output_usd_per_mtok: f64,
}

impl ProviderConfig {
    /// OpenAI-compatible base URL. Anthropic, Gemini and Ollama all expose one.
    pub fn base_url(&self) -> &str {
        match (&self.base_url, self.kind) {
            (Some(url), _) => url,
            (None, ProviderKind::Openai) => "https://api.openai.com/v1",
            (None, ProviderKind::Anthropic) => "https://api.anthropic.com/v1",
            (None, ProviderKind::Gemini) => {
                "https://generativelanguage.googleapis.com/v1beta/openai"
            }
            (None, ProviderKind::Ollama) => "http://127.0.0.1:11434/v1",
            (None, ProviderKind::OpenaiCompatible) => "",
        }
    }

    pub fn api_key(&self) -> Option<String> {
        self.api_key_env
            .as_deref()
            .and_then(|k| std::env::var(k).ok())
            .filter(|v| !v.is_empty())
    }

    pub fn serves(&self, model: &str) -> bool {
        self.models.is_empty() || self.models.iter().any(|p| glob_match(p, model))
    }

    /// Only Anthropic serves the native `/v1/messages` API.
    pub fn supports_messages(&self) -> bool {
        self.kind == ProviderKind::Anthropic
    }

    /// Anthropic has no OpenAI-compatible embeddings endpoint.
    pub fn supports_embeddings(&self) -> bool {
        self.kind != ProviderKind::Anthropic
    }

    /// Only OpenAI and generic OpenAI-compatible servers implement `/v1/responses`.
    pub fn supports_responses(&self) -> bool {
        matches!(
            self.kind,
            ProviderKind::Openai | ProviderKind::OpenaiCompatible
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    /// Provider order. Empty means the order of `[[providers]]`.
    pub fallback: Vec<String>,
    /// Models to try, in order, after every provider failed the requested model.
    pub model_fallbacks: BTreeMap<String, Vec<String>>,
    /// Extra attempts on the same provider after a network error or 5xx.
    pub retries: u32,
    /// Delay before the first retry; doubles on each further one.
    pub retry_backoff_ms: u64,
    /// Consecutive failures that open a provider's circuit. 0 disables the breaker.
    pub breaker_failures: u32,
    /// How long an open circuit skips the provider.
    pub breaker_cooldown_secs: u64,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            fallback: Vec::new(),
            model_fallbacks: BTreeMap::new(),
            retries: 1,
            retry_backoff_ms: 200,
            breaker_failures: 5,
            breaker_cooldown_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetConfig {
    /// Default limits per budget key. 0 means unlimited.
    pub max_tokens: u64,
    pub max_usd: f64,
    /// Requests per minute per key. 0 means unlimited.
    pub max_rpm: u64,
    /// Usage counters reset at the start of each UTC day or month.
    pub period: BudgetPeriod,
    /// JSON file that keeps usage across restarts. Empty keeps it in memory only.
    pub state_file: String,
    pub keys: BTreeMap<String, BudgetLimit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetPeriod {
    #[default]
    None,
    Daily,
    Monthly,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetLimit {
    pub max_tokens: u64,
    pub max_usd: f64,
    pub max_rpm: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    /// Streamable-HTTP MCP endpoint receiving allowed calls. Empty: only sandbox tools are served.
    pub upstream: String,
    /// Several upstream servers, exposed as `<name>__<tool>`. Mutually exclusive with `upstream`.
    pub servers: Vec<McpServer>,
    pub default_action: PolicyAction,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// Tools executed by oxcage itself inside the sandbox (only under `oxcage up`).
    pub sandbox_tools: Vec<String>,
    pub sandbox_profile: Option<String>,
    /// Argument checks applied to calls the tool rules would otherwise allow.
    pub rules: Vec<McpRule>,
    /// Tools whose calls wait for an operator: the first call is refused with an approval id,
    /// and an identical retry passes once after `oxcage approvals approve <id>`.
    pub require_approval: Vec<String>,
    /// Heuristic scan of upstream tool definitions and results for prompt injection.
    pub scan: ScanMode,
    /// Extra regex detectors for the scan.
    pub scan_patterns: Vec<CustomDetector>,
    /// JSON file pinning each upstream tool's definition on first sight. A tool whose
    /// description or schema later changes is hidden and its calls are refused until
    /// its entry is removed from the file. Empty disables pinning.
    pub pin_file: String,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            upstream: String::new(),
            servers: Vec::new(),
            default_action: PolicyAction::Deny,
            allow: Vec::new(),
            deny: Vec::new(),
            sandbox_tools: vec!["oxcage_exec".into()],
            sandbox_profile: None,
            rules: Vec::new(),
            require_approval: Vec::new(),
            scan: ScanMode::Warn,
            scan_patterns: Vec::new(),
            pin_file: String::new(),
        }
    }
}

/// One upstream MCP server: Streamable-HTTP (`url`) or a stdio child process (`command`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServer {
    /// Prefix for the server's tools: `<name>__<tool>`. Letters, digits, `-`, no `__`.
    pub name: String,
    pub url: String,
    /// argv of a stdio server. It runs as oxcage's user, outside the sandbox, with a scrubbed environment.
    pub command: Vec<String>,
    /// Host variables passed to a stdio server (PATH and the OS basics are always passed).
    pub env_allow: Vec<String>,
    /// Extra variables for a stdio server.
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Off,
    #[default]
    Warn,
    Block,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    /// Reuse responses to identical non-streaming requests that set `temperature` to 0.
    pub enabled: bool,
    pub ttl_secs: u64,
    pub max_entries: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_secs: 300,
            max_entries: 1000,
        }
    }
}

/// Constraint on one argument of the tools matching `tool`. Every string found
/// under the argument (nested values and arrays included) is checked.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpRule {
    /// Tool name glob.
    pub tool: String,
    /// Argument name; `a.b` reaches into nested objects. A missing argument skips the rule.
    pub arg: String,
    /// The value must match one of these globs.
    pub allow_match: Vec<String>,
    /// The value must match none of these globs.
    pub deny_match: Vec<String>,
    /// Longest accepted string. 0 means no limit.
    pub max_len: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    pub default_profile: String,
    pub profiles: BTreeMap<String, SandboxProfile>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            default_profile: "default".into(),
            profiles: BTreeMap::from([("default".into(), SandboxProfile::default())]),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// OS-native isolation, degrading to fewer layers when the host refuses one.
    #[default]
    Auto,
    /// OS-native isolation; fail instead of degrading.
    Native,
    /// Run inside `docker`/`podman`.
    Container,
    /// Scrubbed env, ephemeral workdir, timeout. No OS isolation.
    #[serde(rename = "none")]
    Unconfined,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxProfile {
    /// Fixed working directory. Unset: a fresh temporary directory, deleted afterwards.
    pub work_dir: Option<PathBuf>,
    pub ro_mounts: Vec<PathBuf>,
    /// Hosts reachable through the egress proxy. Empty: no network.
    pub allow_net_hosts: Vec<String>,
    pub env_allowlist: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub timeout_secs: u64,
    pub max_memory_mb: u64,
    pub max_processes: u32,
    pub backend: Backend,
    pub container_runtime: String,
    pub container_image: String,
    pub credentials: Vec<CredentialRule>,
}

impl Default for SandboxProfile {
    fn default() -> Self {
        Self {
            work_dir: None,
            ro_mounts: Vec::new(),
            allow_net_hosts: Vec::new(),
            env_allowlist: vec!["PATH".into(), "LANG".into(), "TERM".into()],
            env: BTreeMap::new(),
            timeout_secs: 60,
            max_memory_mb: 2048,
            max_processes: 64,
            backend: Backend::Auto,
            container_runtime: "docker".into(),
            container_image: "docker.io/library/python:3.12-slim".into(),
            credentials: Vec::new(),
        }
    }
}

/// A header the egress proxy adds to plain-HTTP requests for a loopback host.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRule {
    pub host: String,
    pub header: String,
    pub value_env: String,
}

/// `*` matches any run of characters; everything else is literal.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if parts.len() == 1 {
        return pattern == text;
    }
    if text.len() < first.len() + last.len() || !text.starts_with(first) || !text.ends_with(last) {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_template_parses_and_matches_defaults() {
        let cfg = Config::parse(DEFAULT_CONFIG).unwrap();
        assert_eq!(cfg.gateway.listen, GatewayConfig::default().listen);
        assert_eq!(cfg.providers.len(), 4);
        assert_eq!(cfg.mcp.default_action, PolicyAction::Deny);
        assert!(cfg.profile(None).is_ok());
    }

    #[test]
    fn glob() {
        assert!(glob_match("gpt-*", "gpt-4o"));
        assert!(glob_match("*", ""));
        assert!(glob_match("*delete*", "repo_delete_branch"));
        assert!(glob_match("*.example.com", "api.example.com"));
        assert!(!glob_match("*.example.com", "example.com"));
        assert!(!glob_match("a*a", "a"));
        assert!(!glob_match("read_*", "write_file"));
    }

    #[test]
    fn rejects_unknown_fallback_provider() {
        let err = Config::parse("[routing]\nfallback = [\"nope\"]").unwrap_err();
        assert!(err.to_string().contains("nope"));
    }
}
