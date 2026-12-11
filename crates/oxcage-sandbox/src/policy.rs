//! Sandbox specification and the pure policy decisions derived from it.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use oxcage_core::config::glob_match;
pub use oxcage_core::config::{Backend, CredentialRule, SandboxProfile as SandboxSpec};

/// Variables some platforms need for any program to start at all.
#[cfg(windows)]
const PLATFORM_ENV: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "COMSPEC",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];
#[cfg(not(windows))]
const PLATFORM_ENV: &[&str] = &[];

/// Unroutable proxy so proxy-aware clients fail fast when no host is allowed.
const DEAD_PROXY: &str = "http://127.0.0.1:9";

pub fn host_allowed(allow: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    allow
        .iter()
        .any(|p| glob_match(&p.to_ascii_lowercase(), &host))
}

pub fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The complete environment of the sandboxed process. Nothing from the host
/// leaks in unless it is on the allowlist.
pub fn scrubbed_env(
    spec: &SandboxSpec,
    work_dir: &Path,
    proxy: Option<SocketAddr>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for name in spec
        .env_allowlist
        .iter()
        .map(String::as_str)
        .chain(PLATFORM_ENV.iter().copied())
    {
        if let Ok(v) = std::env::var(name) {
            env.insert(name.to_string(), v);
        }
    }
    let home = work_dir.to_string_lossy().into_owned();
    let tmp = work_dir.join(".tmp").to_string_lossy().into_owned();
    env.insert("HOME".into(), home.clone());
    for k in ["TMPDIR", "TMP", "TEMP"] {
        env.insert(k.into(), tmp.clone());
    }
    if cfg!(windows) {
        env.insert("USERPROFILE".into(), home);
    }
    let proxy_url = proxy.map_or(DEAD_PROXY.to_string(), |a| format!("http://{a}"));
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env.insert(k.into(), proxy_url.clone());
    }
    env.insert("NO_PROXY".into(), String::new());
    env.insert("no_proxy".into(), String::new());
    env.insert("OXCAGE_SANDBOX".into(), "1".into());
    env.extend(spec.env.clone());
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        let allow = vec![
            "pypi.org".to_string(),
            "*.githubusercontent.com".to_string(),
        ];
        assert!(host_allowed(&allow, "PyPI.org."));
        assert!(host_allowed(&allow, "raw.githubusercontent.com"));
        assert!(!host_allowed(&allow, "githubusercontent.com"));
        assert!(!host_allowed(&allow, "evil-pypi.org"));
        assert!(is_loopback("127.0.0.1") && is_loopback("::1") && is_loopback("LOCALHOST"));
        assert!(!is_loopback("10.0.0.1"));
    }

    #[test]
    fn env_is_scrubbed() {
        let spec = SandboxSpec::default();
        let env = scrubbed_env(&spec, Path::new("/w"), None);
        assert_eq!(env["HTTPS_PROXY"], DEAD_PROXY);
        assert_eq!(env["HOME"], "/w");
        assert!(!env.contains_key("CARGO_MANIFEST_DIR"));
        let allowed: Vec<&str> = spec.env_allowlist.iter().map(String::as_str).collect();
        for k in env.keys() {
            let known = allowed
                .iter()
                .chain(PLATFORM_ENV)
                .any(|a| a.eq_ignore_ascii_case(k))
                || k.ends_with("PROXY")
                || k.ends_with("proxy")
                || [
                    "HOME",
                    "TMPDIR",
                    "TMP",
                    "TEMP",
                    "USERPROFILE",
                    "OXCAGE_SANDBOX",
                ]
                .contains(&k.as_str());
            assert!(known, "unexpected variable {k}");
        }
    }
}
