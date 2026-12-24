//! HTTP proxy on loopback, or on a container network's gateway address, that is the sandbox's only way out. It accepts
//! `CONNECT host:port` tunnels and absolute-form `http://` requests for
//! allowlisted hosts, refuses the rest with 403, and audits every decision.
//!
//! Credentials: for plain-HTTP requests to a loopback host (the oxcage
//! gateway), configured headers are added here, so the secret stays in the
//! oxcage process. Headers are never injected into remote or TLS traffic.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use oxcage_core::AuditLogger;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::policy::{CredentialRule, host_allowed, is_loopback};

const MAX_HEAD: usize = 64 * 1024;
const HOP_HEADERS: [&str; 4] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
];

struct Rules {
    allow: Vec<String>,
    /// (host, header name, value) resolved from the environment at start.
    creds: Vec<(String, String, String)>,
    audit: AuditLogger,
}

/// The host's IPv4 address on a network, and that network's prefix length.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Subnet {
    pub host: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    pub const LOOPBACK: Self = Self {
        host: Ipv4Addr::LOCALHOST,
        prefix: 8,
    };

    /// Peers outside the network, such as other containers, must not use the proxy.
    fn contains(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(ip) = ip else { return false };
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix.min(32)))
            .unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.host) & mask
    }
}

pub struct EgressProxy {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl EgressProxy {
    pub(crate) async fn start(
        allow: Vec<String>,
        credentials: &[CredentialRule],
        audit: AuditLogger,
        net: Subnet,
    ) -> std::io::Result<Self> {
        let creds = credentials
            .iter()
            .filter(|c| is_loopback(&c.host))
            .filter_map(|c| {
                let value = std::env::var(&c.value_env).ok()?;
                Some((c.host.to_ascii_lowercase(), c.header.clone(), value))
            })
            .collect();
        let rules = Rules {
            allow,
            creds,
            audit,
        };
        Self::start_resolved(rules, net).await
    }

    async fn start_resolved(rules: Rules, net: Subnet) -> std::io::Result<Self> {
        let listener = TcpListener::bind((net.host, 0)).await?;
        let addr = listener.local_addr()?;
        let rules = Arc::new(rules);
        let task = tokio::spawn(async move {
            while let Ok((sock, peer)) = listener.accept().await {
                if !net.contains(peer.ip()) {
                    continue;
                }
                let rules = rules.clone();
                tokio::spawn(async move {
                    let _ = handle(sock, &rules).await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if tail.is_empty() => default_port,
            None => return None,
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((authority.to_string(), default_port)),
    }
    .filter(|(h, _)| !h.is_empty())
}

async fn read_head(sock: &mut TcpStream) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(std::io::Error::other("request head too large"));
        }
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn refuse(sock: &mut TcpStream, status: &str) -> std::io::Result<()> {
    let msg = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    sock.write_all(msg.as_bytes()).await
}

async fn handle(mut client: TcpStream, rules: &Rules) -> std::io::Result<()> {
    let (head, rest) = read_head(&mut client).await?;
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let (method, target, version) = (
        request_line.next().unwrap_or_default(),
        request_line.next().unwrap_or_default(),
        request_line.next().unwrap_or("HTTP/1.1"),
    );

    let connect = method.eq_ignore_ascii_case("CONNECT");
    let (authority, path) = if connect {
        (target, "")
    } else if let Some(url) = target.strip_prefix("http://") {
        url.split_at(url.find('/').unwrap_or(url.len()))
    } else {
        return refuse(&mut client, "400 Bad Request").await;
    };
    let Some((host, port)) = split_host_port(authority, if connect { 443 } else { 80 }) else {
        return refuse(&mut client, "400 Bad Request").await;
    };
    let allowed = host_allowed(&rules.allow, &host);
    rules.audit.log(
        "egress",
        json!({"method": method, "host": host, "port": port, "decision": if allowed { "allow" } else { "deny" }}),
    );
    if !allowed {
        return refuse(&mut client, "403 Forbidden").await;
    }
    let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)).await else {
        return refuse(&mut client, "502 Bad Gateway").await;
    };

    if connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    } else {
        let lower_host = host.to_ascii_lowercase();
        let inject: Vec<&(String, String, String)> = rules
            .creds
            .iter()
            .filter(|(h, _, _)| *h == lower_host)
            .collect();
        let path = if path.is_empty() { "/" } else { path };
        let mut out = format!("{method} {path} {version}\r\n");
        for line in lines.filter(|l| !l.is_empty()) {
            let name = line.split(':').next().unwrap_or_default().trim();
            let hop = HOP_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(name));
            let replaced = inject.iter().any(|(_, h, _)| h.eq_ignore_ascii_case(name));
            if !hop && !replaced {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
        for (_, name, value) in inject {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        // One request per connection, so every request passes the allowlist check.
        out.push_str("Connection: close\r\n\r\n");
        upstream.write_all(out.as_bytes()).await?;
    }
    upstream.write_all(&rest).await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_membership() {
        let net = Subnet {
            host: Ipv4Addr::new(172, 18, 0, 1),
            prefix: 16,
        };
        assert!(net.contains("172.18.0.2".parse().unwrap()));
        assert!(!net.contains("172.17.0.2".parse().unwrap()));
        assert!(!net.contains("::1".parse().unwrap()));
        assert!(Subnet { prefix: 0, ..net }.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn authority_parsing() {
        let hp = |h: &str, p| Some((h.to_string(), p));
        assert_eq!(
            split_host_port("example.com:8443", 443),
            hp("example.com", 8443)
        );
        assert_eq!(split_host_port("example.com", 80), hp("example.com", 80));
        assert_eq!(split_host_port("[::1]:9000", 80), hp("::1", 9000));
        assert_eq!(split_host_port("[::1]", 80), hp("::1", 80));
        assert_eq!(split_host_port(":80", 80), None);
        assert_eq!(split_host_port("host:notaport", 80), None);
    }

    async fn roundtrip(proxy: SocketAddr, request: String) -> String {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn allows_listed_host_injects_loopback_credential_and_denies_others() {
        // Upstream echoes the request head back as the response body.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let (head, _) = read_head(&mut s).await.unwrap();
                let body = String::from_utf8(head).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let rules = Rules {
            allow: vec!["127.0.0.1".into()],
            creds: vec![(
                "127.0.0.1".into(),
                "Authorization".into(),
                "Bearer gateway-key".into(),
            )],
            audit: AuditLogger::disabled(),
        };
        let proxy = EgressProxy::start_resolved(rules, Subnet::LOOPBACK)
            .await
            .unwrap();

        // The proxy replaces the client's header with the configured credential.
        let ok = roundtrip(
            proxy.addr(),
            format!(
                "GET http://{up_addr}/v1/models HTTP/1.1\r\nHost: {up_addr}\r\nAuthorization: Bearer client\r\n\r\n"
            ),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.contains("GET /v1/models HTTP/1.1"), "{ok}");
        assert!(ok.contains("Connection: close"), "{ok}");
        assert!(ok.contains("Authorization: Bearer gateway-key"), "{ok}");
        assert!(!ok.contains("Bearer client"), "{ok}");

        let denied = roundtrip(
            proxy.addr(),
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".into(),
        )
        .await;
        assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
    }
}
