# Deployment

oxcage is one binary and one TOML file. It keeps no database: state is the audit log and, if you set it, `budget.state_file` and `mcp.pin_file`.

## Before exposing it

- A non-loopback `gateway.listen` is refused unless `[[gateway.clients]]` is set. Give each client its own key and `budget_key`.
- oxcage serves plain HTTP. Put TLS in front (Caddy, nginx, a cloud load balancer) when it leaves the host.
- Keep provider keys in the service's environment, never in `oxcage.toml`.
- Put `audit.path`, `budget.state_file` and `mcp.pin_file` on persistent storage and back them up. `oxcage audit --verify` checks the audit chain.

## systemd (Linux)

```ini
# /etc/systemd/system/oxcage.service
[Unit]
Description=oxcage gateway
After=network-online.target

[Service]
User=oxcage
EnvironmentFile=/etc/oxcage/env
ExecStart=/usr/local/bin/oxcage -c /etc/oxcage/oxcage.toml gateway
WorkingDirectory=/var/lib/oxcage
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/oxcage

[Install]
WantedBy=multi-user.target
```

`/etc/oxcage/env` holds `OPENAI_API_KEY=...` and the client keys. Use `gateway` unless agents need `oxcage_exec`; `up` runs sandbox tools as the service user, so keep that user unprivileged. The unit above allows user namespaces; a profile that forbids them makes `up` refuse to run sandbox tools.

## Container

oxcage has no official image. A minimal one:

```dockerfile
FROM debian:bookworm-slim
ADD https://github.com/oxcorp-id/oxcage/releases/download/v0.2.2/oxcage-x86_64-unknown-linux-gnu.tar.gz /tmp/o.tgz
RUN tar -xzf /tmp/o.tgz -C /usr/local/bin oxcage && rm /tmp/o.tgz
USER 65534
ENTRYPOINT ["oxcage", "-c", "/etc/oxcage/oxcage.toml", "gateway", "--listen", "0.0.0.0:8787"]
```

Docker's default seccomp profile blocks the namespaces `oxcage up` needs, so run `gateway` only in a container, or `up` on a host. Verify the archive before you bake it in; see [Verifying releases](../README.md#verifying-releases).

## Prometheus

```yaml
scrape_configs:
  - job_name: oxcage
    authorization: { credentials: <client key> }   # when [[gateway.clients]] is set
    static_configs: [{ targets: ["oxcage:8787"] }]
```

Useful alerts: `oxcage_circuit_open > 0`, `rate(oxcage_upstream_failures_total[5m])`, `rate(oxcage_budget_denied_total[1h])`, and any increase of `oxcage_mcp_injection_total`.

## Upgrading the config

Every key is optional and unknown keys are rejected, so a typo fails at load. Compare your file with `oxcage.example.toml` after an upgrade. A running gateway applies most edits within about 2 s; an invalid file is logged and ignored.
