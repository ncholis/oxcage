# Changes

## 0.2.2 (2026-12-25)

- Streaming: restore placeholders split across events in `/v1/messages`, `/v1/responses` and chat tool-call arguments. They reached the client unrestored before.
- MCP: apply the tool filter, `mcp.pin_file` and `mcp.scan` to `mcp.upstream` replies sent as an event stream. They passed uninspected before.
- Sandbox: `backend = "container"` with `allow_net_hosts` now enforces the allowlist through the egress proxy. Such runs had open network access before. Runtimes where it cannot be enforced (Docker Desktop, Podman) now refuse the run.
- Document contribution, security reporting, support and branding for oxcage.
