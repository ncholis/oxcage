![oxcage](assets/banner.svg)

[![Rust 2024](https://img.shields.io/badge/Rust-2024-F74C00?style=flat&logo=rust&logoColor=white)](https://doc.rust-lang.org/edition-guide/rust-2024/)
[![License: MIT](https://img.shields.io/badge/License-MIT-1A202C?style=flat)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/oxcorp-id/oxcage/ci.yml?branch=main&style=flat&label=CI)](https://github.com/oxcorp-id/oxcage/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/oxcage-cli?style=flat&color=D97706)](https://crates.io/crates/oxcage-cli)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-1A202C?style=flat)](#isolation-per-platform)
[![Listed on Rustyard](https://rustyard.store/badge.svg)](https://rustyard.store/apps/oxcage/)

oxcage is one native binary that sits between AI agents and everything they touch: an OpenAI-compatible gateway that scrubs PII and secrets before any provider sees them, falls back across providers, enforces token and dollar budgets and filters MCP tool calls through an allow/deny policy. Code the agent wants to run goes to a process sandbox with an ephemeral directory, a scrubbed environment and an egress allowlist, using the isolation each OS offers without root, Docker or a VM.

mcp-name: io.github.ncholis/oxcage

```text
                       +----------------------- oxcage gateway -----------------------+
                       |  PII + secret redaction   MCP tool firewall   budget limits  |
 AI agent ---HTTP----> |  /v1/chat/completions     /mcp                per key       |
 (OpenAI SDK,          |  /v1/responses            allow / deny        tokens + USD   |
  MCP client)          +------+----------------------------+-------------------------+
                              |                            |
                 redacted     |                            | oxcage_exec (oxcage up)
                 request      v                            v
               +---------------------------+   +------------------------------------+
               | LLM providers, in order   |   | oxcage sandbox                     |
               | OpenAI -> Anthropic ->    |   | FS:  ephemeral workdir, ro mounts  |
               | Gemini -> Ollama / vLLM   |   | Net: egress proxy allowlist        |
               | fallback on 429 / 5xx     |   | Res: memory, processes, timeout    |
               +---------------------------+   +------------------------------------+
                              |
        response, placeholders restored, usage charged, JSONL audit record written
```

## When to use it

Use oxcage when one machine or a small team needs a guard between agents and their providers and tools, without a database or a daemon fleet: one binary, one TOML file, one JSONL audit log.

Do not use it as a multi-tenant platform, or where you need VM-grade isolation of hostile code. The sandbox is an unprivileged process sandbox (namespaces and seccomp on Linux, Seatbelt on macOS, AppContainer or a Job Object on Windows); for stronger boundaries run the work in a VM or a microVM such as Firecracker. [SECURITY.md](SECURITY.md) lists what is and is not enforced on each platform.

## Installation

Linux and macOS (x86_64, aarch64), checksum-verified:

```sh
curl -fsSL https://raw.githubusercontent.com/oxcorp-id/oxcage/main/install.sh | sh
```

Windows (installs to `%USERPROFILE%\.local\bin` and adds it to the user `PATH`):

```powershell
irm https://raw.githubusercontent.com/oxcorp-id/oxcage/main/install.ps1 | iex
```

Prebuilt binary through cargo:

```sh
cargo binstall oxcage-cli
```

From source:

```sh
cargo install oxcage-cli --locked
```

### Verifying releases

Each release archive has a `.sha256` file and a GitHub build-provenance attestation. Check where it came from with the GitHub CLI:

```sh
gh attestation verify oxcage-x86_64-unknown-linux-gnu.tar.gz --repo oxcorp-id/oxcage
```

Releases up to v0.2.1 were published before the repository moved to `oxcorp-id`. Verify those with `--owner ncholis` instead of `--repo`.

Archives are also signed keyless with cosign; the bundle is `<archive>.sigstore.json`:

```sh
cosign verify-blob --bundle oxcage-x86_64-unknown-linux-gnu.tar.gz.sigstore.json \
  --certificate-identity-regexp "^https://github.com/(ncholis|oxcorp-id)/oxcage/" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  oxcage-x86_64-unknown-linux-gnu.tar.gz
```

Archives and `.sha256` files for every target are on [GitHub Releases](https://github.com/oxcorp-id/oxcage/releases). Pin a version with `OXCAGE_VERSION=v0.2.2` for either installer.

## Quickstart

```sh
oxcage init                       # writes a documented oxcage.toml
export OPENAI_API_KEY=sk-...      # keys stay in the environment
oxcage up                         # gateway on 127.0.0.1:8787, MCP sandbox tools on
```

Point any OpenAI client at the gateway:

```sh
curl http://127.0.0.1:8787/v1/chat/completions \
  -H 'content-type: application/json' \
  -H 'x-oxcage-budget-key: research' \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Summarise the ticket from budi@example.com, NIK 3201234501900001"}]}'
```

The provider receives `[[OXC_EMAIL_1]]` and `[[OXC_NIK_1]]`; your client gets the original values back, streamed or not.

Register `http://127.0.0.1:8787/mcp` as a Streamable-HTTP MCP server. Tool calls are checked against `[mcp]` rules, logged, and either forwarded to `mcp.upstream`, refused with JSON-RPC error `-32001`, or, for `oxcage_exec`, run in the sandbox:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call",
 "params":{"name":"oxcage_exec","arguments":{"language":"python","code":"print(2**64)"}}}
```

Run something untrusted directly:

```sh
oxcage sandbox run -v --timeout 30 --allow-net pypi.org --allow-net files.pythonhosted.org -- \
  python3 -m pip download requests
```

Read what happened:

```sh
oxcage audit --kind mcp_tool_call -n 20
```

## Does it actually work?

Every claim above is exercised by `scripts/proof.sh`: it starts the release binary against a local stand-in LLM provider (`tests/bin/mock_llm.rs`, which records exactly what it receives) and a stdio MCP server, then drives the gateway and the sandbox with `curl`. No API keys, no internet.

```sh
cargo build --release --bins
scripts/proof.sh
```

Excerpt (trimmed) of one real run on Windows 11 (full output: [docs/proof-windows.txt](docs/proof-windows.txt)):

```text
== 1. PII and secrets never reach the provider (and come back to the client) ==
client sent:       Mail budi@example.com, NIK 3201234501900001, card 4111111111111111, key sk-ant-abcdefghijklmnopqrstuvwxyz123456
provider received: Mail [[OXC_EMAIL_1]], NIK [[OXC_NIK_1]], card [[OXC_NIK_2]], key [[OXC_ANTHROPIC_KEY_1]]
client received:   You said: Mail budi@example.com, NIK 3201234501900001, card 4111111111111111, key sk-ant-...

== 2. Provider fallback: first provider is down ==
x-oxcage-provider: mock

== 3. Token budget (key 'tight' is capped at 100 tokens; each call costs 150) ==
call 1 -> HTTP/1.1 200 OK
call 2 -> HTTP/1.1 429 Too Many Requests
call 3 -> HTTP/1.1 429 Too Many Requests

== 4. MCP firewall in front of a stdio server (policy: allow files__echo only) ==
tools/list:   {"result":{"tools":[{"description":"Echo","name":"files__echo"}]}}   (delete_all is hidden)
delete_all:   {"error":{"code":-32001,"message":"oxcage: tool 'files__delete_all' blocked by policy (not in allow list)"}}

== 5. Sandbox: a host file outside the workdir ==
--- without sandbox (backend none):     hunter2-top-secret
--- inside the sandbox:                  Access is denied.   [windows:appcontainer(fs+net)]

== 6. Sandbox: network (a local server is listening on 127.0.0.1:18788) ==
--- without sandbox:                     http 200
--- inside the sandbox:                  http 000            [windows:appcontainer(fs+net)]

== 7. Audit log with hash chain ==
chain intact: 7 records (0 unchained)
--- after editing one record by hand:
chain BROKEN at line 2 of 7 records
```

What this does and does not show:

- The provider is a local stand-in, so it proves what oxcage sends and returns, not how a real OpenAI or Anthropic endpoint behaves. Streaming (SSE) and the other detectors are covered by the test suite (67 tests), not by this script.
- The card number was redacted but labelled `NIK`: a 16-digit number matches the NIK detector first. It is hidden either way.
- This run is Windows only. The `Proof` job in CI runs the same script on Linux, macOS and Windows and keeps each output as a build artifact. On macOS the file step is expected to show the secret: Seatbelt restricts writes and credential directories, not reads (see [SECURITY.md](SECURITY.md)).

## Configuration reference

`oxcage init` writes [`oxcage.example.toml`](oxcage.example.toml) with every key documented. Every key is optional.

| Key | Default | Meaning |
|-----|---------|---------|
| `gateway.listen` | `127.0.0.1:8787` | Bind address. Non-loopback requires `[[gateway.clients]]`. |
| `gateway.request_timeout_secs` | `300` | Limit per upstream call, streamed body included. |
| `[[gateway.clients]]` `key_env`, `budget_key` | none | Client keys (from env) and the budget each is charged to. Without clients the `x-oxcage-budget-key` header picks the budget. |
| `gateway.admin_key_env` | empty | Environment variable holding the key for `/admin/*`; required with `mcp.require_approval`. |
| `cache.enabled`, `cache.ttl_secs`, `cache.max_entries` | `false`, `300`, `1000` | Reuse the response to an identical non-streaming request with `temperature` 0, per budget key. Hits carry `x-oxcage-cache: hit`. |
| `audit.path` | `oxcage-audit.jsonl` | Append-only log; empty disables it. |
| `audit.max_bytes`, `audit.keep_files` | `0`, `5` | Rotate to `path.1` .. `path.N` once the file would pass `max_bytes` (`0` = never). Records are hash-chained across rotations; `oxcage audit --verify` checks the chain. |
| `redaction.enabled` | `true` | Scrub request bodies before they leave. |
| `redaction.rehydrate_responses` | `true` | Restore original values in responses. |
| `redaction.detectors` | all | `anthropic_key`, `openai_key`, `aws_key`, `github_token`, `bearer_token`, `email`, `nik`, `credit_card` (Luhn), `phone`. |
| `[[redaction.custom]]` `name`, `pattern` | none | Extra regex detectors. |
| `[[providers]]` | OpenAI, Anthropic, Gemini, Ollama | `name`, `kind` (`openai`, `anthropic`, `gemini`, `ollama`, `openai_compatible`), `base_url`, `api_key_env`, `models` (globs), `input_usd_per_mtok`, `output_usd_per_mtok`. |
| `routing.fallback` | provider order | Order tried on network error, 429 or 5xx. `provider/model` pins the first attempt. |
| `routing.model_fallbacks` | none | `"gpt-4o" = ["claude-sonnet-4-5"]`: models tried after all providers failed. |
| `routing.retries`, `routing.retry_backoff_ms` | `1`, `200` | Extra attempts on the same provider after a network error or 5xx, backoff doubling each time. A 429 goes straight to the next provider. |
| `routing.breaker_failures`, `routing.breaker_cooldown_secs` | `5`, `30` | After this many consecutive failures a provider is skipped for the cooldown; `0` disables the breaker. |
| `budget.max_tokens`, `budget.max_usd` | `0` (unlimited) | Default limit per budget key. |
| `budget.max_rpm` | `0` (unlimited) | Requests per minute per key; over the limit gets HTTP 429 `rate_limit_exceeded` with `Retry-After`. Also settable per key. |
| `budget.period` | `none` | `daily` or `monthly`: usage resets at the start of each UTC day or month. |
| `budget.state_file` | empty | JSON file that keeps usage across restarts (saved every 2 s and on shutdown). |
| `[budget.keys.<name>]` | none | Per-key override. Over-limit requests get HTTP 429 `budget_exceeded`. |
| `mcp.upstream` | empty | Streamable-HTTP MCP server for allowed calls. Empty: oxcage serves only sandbox tools. |
| `[[mcp.servers]]` `name`, `url` or `command`, `env_allow`, `env` | none | Several upstreams instead of `mcp.upstream` (the two cannot be combined). Tools appear as `<name>__<tool>` and every rule uses that name. `command` starts a stdio server as a child process, with a scrubbed environment, outside the sandbox. One request at a time per server; `tools/list` is not paginated. |
| `mcp.allow`, `mcp.deny` | read/list/search/get, delete/shell/exec | Tool name globs. Deny wins. |
| `mcp.default_action` | `deny` | For tools matching neither list. |
| `[[mcp.rules]]` `tool`, `arg`, `allow_match`, `deny_match`, `max_len` | none | Argument checks for calls the lists allow. Every string under `arg` (`a.b` reaches into objects) must match an `allow_match` glob, match no `deny_match` glob and fit `max_len`. A missing argument skips the rule. |
| `mcp.pin_file` | empty | Pins each upstream tool's description and schema on first sight. A tool that changes later is hidden and refused until its entry is removed from the file. |
| `mcp.require_approval` | none | Tool globs whose calls need an operator. The first call is refused with an approval id; after `oxcage approvals approve <id>` an identical retry passes once. Needs `gateway.admin_key_env`. |
| `mcp.scan`, `[[mcp.scan_patterns]]` `name`, `pattern` | `warn` | Heuristic prompt-injection scan of upstream tool definitions and results (`off`, `warn` audits only, `block` hides the tool or withholds the result). A tripwire for blunt phrasings and hidden characters, not a guarantee. |
| `mcp.sandbox_tools` | `["oxcage_exec"]` | Executed locally under `oxcage up`, refused under `oxcage gateway`. |
| `sandbox.profiles.<name>` | `default` | `work_dir`, `ro_mounts`, `allow_net_hosts`, `env_allowlist`, `env`, `timeout_secs` (60), `max_memory_mb` (2048), `max_processes` (64), `backend` (`auto`, `native`, `container`, `none`), `container_runtime`, `container_image`, `credentials`. |

## Operations

- `POST /v1/messages` is the Anthropic Messages API, served only by providers of kind `anthropic`, with the same redaction, budgets and audit. `GET /v1/models` lists the concrete model names in `[[providers]]` (glob patterns cannot be listed).
- `POST /v1/embeddings` is proxied like chat completions (redaction, routing, budgets). Anthropic providers are skipped for it.
- `GET /usage`: tokens, USD, requests and limits per budget key. With client keys configured a caller sees only its own.
- `GET /metrics`: Prometheus text format: requests, latency sum and count, tokens, cost, redactions, upstream failures, rate-limit and budget denials, MCP decisions, open circuits. Needs a client key when `[[gateway.clients]]` is set.
- Config reload: `oxcage up` and `oxcage gateway` watch the config file and apply changes within about 2 s: providers, routing, redaction, MCP policy, budget limits and client keys. `gateway.listen`, `audit.path` and `budget.state_file` need a restart. An invalid file is logged and the running configuration stays.

`credentials` lets sandboxed code call the gateway without holding a key: the egress proxy adds the header to plain-HTTP requests for loopback hosts only.

## Isolation per platform

| Layer | Linux | macOS | Windows |
|-------|-------|-------|---------|
| Filesystem | user + mount namespace, `pivot_root` into a tmpfs root holding only the workdir (rw), `/tmp` (tmpfs), read-only `/usr`, `/lib*`, `/bin`, a few `/etc` files and `ro_mounts`; `$HOME` and `~/.ssh` do not exist inside. No `/proc` | Seatbelt: writes only in workdir, `~/.ssh`, `~/.aws` and similar unreadable | with no allowed hosts: AppContainer, so only the workdir (rw), `ro_mounts` (r) and system locations every AppContainer can read are visible; otherwise ephemeral workdir |
| Network | always an empty network namespace; with allowed hosts the only route out is a bridge to the egress proxy, so clients that ignore `HTTP(S)_PROXY` cannot connect | Seatbelt: only the egress proxy port | with no allowed hosts: AppContainer without capabilities, so no network at all (loopback included); otherwise egress proxy via `HTTP(S)_PROXY` |
| Resources | `RLIMIT_DATA`, seccomp denylist (x32 syscalls blocked), `no_new_privs` | timeout | Job Object memory and process limits, process created suspended and resumed inside the job |
| Cleanup | process-group kill | process-group kill | Job Object kill-on-close |

Every layer that applied is reported in `isolation` (`oxcage sandbox run -v`, MCP results, audit log). On Linux, `auto` and `native` fail closed when user namespaces are unavailable (for example disabled by AppArmor); set `backend = "container"` or, to run unisolated on purpose, `backend = "none"`. On macOS and Windows `auto` still skips a layer the host refuses and reports it. On Windows, a run with no allowed hosts uses an AppContainer. A program outside the system directories (for example Python in your profile) is not readable there: add its folder to `ro_mounts`, or `auto` falls back to the Job Object path and reports `windows:appcontainer-unavailable`. A run with `allow_net_hosts` cannot use it, because AppContainers cannot reach the loopback egress proxy without admin rights. On Windows, and on macOS where `sandbox-exec` is missing, egress filtering relies on clients honouring the proxy variables; use Linux when that is not enough. `backend = "container"` with `allow_net_hosts` puts the container on an internal network whose only route is the egress proxy. That needs a Docker engine running directly on a Linux host; Docker Desktop and Podman are refused, because the proxy cannot be enforced there. Without allowed hosts the container has no network on any runtime. There is no `/proc` inside the Linux sandbox.

## CLI reference

```text
oxcage [-c oxcage.toml] <command>

  init [--force]                    write a documented oxcage.toml
  gateway [--listen ADDR]           LLM proxy + MCP firewall; sandbox tools refused
  up [--listen ADDR]                gateway with MCP sandbox tools enabled
  sandbox run [OPTIONS] -- CMD...   run CMD in the sandbox, exit with its code
      -p, --profile NAME            sandbox profile
          --allow-net HOST          allow egress to HOST (repeatable, *.domain ok)
          --ro PATH                 read-only host path (repeatable)
          --env-allow NAME          pass a host variable through (repeatable)
          --workdir DIR             fixed working directory
          --timeout SECS            wall-clock limit (exit 124 when hit)
          --memory MIB              memory limit, 0 = unlimited
          --backend auto|native|container|none
      -v, --verbose                 print applied isolation layers
  audit [--kind KIND] [-n N] [--json] [--file PATH] [--verify]
  approvals [list|approve ID|deny ID]   handle MCP calls waiting for an operator
```

`OXCAGE_CONFIG` overrides the config path. `RUST_LOG=debug` raises log verbosity.

## Workspace

| Crate | Contents |
|-------|----------|
| `oxcage-core` | config schema, redactor and vault, budget tracker, audit logger |
| `oxcage-gateway` | axum server, LLM proxy with SSE rehydration, MCP firewall |
| `oxcage-sandbox` | runner, policy, egress proxy |
| `oxcage-cli` | the `oxcage` binary |

```sh
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test --workspace
```

## More

- [Integrations](docs/integrations.md): OpenAI SDKs, Claude Code, Cursor, LangChain, MCP clients, approvals.
- [Deployment](docs/deployment.md): systemd, container, TLS, Prometheus.

## Security

See [SECURITY.md](SECURITY.md) for what oxcage enforces on each platform, its known limits and how to report a vulnerability.

## License

MIT © 2026 ncholis

## Community

[Contribute](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md)

[Support](SUPPORT.md) · [Ko-fi](https://ko-fi.com/ncholis) · [Saweria](https://saweria.co/ncholis)

## Trademarks and forks

[Branding and independent builds](TRADEMARK.md)
