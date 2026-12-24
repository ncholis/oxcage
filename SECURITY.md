# Security

## What oxcage is for

oxcage sits between an AI agent and what it touches. It reduces the damage a
confused or prompt-injected agent can do. It is not a hardened multi-tenant
isolation boundary, and it does not make untrusted code safe to run next to
secrets you care about on a shared machine.

Assumed attacker: the model or a prompt injection steering it. The agent's
host, the operator and the config file are trusted.

## What it enforces

| Area | Protection | Where it is enforced |
|------|------------|----------------------|
| LLM traffic | PII and secrets replaced by placeholders before any provider sees them; originals restored in the response | Gateway, regex detectors |
| MCP | Tool allow/deny globs, argument rules (`[[mcp.rules]]`), pinned tool definitions (`mcp.pin_file`), operator approval for risky tools (`mcp.require_approval`), heuristic injection scan of tool definitions and results (`mcp.scan`) | Gateway |
| Spend | Token and USD budgets, requests per minute, per key | Gateway, in memory (optionally saved to `budget.state_file`) |
| Sandbox filesystem | Linux: `pivot_root` into a minimal root (workdir, `/tmp`, read-only system dirs). macOS: Seatbelt write and credential-directory rules. Windows: AppContainer when no hosts are allowed, otherwise only an ephemeral workdir | Kernel (Linux, macOS) |
| Sandbox network | Linux: private network namespace; the only route out is a bridge to the egress allowlist proxy. macOS: Seatbelt allows only the proxy port. Windows: AppContainer without capabilities (no network) when no hosts are allowed; with allowed hosts, proxy variables only, so a client that ignores them is not stopped | Kernel (Linux, macOS) |
| Sandbox resources | Linux: `RLIMIT_DATA`, seccomp denylist, `no_new_privs`. Windows: Job Object memory and process limits. macOS: timeout only | Kernel |
| Audit | JSONL log with a SHA-256 hash chain (`oxcage audit --verify`) and optional rotation | oxcage |

`oxcage sandbox run -v` and every MCP sandbox result list the layers that
actually applied.

## Known limits

- **Redaction is pattern based.** A secret the detectors do not recognise, or one
  split across fields, reaches the provider. Detectors for NIK and phone numbers
  have false positives and negatives. Images and other non-text fields are not
  scanned.
- **MCP argument rules are glob matches on strings.** They do not understand
  paths, URLs or shell syntax: `*..*` is a blunt guard against traversal, and a
  tool that interprets its arguments differently from the rule can still be
  abused. Pinning is trust-on-first-use: a tool that is malicious from the first
  listing is pinned as is.
- **The injection scan is a tripwire.** It matches common English phrasings (ignore previous instructions, `<IMPORTANT>`, hidden characters, exfiltration verbs). A paraphrase, another language or text split across fields passes. Treat a hit as a signal; do not rely on a miss.
- **Approvals protect only if the agent cannot reach the admin key.** `gateway.admin_key_env` must live in the operator's environment, not the agent's. An approval binds the tool name and exact arguments, is single use and expires after 10 minutes; it does not judge what the tool does.
- **The response cache keys on the redacted request and the budget key.** Responses are stored in memory as the provider sent them (placeholders, not original values). It is off by default.
- **The audit hash chain detects edits and removals in the middle of a log.** It
  does not detect truncation at the tail or replacement of the whole file; ship the
  log somewhere the agent host cannot write if that matters.
- **Windows sandbox is weaker when hosts are allowed.** Without allowed hosts the command runs in an AppContainer (no network, limited files). With `allow_net_hosts` it falls back to a Job Object: no filesystem or network isolation, so a hostile program can read what the user can read and connect anywhere. An AppContainer profile is created and removed per run; a crash can leave a stale one in the user registry. Use Linux for untrusted code that needs the network, or `backend = "container"` when it needs none.
- **The container backend filters egress only on a Linux Docker engine.** With `allow_net_hosts` the container joins an internal network and reaches the host's address on it, where the egress proxy listens. It can also reach other host services that listen on all interfaces. Where the proxy cannot listen on that network (Docker Desktop, Podman) the run is refused. Keep Docker current: engines without the fix for CVE-2024-29018 can forward DNS queries from internal networks.
- **Linux requires unprivileged user namespaces.** If the host forbids them (for
  example AppArmor on recent Ubuntu), `auto` and `native` refuse to run rather than
  run unisolated. There is no `/proc` inside the sandbox. The seccomp filter is a
  denylist.
- **macOS relies on `sandbox-exec`,** which Apple has deprecated. It has no memory or process limit: Darwin does not enforce `RLIMIT_DATA` or `RLIMIT_AS` reliably and `RLIMIT_NPROC` counts the whole user, so only the timeout and a core-dump ban apply.
- **Same-user kernel exploits are out of scope.** A kernel bug reachable from the
  sandbox defeats every layer above.
- **stdio MCP servers are not sandboxed.** A `command` in `[[mcp.servers]]` runs as the oxcage user with a scrubbed environment; you are trusting that program. oxcage polices what the agent sends it and what comes back, not what the server does on the host.
- **State is not shared between gateway processes.** Budgets and rate limits are
  per process.
- **Client keys are compared in constant time, but there is no rate limiting on
  failed authentication** and no TLS: bind to loopback or put a TLS proxy in front.

## Testing

Unit and end-to-end tests run in CI on Linux, macOS and Windows. `fuzz/` holds cargo-fuzz targets for the redactor, glob matching and the injection scan; the `Fuzz` workflow runs them weekly. A fuzz crash is a bug to report.

## Reporting a vulnerability

Please report privately through GitHub Security Advisories on
<https://github.com/oxcorp-id/oxcage/security/advisories/new> rather than a public
issue. Include the version, platform, the config involved and the steps to
reproduce. A sandbox escape, a way to bypass redaction or the MCP policy with a
config that should have blocked it, or an audit-chain bypass is in scope.
