# Integrations

oxcage speaks the OpenAI wire format, the Anthropic Messages format and Streamable-HTTP MCP, so most tools need only a base URL. The examples assume `oxcage up` on `127.0.0.1:8787`.

If `[[gateway.clients]]` is set, give each tool its own key as the bearer token. Otherwise pick the budget with the `x-oxcage-budget-key` header.

## OpenAI SDKs

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8787/v1", api_key="unused",
                default_headers={"x-oxcage-budget-key": "research"})
```

```ts
const client = new OpenAI({ baseURL: "http://127.0.0.1:8787/v1", apiKey: "unused" });
```

`api_key` can be any string when no client keys are configured; the provider keys stay in oxcage's environment.

## Claude Code

Claude Code talks the native Messages API. Point it at the gateway and add the MCP endpoint:

```sh
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
export ANTHROPIC_AUTH_TOKEN=unused          # or a [[gateway.clients]] key
claude mcp add --transport http oxcage http://127.0.0.1:8787/mcp
```

`/v1/messages` is served only by providers of kind `anthropic`; the request is redacted, accounted and audited like any other.

## Cursor and other OpenAI-compatible editors

Set the OpenAI base URL override to `http://127.0.0.1:8787/v1` and use a model name from `GET /v1/models`.

## LangChain

```python
from langchain_openai import ChatOpenAI
llm = ChatOpenAI(model="gpt-4o-mini", base_url="http://127.0.0.1:8787/v1", api_key="unused")
```

## MCP clients

Register `http://127.0.0.1:8787/mcp` as a Streamable-HTTP server. Set `mcp.upstream` (or several `[[mcp.servers]]`, HTTP or stdio, exposed as `<name>__<tool>`) to the real server(s); oxcage then filters `tools/list`, checks every `tools/call` against `mcp.allow`, `mcp.deny`, `[[mcp.rules]]`, `mcp.require_approval` and the injection scan, and writes one audit record per call.

### Approving risky tools

```toml
[gateway]
admin_key_env = "OXCAGE_ADMIN_KEY"   # export it in the operator's shell, not the agent's

[mcp]
allow = ["read_*", "delete_*"]
require_approval = ["delete_*"]
```

The first `delete_repo` call fails with the id of a pending approval. The operator runs:

```sh
oxcage approvals                # list what waits
oxcage approvals approve ap-1a2b3c4d
```

An identical retry then passes once. A different argument needs its own approval, and approvals expire after 10 minutes. The agent must not hold `OXCAGE_ADMIN_KEY`, or it can approve itself.
