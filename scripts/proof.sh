#!/usr/bin/env bash
# Runs oxcage for real against a local stand-in LLM provider and a stdio MCP server,
# and prints what happened. No API keys, no internet. Works on Linux, macOS and
# Git Bash on Windows.
#
#   cargo build --release --bins && scripts/proof.sh | tee proof-output.txt
set -u
cd "$(dirname "$0")/.."
EXE=""; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=".exe"; export MSYS_NO_PATHCONV=1 ;; esac
BIN=target/release
OX="$BIN/oxcage$EXE"; LLM="$BIN/mock_llm$EXE"; MCP="$BIN/mock_mcp_stdio$EXE"
for f in "$OX" "$LLM" "$MCP"; do [ -x "$f" ] || { echo "missing $f: run cargo build --release --bins" >&2; exit 2; }; done

winpath() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi }
# Mixed C:/... form on Windows, so bash and native programs agree on the path.
WORK=$(winpath "$(mktemp -d)"); GW=18787; LP=18788
W=$WORK
cleanup() { kill "$GW_PID" "$LLM_PID" 2>/dev/null; wait 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

cat > "$WORK/oxcage.toml" <<TOML
[gateway]
listen = "127.0.0.1:$GW"
[audit]
path = "$W/audit.jsonl"
[routing]
fallback = ["down", "mock"]
retries = 0
[[providers]]
name = "down"
kind = "openai_compatible"
base_url = "http://127.0.0.1:1/v1"
models = ["gpt-*"]
[[providers]]
name = "mock"
kind = "openai_compatible"
base_url = "http://127.0.0.1:$LP/v1"
models = ["gpt-*"]
input_usd_per_mtok = 1.0
output_usd_per_mtok = 2.0
[budget.keys.tight]
max_tokens = 100
[mcp]
allow = ["files__echo"]
[[mcp.servers]]
name = "files"
command = ["$(winpath "$PWD/$MCP")"]
TOML

"$LLM" "$LP" "$W/provider-saw.log" & LLM_PID=$!
"$OX" -c "$W/oxcage.toml" gateway 2>"$WORK/gateway.log" & GW_PID=$!
for _ in $(seq 1 50); do curl -s -m 2 "http://127.0.0.1:$GW/usage" >/dev/null 2>&1 && break; sleep 0.2; done

h() { printf '\n== %s ==\n' "$1"; }
chat() { # key, text
  curl -s -D "$WORK/h.txt" -H "x-oxcage-budget-key: $1" -H 'content-type: application/json' \
    -d "{\"model\":\"gpt-demo\",\"messages\":[{\"role\":\"user\",\"content\":\"$2\"}]}" \
    "http://127.0.0.1:$GW/v1/chat/completions"; }
rpc() { curl -s -H 'content-type: application/json' -d "$1" "http://127.0.0.1:$GW/mcp"; }

h "version"; "$OX" --version
echo "host: $(uname -s) $(uname -m)"

h "1. PII and secrets never reach the provider (and come back to the client)"
MSG='Mail budi@example.com, NIK 3201234501900001, card 4111111111111111, key sk-ant-abcdefghijklmnopqrstuvwxyz123456'
echo "client sent:      $MSG"
RESP=$(chat research "$MSG")
echo "provider received: $(sed 's/.*"content":"\([^"]*\)".*/\1/' "$WORK/provider-saw.log" | tail -1)"
echo "client received:   $(echo "$RESP" | sed 's/.*"content":"\([^"]*\)".*/\1/')"

h "2. Provider fallback: first provider is down"
grep -i '^x-oxcage-provider' "$WORK/h.txt" | tr -d '\r'
head -1 "$WORK/h.txt" | tr -d '\r'

h "3. Token budget (key 'tight' is capped at 100 tokens; each call costs 150)"
for i in 1 2 3; do chat tight "hello $i" >/dev/null; echo "call $i -> $(head -1 "$WORK/h.txt" | tr -d '\r')"; done
curl -s "http://127.0.0.1:$GW/v1/chat/completions" -H 'x-oxcage-budget-key: tight' -H 'content-type: application/json' \
  -d '{"model":"gpt-demo","messages":[{"role":"user","content":"x"}]}' | sed 's/^/body: /'; echo
echo "usage:"; curl -s "http://127.0.0.1:$GW/usage"; echo

h "4. MCP firewall in front of a stdio server (policy: allow files__echo only)"
echo "tools/list:   $(rpc '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')"
echo "echo:         $(rpc '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"files__echo","arguments":{}}}')"
echo "delete_all:   $(rpc '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"files__delete_all","arguments":{}}}')"

h "5. Sandbox: a host file outside the workdir"
mkdir -p "$WORK/secret"; echo "hunter2-top-secret" > "$WORK/secret/key.txt"
SECRET=$(winpath "$WORK/secret/key.txt")
if [ -n "$EXE" ]; then SHOW=(cmd /C type "$(echo "$SECRET" | tr / '\\')"); else SHOW=(cat "$SECRET"); fi
echo "--- without sandbox (backend none):"
"$OX" sandbox run --backend none -- "${SHOW[@]}" 2>&1 | sed 's/^/  /'
echo "--- inside the sandbox:"
"$OX" sandbox run -v -- "${SHOW[@]}" 2>&1 | sed 's/^/  /'; echo "  exit code: ${PIPESTATUS[0]}"

h "6. Sandbox: network (a local server is listening on 127.0.0.1:$LP)"
echo "--- without sandbox:"
"$OX" sandbox run --backend none -- curl --noproxy '*' -s -m 5 -o /dev/null -w 'http %{http_code}\n' "http://127.0.0.1:$LP/" 2>&1 | sed 's/^/  /'
echo "--- inside the sandbox:"
"$OX" sandbox run -v -- curl --noproxy '*' -s -m 5 -o /dev/null -w 'http %{http_code}\n' "http://127.0.0.1:$LP/" 2>&1 | sed 's/^/  /'

h "7. Audit log with hash chain"
"$OX" -c "$W/oxcage.toml" audit -n 5 | cut -c1-170
"$OX" -c "$W/oxcage.toml" audit --verify
echo "--- after editing one record by hand:"
sed '1s/research/mallory/' "$WORK/audit.jsonl" > "$WORK/audit.new" && mv "$WORK/audit.new" "$WORK/audit.jsonl"
"$OX" -c "$W/oxcage.toml" audit --verify

exit 0
