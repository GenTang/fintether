#!/usr/bin/env bash
# Legacy bearer MCP (streamable HTTP) helpers for CI and remote-control e2e.
# Usage: export MCP_HTTP_BASE MCP_BEARER, then source this file.
# Requires: MCP_HTTP_BASE (e.g. http://127.0.0.1:PORT), MCP_BEARER (>=32 bytes in production)
set -euo pipefail

MCP_RPC_ID=0

mcp_require_env() {
  if [[ -z "${MCP_HTTP_BASE:-}" || -z "${MCP_BEARER:-}" ]]; then
    echo "mcp-legacy-jsonrpc: set MCP_HTTP_BASE and MCP_BEARER before calling MCP helpers" >&2
    return 1
  fi
}

mcp_url() {
  mcp_require_env
  echo "${MCP_HTTP_BASE%/}/mcp"
}

mcp_next_id() {
  MCP_RPC_ID=$((MCP_RPC_ID + 1))
  echo "$MCP_RPC_ID"
}

mcp_post() {
  local method="$1"
  local params="${2:-{}}"
  local id url body http_code
  id="$(mcp_next_id)"
  url="$(mcp_url)"
  body="$(mktemp)"
  http_code="$(
    curl -sS -o "$body" -w "%{http_code}" \
      -H "Authorization: Bearer ${MCP_BEARER}" \
      -H "Content-Type: application/json" \
      -H "Accept: application/json, text/event-stream" \
      -d "{\"jsonrpc\":\"2.0\",\"id\":${id},\"method\":\"${method}\",\"params\":${params}}" \
      "$url"
  )"
  if [[ "$http_code" -lt 200 || "$http_code" -ge 300 ]]; then
    echo "mcp_post ${method} HTTP ${http_code}: $(cat "$body")" >&2
    rm -f "$body"
    return 1
  fi
  cat "$body"
  rm -f "$body"
}

mcp_initialize_session() {
  local url
  url="$(mcp_url)"
  mcp_post initialize \
    '{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"fintether-e2e","version":"0.0.0"}}' \
    >/dev/null
  curl -sf \
    -H "Authorization: Bearer ${MCP_BEARER}" \
    -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    "$url" >/dev/null || true
}

mcp_tool_text_from_file() {
  python3 - "$1" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
r = d.get("result") or {}
if r.get("isError"):
    print(json.dumps(d))
    sys.exit(0)
text = (r.get("content") or [{}])[0].get("text", "")
print(text)
PY
}

mcp_call_tool_json() {
  local name="$1"
  local arguments="$2"
  local tmp
  tmp="$(mktemp)"
  mcp_post tools/call "{\"name\":\"${name}\",\"arguments\":${arguments}}" >"$tmp"
  mcp_tool_text_from_file "$tmp"
  rm -f "$tmp"
}

mcp_call_device_tool() {
  local tool="$1"
  local intent="$2"
  local args="$3"
  local device_id="$4"
  mcp_call_tool_json call_device_tool \
    "$(python3 -c 'import json,sys; print(json.dumps({"device_id":sys.argv[1],"tool":sys.argv[2],"intent":sys.argv[3],"args":json.loads(sys.argv[4])}))' \
      "$device_id" "$tool" "$intent" "$args")"
}