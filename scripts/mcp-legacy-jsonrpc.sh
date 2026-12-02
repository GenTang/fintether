#!/usr/bin/env bash
# Legacy bearer MCP helpers — thin wrapper around scripts/mcp-legacy-jsonrpc.py
# Usage: export MCP_HTTP_BASE MCP_BEARER, then source this file.
set -euo pipefail

MCP_JSONRPC_PY="${MCP_JSONRPC_PY:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/mcp-legacy-jsonrpc.py}"

mcp_initialize_session() {
  python3 "$MCP_JSONRPC_PY" init
}

mcp_post() {
  local params="${2:-}"
  if [[ -z "$params" ]]; then
    params='{}'
  fi
  python3 "$MCP_JSONRPC_PY" post "$1" "$params"
}

mcp_call_tool_json() {
  local name="$1"
  local arguments="$2"
  python3 "$MCP_JSONRPC_PY" tool_text tools/call \
    "$(python3 -c 'import json,sys; print(json.dumps({"name":sys.argv[1],"arguments":json.loads(sys.argv[2])}))' \
      "$name" "$arguments")"
}

mcp_call_device_tool() {
  local tool="$1"
  local intent="$2"
  local args="$3"
  local device_id="$4"
  python3 "$MCP_JSONRPC_PY" call_device_tool "$device_id" "$tool" "$intent" "$args"
}