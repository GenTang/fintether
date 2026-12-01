#!/usr/bin/env bash
# Demo: list devices, read, declared tool, long_running get_task, approval write, FinSafe deny probe.
set -euo pipefail
HTTP="${FINTETHER_HTTP:-http://127.0.0.1:8788}"
AUTH="Authorization: Bearer ${FINTETHER_ADMIN_TOKEN:?set FINTETHER_ADMIN_TOKEN}"
USER_ID="${FINTETHER_DEMO_USER:-demo-user}"

echo "== list_devices (display_name) =="
curl -sf -H "$AUTH" "$HTTP/v1/devices/online?user_id=$USER_ID" | jq .

DEVICE_ID="$(curl -sf -H "$AUTH" "$HTTP/v1/devices/online?user_id=$USER_ID" | jq -r '.devices[0].device_id // empty')"
if [[ -z "$DEVICE_ID" ]]; then
  echo "No enrolled device online for $USER_ID" >&2
  exit 1
fi

echo "== fs_read =="
CALL="$(curl -sf -H "$AUTH" -H 'Content-Type: application/json' \
  -d "{\"user_id\":\"$USER_ID\",\"device_id\":\"$DEVICE_ID\",\"tool\":\"fs_read\",\"arguments\":{\"path\":\"sample.txt\"}}" \
  "$HTTP/v1/call_device_tool")"
echo "$CALL" | jq .

if [[ -n "${FINCLAW_BIN:-}" && -x "$FINCLAW_BIN" ]]; then
  echo "== FinClaw MCP list_tools =="
  "$FINCLAW_BIN" mcp call --config examples/remote-control/mcp-clients/finclaw/mcp.json tools/list 2>/dev/null || true
fi

echo "== declared tool (probe_host — expect deny in audit) =="
PROBE="$(curl -sf -H "$AUTH" -H 'Content-Type: application/json' \
  -d "{\"user_id\":\"$USER_ID\",\"device_id\":\"$DEVICE_ID\",\"tool\":\"probe_host\",\"arguments\":{}}" \
  "$HTTP/v1/call_device_tool")"
echo "$PROBE" | jq .

echo "Done. Inspect device audit.jsonl for policy_digest + finsafe denials."