#!/usr/bin/env bash
# End-to-end: examples/remote-control device layout with real FinSafe + FinClaw handshake,
# then gateway HTTP scenario steps (FinClaw has no non-LLM remote tools/call client in v0.15.0).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Builds log to stderr so stdout stays machine-readable.
log() { echo "$@" >&2; }

if [[ "$(uname -s)" == Linux ]]; then
  # shellcheck source=scripts/prepare-linux-cgroup-finsafe.sh
  source "$ROOT/scripts/prepare-linux-cgroup-finsafe.sh"
fi

FINSAFE_BIN="${FINSAFE_BIN:-$(bash "$ROOT/scripts/install-finsafe.sh")}"
export FINSAFE_BIN
FINCLAW_BIN="${FINCLAW_BIN:-$(bash "$ROOT/scripts/install-finclaw.sh")}"
export FINCLAW_BIN

cargo build -p fintether-server --bin fintether-gateway -q 2>&1 | sed '/^warning:/d' >&2 || cargo build -p fintether-server --bin fintether-gateway -q >&2
cargo build -p fintetherd --bin fintetherd -q 2>&1 | sed '/^warning:/d' >&2 || cargo build -p fintetherd --bin fintetherd -q >&2
cargo build -p fintether-cli --bin fintether-cli -q >&2

ADMIN_TOKEN="${FINTETHER_ADMIN_TOKEN:-$(openssl rand -hex 24)}"
export FINTETHER_ADMIN_TOKEN="$ADMIN_TOKEN"
MCP_BEARER='demo-mcp-token-for-remote-control-stack'
MCP_JSON="$(python3 -c 'import json,sys; print(json.dumps({sys.argv[1]: "demo-user"}))' "$MCP_BEARER")"
export FINTETHER_MCP_TOKENS_JSON="$MCP_JSON"

GW_PID=""
DAEMON_PID=""
TMP="$(mktemp -d)"
trap '[[ -n "${FINSAFE_CGROUP_WATCHER_PID:-}" ]] && kill "$FINSAFE_CGROUP_WATCHER_PID" 2>/dev/null || true; [[ -n "$DAEMON_PID" ]] && kill "$DAEMON_PID" 2>/dev/null || true; [[ -n "$GW_PID" ]] && kill "$GW_PID" 2>/dev/null || true; rm -rf "$TMP"' EXIT

DEVICE="$TMP/device"
mkdir -p "$DEVICE/read_root" "$DEVICE/sandbox" "$TMP/gw-data"
echo "sample remote-control" >"$DEVICE/read_root/sample.txt"
cp examples/remote-control/device/policy.json "$DEVICE/policy.json"
cp examples/remote-control/device/tools.toml "$DEVICE/tools.toml"
if [[ "$(uname -s)" == Linux && -n "${GITHUB_ACTIONS:-}" ]]; then
  # GHA cannot attach FinSafe self-confine cgroups; keep the same declared tool via short-lived run.
  sed -i 's/^long_running = true$/long_running = false/' "$DEVICE/tools.toml"
fi
chmod 600 "$DEVICE/policy.json" "$DEVICE/tools.toml"

WS=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
HTTP=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
MCP=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')

FINTETHER_BIND="127.0.0.1:$WS" \
FINTETHER_HTTP_BIND="127.0.0.1:$HTTP" \
FINTETHER_MCP_BIND="127.0.0.1:$MCP" \
FINTETHER_DATA_DIR="$TMP/gw-data" \
FINTETHER_ADMIN_TOKEN="$ADMIN_TOKEN" \
FINTETHER_MCP_TOKENS_JSON="$MCP_JSON" \
FINTETHER_ALLOW_INSECURE_PLAINTEXT=1 \
FINTETHER_INSECURE_HTTP=1 \
FINTETHER_INSECURE_MCP=1 \
FINTETHER_MCP_USER_ID=demo-user \
  "$ROOT/target/debug/fintether-gateway" >/tmp/gw-rc.log 2>&1 &
GW_PID=$!

for _ in $(seq 1 60); do
  curl -sf "http://127.0.0.1:$HTTP/v1/health" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -sf "http://127.0.0.1:$HTTP/v1/health" >/dev/null || {
  log "gateway health failed"; tail -40 /tmp/gw-rc.log >&2; exit 1
}

AUTH="Authorization: Bearer $ADMIN_TOKEN"
HTTP_BASE="http://127.0.0.1:$HTTP"

"$ROOT/target/debug/fintether-cli" gen-key --key-file "$DEVICE/device.key" >/dev/null
PUB=$("$ROOT/target/debug/fintether-cli" pubkey-from-key --key-file "$DEVICE/device.key" | tr -d '\n')

MINT=$(curl -sf -H "$AUTH" -H 'Content-Type: application/json' -d '{"user_id":"demo-user"}' "$HTTP_BASE/v1/enroll/mint")
OTC=$(echo "$MINT" | jq -r '.one_time_code')
ENROLL=$(curl -sf -H "$AUTH" -H 'Content-Type: application/json' \
  -d "{\"one_time_code\":\"$OTC\",\"public_key_hex\":\"$PUB\",\"user_id\":\"demo-user\",\"platform\":\"desktop\"}" \
  "$HTTP_BASE/v1/enroll")
echo "$ENROLL" | jq -r '.device_token' >"$DEVICE/token"
chmod 600 "$DEVICE/token"
DEVICE_ID=$(echo "$ENROLL" | jq -r '.device_id')

export FINSAFE_HELPER_ALLOWED_CGROUP_ROOT="${FINSAFE_HELPER_ALLOWED_CGROUP_ROOT:-/sys/fs/cgroup/finsafe.slice}"
daemon_env=(
  FINTETHER_ALLOW_INSECURE_PLAINTEXT=1
  FINTETHER_EXECUTION_BACKEND=finsafe
  FINSAFE_HELPER_ALLOWED_CGROUP_ROOT="$FINSAFE_HELPER_ALLOWED_CGROUP_ROOT"
)
daemon_args=(
  --gateway-ws "ws://127.0.0.1:$WS"
  --key-file "$DEVICE/device.key"
  --device-token-file "$DEVICE/token"
  --audit-log "$DEVICE/audit.jsonl"
  --approval-mode policy
  --policy-file "$DEVICE/policy.json"
  --tools-file "$DEVICE/tools.toml"
  --read-root "$DEVICE/read_root"
  --sandbox-root "$DEVICE/sandbox"
  --execution-backend finsafe
  --finsafe-bin "$FINSAFE_BIN"
)
env "${daemon_env[@]}" "$ROOT/target/debug/fintetherd" "${daemon_args[@]}" \
  >/tmp/daemon-rc.log 2>&1 &
DAEMON_PID=$!

ONLINE=""
for _ in $(seq 1 120); do
  ONLINE=$(curl -sf -H "$AUTH" "$HTTP_BASE/v1/devices/online?user_id=demo-user" | jq -r --arg id "$DEVICE_ID" '.devices[]? | select(.device_id==$id) | .device_id' || true)
  [[ "$ONLINE" == "$DEVICE_ID" ]] && break
  sleep 0.5
done
[[ "$ONLINE" == "$DEVICE_ID" ]] || { log "device not online"; tail -30 /tmp/daemon-rc.log >&2; exit 1; }

export MCP_HTTP_BASE="http://127.0.0.1:$MCP"
export MCP_BEARER
# shellcheck source=scripts/mcp-legacy-jsonrpc.sh
source "$ROOT/scripts/mcp-legacy-jsonrpc.sh"

mcp_device_ok() {
  local label="$1" payload="$2"
  echo "$payload" | jq . 2>/dev/null || echo "$payload"
  echo "$payload" | jq -e '.ok == true and .result.ok == true' >/dev/null || {
    log "$label failed (MCP call_device_tool): $payload"
    exit 1
  }
}

log "== MCP initialize + tools/list =="
mcp_initialize_session
TOOLS="$(mcp_post tools/list '{}')"
echo "$TOOLS" | jq .
for want in list_devices call_device_tool delegate_task get_task cancel_task; do
  echo "$TOOLS" | jq -e --arg n "$want" '.result.tools[]? | select(.name==$n)' >/dev/null || {
    log "MCP tools/list missing $want"
    exit 1
  }
done

log "== MCP list_devices =="
LD="$(mcp_call_tool_json list_devices '{}')"
echo "$LD" | jq .
echo "$LD" | jq -e --arg id "$DEVICE_ID" '.devices[]? | select(.device_id==$id and .callable==true)' >/dev/null || {
  log "MCP list_devices: enrolled device not callable"
  exit 1
}

log "== MCP surface_info =="
SI="$(mcp_call_device_tool surface_info read '{}' "$DEVICE_ID")"
mcp_device_ok surface_info "$SI"

log "== MCP fs_list + fs_read (FinSafe-wrapped) =="
LIST="$(mcp_call_device_tool fs_list read '{"path":"."}' "$DEVICE_ID")"
mcp_device_ok fs_list "$LIST"
READ="$(mcp_call_device_tool fs_read read '{"path":"sample.txt"}' "$DEVICE_ID")"
mcp_device_ok fs_read "$READ"
FS_BODY="$(echo "$READ" | jq -r '.result.result.content // empty')"
if [[ "$FS_BODY" != *"sample remote-control"* ]]; then
  log "MCP fs_read must return file bytes, not wrapper JSON; content=${FS_BODY:0:240}"
  exit 1
fi

# macOS: FinSafe 0.11.12 may still allow /etc/passwd reads under narrow read_only_paths (see docs/finsafe-backend.md).
# Keep this assertion fail-closed — do not treat success as confinement.
log "== MCP probe_host (expect FinSafe deny + audit) =="
PROBE="$(mcp_call_device_tool probe_host read '{}' "$DEVICE_ID" || true)"
echo "$PROBE" | jq . 2>/dev/null || echo "$PROBE"
if echo "$PROBE" | jq -e '.ok == true and .result.ok == true' >/dev/null 2>&1; then
  log "MCP probe_host unexpectedly succeeded"
  exit 1
fi

if [[ "$(uname -s)" == Linux && -n "${GITHUB_ACTIONS:-}" ]]; then
  log "== MCP local-bot (short-lived on GHA; self-confine cgroup unavailable) =="
  BOT="$(mcp_call_device_tool local-bot read '{"goal":"ci-e2e"}' "$DEVICE_ID")"
  mcp_device_ok local-bot "$BOT"
else
  log "== MCP long_running local-bot + get_task =="
  BOT="$(mcp_call_device_tool local-bot read '{"goal":"ci-e2e"}' "$DEVICE_ID")"
  echo "$BOT" | jq .
  CALL_ID="$(echo "$BOT" | jq -r '.call_id // empty')"
  [[ -n "$CALL_ID" ]] || { log "local-bot missing call_id"; exit 1; }
  TASK_STATUS=""
  for _ in $(seq 1 80); do
    TASK_JSON="$(mcp_call_tool_json get_task "{\"call_id\":\"$CALL_ID\"}")"
    echo "$TASK_JSON" | jq .
    TASK_STATUS="$(echo "$TASK_JSON" | jq -r '.status // .result.status // empty')"
    [[ "$TASK_STATUS" == "succeeded" || "$TASK_STATUS" == "failed" ]] && break
    sleep 0.15
  done
  [[ "$TASK_STATUS" == "succeeded" ]] || { log "MCP get_task did not succeed"; exit 1; }
fi

log "== MCP fs_write (approval required — non-interactive policy => denied) =="
WRITE="$(mcp_call_device_tool fs_write write '{"path":"out.txt","content":"needs-approval"}' "$DEVICE_ID" || true)"
echo "$WRITE" | jq . 2>/dev/null || echo "$WRITE"
if echo "$WRITE" | jq -e '.ok == true and .result.ok == true' >/dev/null 2>&1; then
  log "MCP fs_write should not succeed without approval"
  exit 1
fi
echo "$WRITE" | jq -e '.result.error_code == "approval_denied"' >/dev/null || {
  log "MCP expected approval_denied for fs_write"
  exit 1
}

log "== FinClaw: outbound MCP initialize probe (no LLM) =="
log "NOTE: finclaw-cli v0.15.0 outbound-test does not send mcp-servers.yaml Authorization; gateway uses FINTETHER_INSECURE_MCP + demo-user for this probe."
log "NOTE: Tool scenarios above use scripts/mcp-legacy-jsonrpc.py with Bearer (production path when INSECURE_MCP is unset)."
FINCLAW_DRIVE="$TMP/finclaw-drive"
mkdir -p "$FINCLAW_DRIVE/config"
cat >"$FINCLAW_DRIVE/config/mcp-servers.yaml" <<EOF
servers:
  - id: fintether-remote
    url: http://127.0.0.1:$MCP/mcp
    headers:
      Authorization: "Bearer ${MCP_BEARER}"
EOF
( cd "$FINCLAW_DRIVE" && "$FINCLAW_BIN" mcp outbound-test fintether-remote --timeout 20 )

AUDIT="$DEVICE/audit.jsonl"
test -s "$AUDIT" || { log "missing audit log"; exit 1; }
grep -q 'execution_backend' "$AUDIT" || { log "audit missing execution_backend"; exit 1; }
grep -q 'finsafe' "$AUDIT" || { log "audit missing finsafe metadata"; exit 1; }
grep -qE 'approval_denied|probe_host' "$AUDIT" || { log "audit missing deny/approval entries"; exit 1; }

log "== audit tail (policy_digest / execution_backend) =="
grep -E 'policy_digest|execution_backend|finsafe|approval_denied|probe_host' "$AUDIT" | tail -12 >&2

echo "remote-control-finclaw-e2e: OK"