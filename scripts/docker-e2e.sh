#!/usr/bin/env bash
set -euo pipefail
HTTP="${FINTETHER_HTTP:-https://gateway:8788}"
CLI="${FINTETHER_CLI:-fintether-cli}"

DEVICE_A=$(tr -d '[:space:]' <"${FINTETHER_DEVICE_A_ID_FILE:?FINTETHER_DEVICE_A_ID_FILE}")
DEVICE_B=$(tr -d '[:space:]' <"${FINTETHER_DEVICE_B_ID_FILE:?FINTETHER_DEVICE_B_ID_FILE}")
USER_A="device-a"
USER_B="device-b"

tool_result_ok() {
  local json="$1"
  echo "$json" | jq -e '(.error == null) and ((.result.ok == true) or (.result.result.ok == true))' >/dev/null
}

# list-online returns device id strings or {device_id,...} objects depending on gateway version
online_device_id() {
  local json="$1"
  echo "$json" | jq -r '.devices[0] | if type == "object" then .device_id else . end // empty'
}

call_tool_retry() {
  local device_id="$1"
  local user_id="$2"
  local tool="$3"
  local max="${4:-120}"
  local out=""
  for _ in $(seq 1 "$max"); do
    out=$("$CLI" --http-base "$HTTP" call-tool --device-id "$device_id" --user-id "$user_id" --tool "$tool" 2>&1) || true
    if tool_result_ok "$out"; then
      echo "$out"
      return 0
    fi
    if echo "$out" | jq -e '.error != null and .error != "device_offline"' >/dev/null 2>&1; then
      echo "$out"
      return 1
    fi
    sleep 1
  done
  echo "call-tool exhausted retries for $tool on $device_id (user=$user_id): $out" >&2
  echo "$out"
  return 1
}

if [[ "${FINTETHER_E2E_OFFLINE_ONLY:-}" == "1" ]]; then
  if [[ -f /state/device-b-stopped.id ]]; then
    DEVICE_B=$(tr -d '[:space:]' </state/device-b-stopped.id)
  fi
  for _ in $(seq 1 90); do
    NB=$(fintether-cli --http-base "$HTTP" list-online --user-id "$USER_B" | jq '.devices | length')
    if [[ "$NB" -eq 0 ]]; then
      break
    fi
    sleep 1
  done
  NB=$(fintether-cli --http-base "$HTTP" list-online --user-id "$USER_B" | jq '.devices | length')
  if [[ "$NB" -ne 0 ]]; then
    echo "device-b still online after stop (count=$NB)" >&2
    fintether-cli --http-base "$HTTP" list-online --user-id "$USER_B" | jq . >&2
    exit 1
  fi
  echo "== offline tool call after host stopped device-b =="
  OUT=$("$CLI" --http-base "$HTTP" call-tool --device-id "$DEVICE_B" --user-id "$USER_B" --tool surface_echo 2>&1 || true)
  echo "$OUT" | jq . 2>/dev/null || echo "$OUT"
  echo "$OUT" | jq -e '.error != null' >/dev/null
  echo "docker e2e offline OK"
  exit 0
fi

for _ in $(seq 1 90); do
  N=$(fintether-cli --http-base "$HTTP" list-online --user-id "$USER_A" | jq '.devices | length')
  NB=$(fintether-cli --http-base "$HTTP" list-online --user-id "$USER_B" | jq '.devices | length')
  if [[ "$N" -ge 1 && "$NB" -ge 1 ]]; then
    break
  fi
  sleep 1
done

sleep 5

echo "== online devices (device-a) =="
ONLINE_A_JSON=$(fintether-cli --http-base "$HTTP" list-online --user-id "$USER_A")
echo "$ONLINE_A_JSON" | jq .
ONLINE_A=$(online_device_id "$ONLINE_A_JSON")
if [[ -n "$ONLINE_A" && "$DEVICE_A" != "$ONLINE_A" ]]; then
  echo "warning: device-a id file ($DEVICE_A) != online ($ONLINE_A); using online id" >&2
  DEVICE_A="$ONLINE_A"
fi

echo "== read tool on device-a =="
OUT_A=$(call_tool_retry "$DEVICE_A" "$USER_A" surface_echo)
echo "$OUT_A" | jq .
tool_result_ok "$OUT_A"

ONLINE_B_JSON=$(fintether-cli --http-base "$HTTP" list-online --user-id "$USER_B")
ONLINE_B=$(online_device_id "$ONLINE_B_JSON")
if [[ -n "$ONLINE_B" && "$DEVICE_B" != "$ONLINE_B" ]]; then
  echo "warning: device-b id file ($DEVICE_B) != online ($ONLINE_B); using online id" >&2
  DEVICE_B="$ONLINE_B"
fi

echo "== read tool on device-b =="
OUT_B=$(call_tool_retry "$DEVICE_B" "$USER_B" surface_echo)
echo "$OUT_B" | jq .
tool_result_ok "$OUT_B"

mkdir -p /state
echo "$DEVICE_B" >/state/device-b-stopped.id

echo "== delegate_task on device-a =="
DT=$("$CLI" --http-base "$HTTP" delegate-task --device-id "$DEVICE_A" --user-id "$USER_A" --goal "docker e2e")
echo "$DT" | jq .
CALL_ID=$(echo "$DT" | jq -r '.result.call_id // .call_id')
TASK_JSON=""
for _ in $(seq 1 40); do
  TASK_JSON=$("$CLI" --http-base "$HTTP" get-task --call-id "$CALL_ID" --device-id "$DEVICE_A" --user-id "$USER_A")
  STATUS=$(echo "$TASK_JSON" | jq -r '.status // empty')
  if [[ "$STATUS" == "succeeded" || "$STATUS" == "failed" ]]; then
    break
  fi
  sleep 0.25
done
echo "$TASK_JSON" | jq .
echo "$TASK_JSON" | jq -e '.status == "succeeded"'

echo "docker e2e OK"