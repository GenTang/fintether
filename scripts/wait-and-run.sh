#!/usr/bin/env bash
set -euo pipefail
HTTP_BASE="${FINTETHER_HTTP:-http://gateway:8788}"
WS_BASE="${FINTETHER_GATEWAY_WS:-ws://gateway:8787}"

for i in $(seq 1 60); do
  if curl -sf "$HTTP_BASE/v1/devices/online" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

mkdir -p /data
if [[ ! -f /data/device.key ]]; then
  # First boot: mint code, enroll, save token
  CODE=$(curl -sf -X POST "$HTTP_BASE/v1/enroll/mint" -H 'content-type: application/json' -d '{"user_id":"docker-device"}' | jq -r .one_time_code)
  # Generate key by starting fintetherd briefly — use CLI enroll with pre-generated key from fintether-cli if present
  fintetherd --help >/dev/null
fi

if [[ -z "${FINTETHER_DEVICE_TOKEN:-}" ]]; then
  echo "FINTETHER_DEVICE_TOKEN must be set for e2e device containers" >&2
  exit 1
fi

exec fintetherd \
  --gateway-ws "$WS_BASE" \
  --device-token-file "${FINTETHER_DEVICE_TOKEN_FILE:?set FINTETHER_DEVICE_TOKEN_FILE}" \
  --key-file "${FINTETHER_KEY_FILE:-/data/device.key}" \
  --audit-log "${FINTETHER_AUDIT_LOG:-/data/audit.jsonl}"