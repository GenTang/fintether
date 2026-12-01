#!/usr/bin/env bash
# Local e2e: gateway + fintetherd + fintether-cli round trip (no Docker, no external services).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo build --release -p fintether-server --bin fintether-gateway
cargo build --release -p fintetherd -p fintether-cli

TMP=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$TMP"' EXIT

export FINTETHER_BIND=127.0.0.1:9877
export FINTETHER_HTTP_BIND=127.0.0.1:9878
export FINTETHER_DATA_DIR="$TMP/gw-data"
export FINTETHER_INSECURE_HTTP=1
mkdir -p "$FINTETHER_DATA_DIR"
"$ROOT/target/release/fintether-gateway" &
sleep 0.6

HTTP="http://$FINTETHER_HTTP_BIND"
WS="ws://$FINTETHER_BIND"
CLI="$ROOT/target/release/fintether-cli"
FD="$ROOT/target/release/fintetherd"

mkdir -p "$TMP/device"
"$CLI" gen-key --key-file "$TMP/device/device.key" >/dev/null

CODE=$("$CLI" --http-base "$HTTP" mint-code --user-id e2e-user | jq -r .one_time_code)
PUB=$("$CLI" pubkey-from-key --key-file "$TMP/device/device.key")
ENROLL=$("$CLI" --http-base "$HTTP" enroll --code "$CODE" --public-key-hex "$PUB" --user-id e2e-user)
TOKEN=$(echo "$ENROLL" | jq -r .device_token)
DEVICE_ID=$(echo "$ENROLL" | jq -r .device_id)

"$FD" \
  --gateway-ws "$WS" \
  --key-file "$TMP/device/device.key" \
  --audit-log "$TMP/audit.jsonl" \
  --device-token-file "${DATA}/a/token" \
  --approval-mode policy \
  --read-root "$TMP/device/read_root" \
  --sandbox-root "$TMP/device/sandbox" &
sleep 1

"$CLI" --http-base "$HTTP" list-online
RESULT=$("$CLI" --http-base "$HTTP" call-tool --device-id "$DEVICE_ID" --tool surface_info)
echo "$RESULT" | jq .
echo "$RESULT" | jq -e '.result.ok == true' >/dev/null

DT=$("$CLI" --http-base "$HTTP" delegate-task --device-id "$DEVICE_ID" --goal "demo e2e")
echo "$DT" | jq .
CALL_ID=$(echo "$DT" | jq -r '.result.call_id // .call_id')
sleep 1
"$CLI" --http-base "$HTTP" get-task --call-id "$CALL_ID"

echo "e2e round trip OK"