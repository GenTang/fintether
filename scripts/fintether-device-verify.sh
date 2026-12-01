#!/usr/bin/env bash
# Read-only device checks for agent setup. No Rust required.
set -euo pipefail

die() { printf 'fintether-device-verify: %s\n' "$*" >&2; exit 1; }

DATA_DIR="${FINTETHER_DATA_DIR:-}"
CONNECT_LOG="${FINTETHER_CONNECT_LOG:-}"
OWNER_ORIGIN="${FINTETHER_OWNER_ORIGIN:-}"
CA_FILE="${FINTETHER_TLS_CA_FILE:-}"
DEVICE_AUDIT="${FINTETHER_DEVICE_AUDIT_LOG:-}"

if [[ -z "$DATA_DIR" ]]; then
  die 'set FINTETHER_DATA_DIR (explicit fintetherd data directory)'
fi

[[ -d "$DATA_DIR" ]] || die "data dir missing: $DATA_DIR"

pairing="${DATA_DIR}/pairing.json"
[[ -f "$pairing" ]] || die "missing pairing.json — complete: fintetherd pair --data-dir $DATA_DIR"

if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$pairing"
  printf 'OK: pairing.json is valid JSON\n'
else
  [[ -s "$pairing" ]] || die 'pairing.json empty'
  printf 'OK: pairing.json exists (install python3 for JSON validation)\n'
fi

if [[ -n "$CONNECT_LOG" ]]; then
  [[ -r "$CONNECT_LOG" ]] || die "connect log not readable: $CONNECT_LOG"
  if grep -Fq 'Owner-authenticated WSS connected' "$CONNECT_LOG"; then
    printf 'OK: connect log shows Owner-authenticated WSS connected\n'
  else
    die "connect log missing 'Owner-authenticated WSS connected' in $CONNECT_LOG"
  fi
else
  printf 'SKIP: FINTETHER_CONNECT_LOG unset (set to connect output file)\n'
fi

fixture="${DATA_DIR}/read/hello.txt"
if [[ -f "$fixture" ]]; then
  printf 'OK: read fixture hello.txt present\n'
else
  printf 'WARN: %s not found (optional verify fixture)\n' "$fixture"
fi

# Device audit verify only when fintether-cli exists (typically on Linux; not shipped for macOS device)
audit_path="${DEVICE_AUDIT:-$DATA_DIR/owner-wss-audit/events.jsonl}"
if [[ -f "$audit_path" ]] && command -v fintether-cli >/dev/null 2>&1; then
  out="$(fintether-cli audit-verify --audit-log "$audit_path")"
  case "$out" in
    *'"ok":true'*|*'"ok": true'*) printf 'OK: device audit-verify %s\n' "$audit_path" ;;
    *) die "device audit-verify failed: $out" ;;
  esac
elif [[ -f "$audit_path" ]]; then
  printf 'SKIP: device audit log exists but fintether-cli not in PATH (expected on macOS device)\n'
fi

# Optional: gateway resource reachable from device (network path)
if [[ -n "$OWNER_ORIGIN" ]]; then
  OWNER_ORIGIN="${OWNER_ORIGIN%/}"
  curl_args=(-fsS)
  if [[ -n "$CA_FILE" ]]; then
    curl_args+=(--cacert "$CA_FILE")
  fi
  if curl "${curl_args[@]}" "${OWNER_ORIGIN}/.well-known/oauth-protected-resource" >/dev/null; then
    printf 'OK: gateway OAuth metadata reachable from device\n'
  else
    die "cannot reach gateway metadata at $OWNER_ORIGIN"
  fi
fi

printf 'fintether-device-verify: passed\n'