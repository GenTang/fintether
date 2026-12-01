#!/usr/bin/env bash
# Read-only gateway checks for agent setup. No Rust required.
set -euo pipefail

die() { printf 'fintether-gateway-verify: %s\n' "$*" >&2; exit 1; }

OWNER_ORIGIN="${FINTETHER_OWNER_ORIGIN:-}"
AUDIT_LOG="${FINTETHER_AUDIT_LOG:-}"
CA_FILE="${FINTETHER_TLS_CA_FILE:-}"

if [[ -z "$OWNER_ORIGIN" ]]; then
  die 'set FINTETHER_OWNER_ORIGIN (e.g. https://gw.example.com:8788)'
fi

# Strip trailing slash for consistent URL build
OWNER_ORIGIN="${OWNER_ORIGIN%/}"

curl_args=(-fsS)
if [[ -n "$CA_FILE" ]]; then
  [[ -r "$CA_FILE" ]] || die "FINTETHER_TLS_CA_FILE not readable: $CA_FILE"
  curl_args+=(--cacert "$CA_FILE")
fi

resource_url="${OWNER_ORIGIN}/.well-known/oauth-protected-resource"
body="$(curl "${curl_args[@]}" "$resource_url")"

case "$body" in
  *"\"resource\""*) : ;;
  *) die "unexpected OAuth resource JSON from $resource_url" ;;
esac

expected_resource="${OWNER_ORIGIN}/mcp"
case "$body" in
  *"\"resource\":\"${expected_resource}\""*) : ;;
  *) die "JSON must contain \"resource\":\"${expected_resource}\" (got: $body)" ;;
esac

printf 'OK: %s contains resource %s\n' "$resource_url" "$expected_resource"

if [[ -n "$AUDIT_LOG" ]]; then
  [[ -r "$AUDIT_LOG" ]] || die "FINTETHER_AUDIT_LOG not readable: $AUDIT_LOG"
  if ! command -v fintether-cli >/dev/null 2>&1; then
    die 'fintether-cli not in PATH; install gateway tarball / install-gateway.sh'
  fi
  out="$(fintether-cli audit-verify --audit-log "$AUDIT_LOG")"
  case "$out" in
    *'"ok":true'*|*'"ok": true'*) printf 'OK: audit-verify %s\n' "$AUDIT_LOG" ;;
    *) die "audit-verify failed: $out" ;;
  esac
else
  printf 'SKIP: FINTETHER_AUDIT_LOG unset (optional)\n'
fi

printf 'fintether-gateway-verify: passed\n'