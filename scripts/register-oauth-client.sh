#!/usr/bin/env bash
# Register an OAuth public client with the owner-protected gateway (no owner UI yet).
# The MCP client completes /oauth/authorize and /oauth/token itself (PKCE).
#
# Usage:
#   scripts/register-oauth-client.sh ORIGIN [REDIRECT_URI] [CLIENT_ID] [CLIENT_NAME]
#
# Environment:
#   FINTETHER_TLS_CA_FILE  — PEM for private CA (optional)
#   COOKIE_JAR             — cookie file (default: empty temp file, deleted on exit)
#
# The owner password is read once from the terminal (not echoed). It is written
# only to a mode-0600 temp file for the login POST, then deleted immediately.

set -euo pipefail

ORIGIN="${1:?usage: $0 ORIGIN [REDIRECT_URI] [CLIENT_ID] [CLIENT_NAME]}"
REDIRECT_URI="${2:-http://127.0.0.1:53682/callback}"
CLIENT_ID="${3:-https://local-agent.example/client.json}"
CLIENT_NAME="${4:-My MCP agent}"

if [[ ! "$ORIGIN" =~ ^https://[^[:space:]/]+(:[0-9]+)?$ ]]; then
  echo "ORIGIN must be https://host[:port] with no path (got: $ORIGIN)" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

validate_redirect_uri() {
  python3 - "$1" <<'PY'
import sys, urllib.parse

uri = sys.argv[1]
if "\n" in uri or "\r" in uri or len(uri) > 2048:
    sys.exit(1)
u = urllib.parse.urlparse(uri)
if u.scheme == "https":
    sys.exit(0)
if u.scheme != "http":
    sys.exit(1)
host = (u.hostname or "").lower()
if host in ("127.0.0.1", "localhost", "::1"):
    sys.exit(0)
sys.exit(1)
PY
}

validate_redirect_uri "$REDIRECT_URI" || {
  echo "REDIRECT_URI must be https://… or http loopback (127.0.0.1, [::1], or localhost with port)" >&2
  exit 1
}

for val in "$CLIENT_ID" "$CLIENT_NAME"; do
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* ]]; then
    echo "CLIENT_ID and CLIENT_NAME must not contain newlines" >&2
    exit 1
  fi
done

CURL=(curl -sS -f)
if [[ -n "${FINTETHER_TLS_CA_FILE:-}" ]]; then
  CURL+=(--cacert "$FINTETHER_TLS_CA_FILE")
fi

if [[ -n "${COOKIE_JAR:-}" ]]; then
  JAR="$COOKIE_JAR"
  CLEAN_JAR=0
else
  JAR="$(mktemp)"
  CLEAN_JAR=1
fi

cleanup() {
  [[ "$CLEAN_JAR" == 1 ]] && rm -f "$JAR"
}
trap cleanup EXIT

PW_FILE="$(mktemp)"
chmod 600 "$PW_FILE"
LOGIN_HTML="$(mktemp)"
OWNER_HTML="$(mktemp)"
trap 'rm -f "$PW_FILE" "$LOGIN_HTML" "$OWNER_HTML"; cleanup' EXIT

read -rsp "Owner password: " _pw </dev/tty
printf '%s' "$_pw" >"$PW_FILE"
unset _pw
echo >&2

"${CURL[@]}" -c "$JAR" -o "$LOGIN_HTML" "$ORIGIN/owner/login"
LOGIN_CSRF="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$LOGIN_HTML")"
[[ -n "$LOGIN_CSRF" ]] || {
  echo "Could not read login CSRF from $ORIGIN/owner/login" >&2
  exit 1
}

"${CURL[@]}" -c "$JAR" -b "$JAR" -H "Origin: $ORIGIN" -o /dev/null -w '' \
  --data-urlencode "csrf=$LOGIN_CSRF" \
  --data-urlencode "password@$PW_FILE" \
  "$ORIGIN/owner/login"
rm -f "$PW_FILE"

"${CURL[@]}" -c "$JAR" -b "$JAR" -H "Origin: $ORIGIN" -o "$OWNER_HTML" "$ORIGIN/owner"
OWNER_CSRF="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$OWNER_HTML")"
[[ -n "$OWNER_CSRF" ]] || {
  echo "Login failed or owner page missing CSRF" >&2
  exit 1
}

BODY="$(jq -n \
  --arg client_id "$CLIENT_ID" \
  --arg client_name "$CLIENT_NAME" \
  --arg redirect_uri "$REDIRECT_URI" \
  '{client_id: $client_id, client_name: $client_name, redirect_uris: [$redirect_uri]}')"

RESP="$("${CURL[@]}" -c "$JAR" -b "$JAR" -H "Origin: $ORIGIN" \
  -H "X-CSRF-Token: $OWNER_CSRF" -H "Content-Type: application/json" \
  -d "$BODY" "$ORIGIN/v1/oauth/clients")"

echo "$RESP"
echo "Registered client_id=$CLIENT_ID redirect_uri=$REDIRECT_URI"
echo "Next: configure your MCP client with this client_id and redirect_uri; it should run OAuth authorize + token (PKCE S256, resource=$ORIGIN/mcp, scope=fintether.device) and call POST $ORIGIN/mcp."
