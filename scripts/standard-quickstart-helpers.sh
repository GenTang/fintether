# FinTether Standard quickstart — curl helpers (docs/standard-quickstart.md).
# Usage from repository root (after standard-quickstart-env.sh):
#   source scripts/standard-quickstart-env.sh
#   source scripts/standard-quickstart-helpers.sh

if [[ -z "${FT:-}" || -z "${O:-}" || -z "${CA:-}" ]]; then
  echo "source scripts/standard-quickstart-env.sh first" >&2
  return 1 2>/dev/null || exit 1
fi

oc() {
  curl -sS --cacert "$CA" -b "$FT/owner.jar" -c "$FT/owner.jar" -H "Origin: $O" "$@"
}

authorize() {
  # $1 = tool scope (fs_read or fs_write); writes $FT/token-$1.json
  local V CHAL Q RID LOC CODE
  V=$(openssl rand -hex 32)
  CHAL=$(printf %s "$V" | openssl dgst -binary -sha256 | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  Q="response_type=code&client_id=$CID&redirect_uri=$REDIR&resource=$O/mcp&scope=fintether.device&code_challenge=$CHAL&code_challenge_method=S256&state=quickstart-$1"
  oc -G -o "$FT/consent.html" "$O/oauth/authorize" --data "$Q"
  RID=$(sed -n 's/.*name="request_id" value="\([^"]*\)".*/\1/p' "$FT/consent.html")
  LOC=$(oc -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$OCSRF" --data-urlencode "request_id=$RID" \
        --data-urlencode "device_id=$DEV" --data-urlencode "scope=$1" --data-urlencode "decision=approve" "$O/oauth/consent")
  CODE=$(python3 -c 'import sys,urllib.parse as u;print(u.parse_qs(u.urlsplit(sys.argv[1]).query)["code"][0])' "$LOC")
  (umask 077; curl -sS --cacert "$CA" -o "$FT/token-$1.json" --data-urlencode grant_type=authorization_code \
    --data-urlencode "client_id=$CID" --data-urlencode "redirect_uri=$REDIR" --data-urlencode "resource=$O/mcp" \
    --data-urlencode "code=$CODE" --data-urlencode "code_verifier=$V" "$O/oauth/token")
}

mcp() {
  # $1 = token file, $2 = JSON-RPC params; prints tool text or full JSON on error
  curl -sS --cacert "$CA" -H "Authorization: Bearer $(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["access_token"])' "$1")" \
    -H 'Content-Type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":$2}" "$O/mcp" \
  | python3 -c 'import json,sys;d=json.load(sys.stdin);r=d.get("result");print(r["content"][0]["text"] if r and "content" in r else json.dumps(d))'
}