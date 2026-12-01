# FinTether Standard quickstart — shared exports (docs/standard-quickstart.md).
# Usage from repository root:
#   export FT="$HOME/fintether-standard"   # optional; use a fresh empty path each trial
#   source scripts/standard-quickstart-env.sh
#
# Re-read after changing FT, CARGO_TARGET_DIR, or completing owner login (OCSRF).

: "${FT:=$HOME/fintether-standard}"
export FT
export BIN="${BIN:-${CARGO_TARGET_DIR:-$PWD}/target/release}"
export O="${O:-https://localhost:8788}"
export CA="$FT/tls/ca.pem"
export FINTETHER_TLS_CA_FILE="$CA"
export CID="${CID:-https://agent.example/client.json}"
export REDIR="${REDIR:-http://127.0.0.1:53682/callback}"

if [[ -f "$FT/device/pairing.json" ]]; then
  DEV="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["device_id"])' "$FT/device/pairing.json")"
  export DEV
fi

if [[ -z "${OCSRF:-}" && -f "$FT/owner-csrf.txt" ]]; then
  OCSRF="$(<"$FT/owner-csrf.txt")"
  export OCSRF
fi