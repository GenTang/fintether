#!/usr/bin/env bash
set -euo pipefail
HTTP="${FINTETHER_HTTP:-https://gateway:8788}"
CA_SRC="${FINTETHER_TLS_CA_FILE:-/tls/ca.pem}"

write_secret_file() {
  local path="$1"
  local content="$2"
  umask 077
  printf '%s' "$content" >"$path"
  chmod 600 "$path"
}

enroll_instance() {
  local id="$1"
  local data_root="$2"
  mkdir -p "${data_root}/tls" "${data_root}/${id}"
  if [[ -f "$CA_SRC" ]]; then
    cp "$CA_SRC" "${data_root}/tls/ca.pem"
    chmod 644 "${data_root}/tls/ca.pem"
  fi
  SPKI_PIN=""
  local server_pem="${FINTETHER_TLS_SERVER_CERT:-/tls/server.pem}"
  if [[ -f "$server_pem" ]]; then
    SPKI_PIN="$(fintether-cli spki-pin --cert-file "$server_pem")"
    write_secret_file "${data_root}/tls_spki_pin_sha256" "$SPKI_PIN"
  fi
  fintether-cli gen-key --key-file "${data_root}/${id}/device.key" >/dev/null
  CODE=$(fintether-cli --http-base "$HTTP" mint-code --user-id "device-${id}" | jq -r .one_time_code)
  PUB=$(fintether-cli pubkey-from-key --key-file "${data_root}/${id}/device.key")
  ENROLL=$(fintether-cli --http-base "$HTTP" enroll --code "$CODE" --public-key-hex "$PUB" --user-id "device-${id}")
  write_secret_file "${data_root}/${id}/token" "$(jq -r .device_token <<<"$ENROLL")"
  write_secret_file "${data_root}/${id}/device_id" "$(jq -r .device_id <<<"$ENROLL")"
  GW_PK="$(jq -r .gateway_public_key <<<"$ENROLL")"
  write_secret_file "${data_root}/${id}/gateway_public_key" "$GW_PK"
  if [[ -n "$SPKI_PIN" ]]; then
    write_secret_file "${data_root}/${id}/tls_spki_pin_sha256" "$SPKI_PIN"
  fi
  if [[ "${FINTETHER_COMPOSE_E2E:-}" == "1" ]]; then
    write_secret_file "${data_root}/${id}/policy.json" '{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"prompt","human":"prompt"}}'
    write_secret_file "${data_root}/${id}/tools.toml" "$(cat <<EOF
[[tools]]
name = "local-bot"
description = "Docker e2e delegated bot"
kind = "command"
intent = "read"
long_running = true
command = "printf"
args_template = ["done:", "{{goal}}"]
input_schema = { type = "object", properties = { goal = { type = "string" } }, required = ["goal"] }
timeout_secs = 30

[[tools]]
name = "surface_echo"
description = "read-only echo for e2e"
kind = "command"
intent = "read"
command = "/bin/sh"
args_template = ["-c", "hostname"]
timeout_secs = 5
EOF
)"
  fi
  echo "enrolled device-${id}: $(cat "${data_root}/${id}/device_id")"
}

DATA_A="${FINTETHER_DATA_A:-/data-a}"
DATA_B="${FINTETHER_DATA_B:-/data-b}"
E2E_EXPORT="${FINTETHER_E2E_EXPORT:-/e2e-export}"
mkdir -p "$E2E_EXPORT"
enroll_instance a "$DATA_A"
install -m 0444 "${DATA_A}/a/device_id" "${E2E_EXPORT}/device-a.id"
enroll_instance b "$DATA_B"
install -m 0444 "${DATA_B}/b/device_id" "${E2E_EXPORT}/device-b.id"

# Wait until gateway accepts connections
for _ in $(seq 1 30); do
  if fintether-cli --http-base "$HTTP" list-online --user-id device-a >/dev/null 2>&1; then
    exit 0
  fi
  sleep 1
done
echo "gateway not ready" >&2
exit 1