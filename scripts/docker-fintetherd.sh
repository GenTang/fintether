#!/usr/bin/env bash
set -euo pipefail
INSTANCE="${FINTETHER_INSTANCE:?FINTETHER_INSTANCE required}"
DATA="${FINTETHER_DATA:-/data}"
WS="${FINTETHER_GATEWAY_WS:-wss://gateway:8787}"
TLS_CA="${FINTETHER_TLS_CA_FILE:-${DATA}/tls/ca.pem}"

# Gateway signing key and TLS SPKI pin are written under ${DATA}/${INSTANCE}/ by docker-init.sh
if [[ -z "${FINTETHER_GATEWAY_PUBKEY_HEX:-}" && -f "${DATA}/${INSTANCE}/gateway_public_key" ]]; then
  export FINTETHER_GATEWAY_PUBKEY_HEX
  FINTETHER_GATEWAY_PUBKEY_HEX="$(tr -d '[:space:]' <"${DATA}/${INSTANCE}/gateway_public_key")"
fi
if [[ -z "${FINTETHER_TLS_SPKI_PIN_SHA256:-}" && -f "${DATA}/${INSTANCE}/tls_spki_pin_sha256" ]]; then
  export FINTETHER_TLS_SPKI_PIN_SHA256
  FINTETHER_TLS_SPKI_PIN_SHA256="$(tr -d '[:space:]' <"${DATA}/${INSTANCE}/tls_spki_pin_sha256")"
fi
if [[ -f "${DATA}/tls/ca.pem" ]]; then
  TLS_CA="${DATA}/tls/ca.pem"
fi

mkdir -p "${DATA}/${INSTANCE}/read_root" "/run/fintether/${INSTANCE}/sandbox"
export FINTETHER_TLS_CA_FILE="$TLS_CA"

DAEMON_ARGS=(
  --gateway-ws "$WS"
  --key-file "${DATA}/${INSTANCE}/device.key"
  --audit-log "/run/fintether/${INSTANCE}/audit.jsonl"
  --device-token-file "${DATA}/${INSTANCE}/token"
  --read-root "${DATA}/${INSTANCE}/read_root"
  --sandbox-root "/run/fintether/${INSTANCE}/sandbox"
)
if [[ "${FINTETHER_COMPOSE_E2E:-}" == "1" ]]; then
  DAEMON_ARGS+=(
    --tools-file "${DATA}/${INSTANCE}/tools.toml"
    --policy-file "${DATA}/${INSTANCE}/policy.json"
    --approval-mode demo-always-approve
  )
else
  DAEMON_ARGS+=(--approval-mode policy)
fi
exec fintetherd "${DAEMON_ARGS[@]}"