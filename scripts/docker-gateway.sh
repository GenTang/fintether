#!/usr/bin/env bash
set -euo pipefail
DATA_DIR="${FINTETHER_DATA_DIR:-/var/lib/fintether}"
TLS_DIR="${DATA_DIR}/tls"
TRUST_DIR="${FINTETHER_TLS_TRUST_DIR:-/trust}"
if [[ ! -f "${TLS_DIR}/server.pem" || ! -f "${TLS_DIR}/server.key" ]]; then
  /scripts/gen-test-tls.sh "$TLS_DIR"
fi
mkdir -p "$TRUST_DIR"
install -m 0644 "${TLS_DIR}/ca.pem" "${TRUST_DIR}/ca.pem"
install -m 0644 "${TLS_DIR}/server.pem" "${TRUST_DIR}/server.pem"
exec fintether-gateway "$@"