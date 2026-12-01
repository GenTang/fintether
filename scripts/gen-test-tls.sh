#!/usr/bin/env bash
# Generate dev TLS: separate CA (for trust stores) and leaf server cert (not self-signed CA-as-EE).
set -euo pipefail
OUT="${1:?output dir}"
mkdir -p "$OUT"
CA_KEY="$OUT/ca.key"
CA_PEM="$OUT/ca.pem"
SRV_KEY="$OUT/server.key"
SRV_CSR="$OUT/server.csr"
SRV_PEM="$OUT/server.pem"
openssl genrsa -out "$CA_KEY" 2048
openssl req -x509 -new -nodes -key "$CA_KEY" -sha256 -days 30 \
  -subj "/CN=FinTether Test CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -out "$CA_PEM"
openssl genrsa -out "$SRV_KEY" 2048
openssl req -new -key "$SRV_KEY" -out "$SRV_CSR" -subj "/CN=fintether-gateway"
cat >"$OUT/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:localhost,DNS:gateway,IP:127.0.0.1
EOF
openssl x509 -req -in "$SRV_CSR" -CA "$CA_PEM" -CAkey "$CA_KEY" -CAcreateserial \
  -out "$SRV_PEM" -days 30 -sha256 -extfile "$OUT/server.ext"
chmod 600 "$CA_KEY" "$SRV_KEY"
cp "$SRV_PEM" "$OUT/fullchain.pem"
cp "$SRV_KEY" "$OUT/privkey.pem"
chmod 600 "$OUT/privkey.pem"
rm -f "$SRV_CSR" "$OUT/server.ext" "$OUT/ca.srl"
echo "Wrote $OUT/fullchain.pem and $OUT/privkey.pem (gateway systemd paths)"