#!/usr/bin/env bash
#
# gen-dev-certs.sh — generate a CA, a server cert for nginx, and an example
# client cert for local mTLS testing.
#
# Output: ./nginx/certs/{ca,server,client}.{key,crt}
#
# Usage:
#   ./scripts/gen-dev-certs.sh
#   # then run docker compose up

set -euo pipefail

CERT_DIR="${CERT_DIR:-./nginx/certs}"
DAYS="${DAYS:-365}"

mkdir -p "$CERT_DIR"
cd "$CERT_DIR"

# ---- CA ----
if [[ ! -f ca.key ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days "$DAYS" \
        -keyout ca.key -out ca.crt \
        -subj "/CN=onetime-auth-dev-CA"
    echo "[+] generated CA"
fi

# ---- server (nginx) ----
if [[ ! -f server.crt ]]; then
    openssl req -newkey rsa:2048 -nodes \
        -keyout server.key -out server.csr \
        -subj "/CN=localhost"
    openssl x509 -req -in server.csr -days "$DAYS" \
        -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt \
        -extfile <(printf "subjectAltName=DNS:localhost,DNS:nginx,IP:127.0.0.1")
    rm -f server.csr
    echo "[+] generated server cert"
fi

# ---- example client ----
if [[ ! -f client.crt ]]; then
    openssl req -newkey rsa:2048 -nodes \
        -keyout client.key -out client.csr \
        -subj "/CN=svc-example,O=onetime-auth-dev"
    openssl x509 -req -in client.csr -days "$DAYS" \
        -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt
    rm -f client.csr
    echo "[+] generated example client cert"
fi

# Make sure nothing is world-readable.
chmod 600 ./*.key

echo
echo "Done. Files in $CERT_DIR:"
ls -la
