#!/usr/bin/env bash
# A throwaway certificate authority for the conformance run, and certificates it signs for Guardian
# (guardian.test) and for the suite's own address (localhost.emobix.co.uk). Written to conformance/certs.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs && cd certs
openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj "/CN=Guardian conformance CA" \
  -keyout ca.key -out ca.crt 2>/dev/null
for name in guardian:guardian.test suite:localhost.emobix.co.uk; do
  file=${name%%:*} host=${name#*:}
  openssl req -newkey rsa:3072 -nodes -subj "/CN=$host" -keyout "$file.key" -out "$file.csr" 2>/dev/null
  openssl x509 -req -in "$file.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth' "$host") -out "$file.crt" 2>/dev/null
done
# nginx in both containers reads the keys as another user.
chmod 644 ./*.key ./*.crt
