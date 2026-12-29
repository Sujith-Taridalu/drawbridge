#!/usr/bin/env bash
# Makes the webhook's serving certificate: a P-256 leaf valid for 30 days,
# for the webhook Service's DNS name, signed by a one-year CA made for it.
# The CA's key is deleted at the end, so nobody can sign another
# certificate the API server would trust for this webhook; renewing means
# a new CA, which scripts/gate-up.sh installs.
#
#   scripts/webhook-certs.sh DIR    writes DIR/ca.crt, DIR/tls.crt, DIR/tls.key
set -euo pipefail

dir=${1:?usage: $0 DIR}
name=drawbridge-webhook.drawbridge-system.svc
umask 077

openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 365 -subj "/CN=drawbridge webhook CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign" 2>/dev/null

openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$dir/tls.key" -out "$dir/tls.csr" -subj "/CN=$name" 2>/dev/null

printf '%s\n' "subjectAltName=DNS:$name" "basicConstraints=critical,CA:FALSE" \
  "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth" > "$dir/leaf.ext"
openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
  -days 30 -extfile "$dir/leaf.ext" -out "$dir/tls.crt" 2>/dev/null

rm -f "$dir/ca.key" "$dir/tls.csr" "$dir/leaf.ext"
openssl verify -CAfile "$dir/ca.crt" "$dir/tls.crt" >/dev/null
