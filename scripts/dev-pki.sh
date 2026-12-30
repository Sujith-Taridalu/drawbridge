#!/usr/bin/env bash
# Make throwaway SPIFFE identities for development, tests and CI: one CA
# and an X.509-SVID for each name given, valid for one day.
#
#   scripts/dev-pki.sh DIR TRUST_DOMAIN NAME=PATH[@DNS] ...
#   scripts/dev-pki.sh .dev-pki dev.drawbridge.internal api=/api@localhost operator=/operator
#
# writes DIR/bundle.pem (the CA certificate, the trust bundle) and, for each
# name, DIR/NAME.pem and DIR/NAME-key.pem: a certificate for
# spiffe://TRUST_DOMAIN/PATH, with DNS as a DNS name if given (the server
# needs one, to be checked by name). The CA's private key is deleted once
# the certificates are signed, so nothing else can be issued from it.
#
# In a cluster SPIRE issues identities; this is for where there is no SPIRE.
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 DIR TRUST_DOMAIN NAME=PATH[@DNS] ..." >&2
  exit 2
fi
dir=$1 td=$2
shift 2
if ! [[ $td =~ ^[a-z0-9._-]{1,255}$ ]]; then
  echo "dev-pki: $td is not a trust domain" >&2
  exit 2
fi

# Private keys are written as mode 600 in a mode 700 directory.
umask 077
mkdir -p "$dir"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

key "$work/ca-key.pem"
openssl req -x509 -new -config "$work/openssl.cnf" -extensions ca -key "$work/ca-key.pem" \
  -subj "/O=Drawbridge development/CN=$td development CA" -days 1 -out "$dir/bundle.pem"

for spec in "$@"; do
  name=${spec%%=*} rest=${spec#*=}
  path=${rest%%@*} dns=
  [[ $rest == *@* ]] && dns=${rest#*@}
  if ! [[ $name =~ ^[a-z0-9-]+$ && $path =~ ^(/[A-Za-z0-9._-]+)+$ ]] || [[ $path =~ /\.\.?(/|$) ]]; then
    echo "dev-pki: $spec is not NAME=PATH[@DNS]" >&2
    exit 2
  fi
  if [[ -n "$dns" ]] && ! [[ $dns =~ ^[a-z0-9.-]+$ ]]; then
    echo "dev-pki: $dns is not a DNS name" >&2
    exit 2
  fi
  san="URI:spiffe://$td$path"
  [[ -n "$dns" ]] && san="$san,DNS:$dns"
  # Both usages, as SPIRE issues them: the same SVID serves and calls.
  cat >"$work/$name.ext" <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = $san
authorityKeyIdentifier = keyid
EOF
  key "$dir/$name-key.pem"
  openssl req -new -config "$work/openssl.cnf" -key "$dir/$name-key.pem" \
    -subj "/O=Drawbridge development/CN=$name" -out "$work/$name.csr"
  openssl x509 -req -in "$work/$name.csr" -CA "$dir/bundle.pem" -CAkey "$work/ca-key.pem" \
    -set_serial "0x$(openssl rand -hex 16)" -days 1 -extfile "$work/$name.ext" \
    -out "$dir/$name.pem" 2>/dev/null
  echo "dev-pki: $dir/$name.pem is spiffe://$td$path${dns:+ (DNS $dns)}"
done
