#!/usr/bin/env bash
# Mints an X.509-SVID for ID from the cluster's SPIRE server, valid for
# TTL, and writes it to DIR as svid.pem, svid_key.pem and bundle.pem
# (mode 600). The key goes from the SPIRE server straight into the file;
# it is never printed.
#
# Minting goes through kubectl exec into spire-server-0, so only someone
# allowed to exec there can do it, and that person can mint any ID: the
# SPIRE server is the root of every identity in the cluster (see the
# threat model).
#
# DNS, if given, goes in as a DNS name, which SPIRE also makes the CN: the
# e2e test uses it to show that Postgres, which reads only the CN, cannot
# tell two IDs with the same DNS name apart.
#
#   scripts/mint-svid.sh spiffe://drawbridge.internal/operator/NAME DIR 15m [DNS]
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "usage: $0 SPIFFE_ID DIR TTL [DNS]" >&2
  exit 2
fi
id=$1 dir=$2 ttl=$3
dns=()
[[ $# -eq 4 ]] && dns=(-dns "$4")
cluster=${CLUSTER:-drawbridge}
umask 077
mkdir -p "$dir"

# stdin from /dev/null: without it, exec waits for input that never comes.
kubectl --context "kind-$cluster" -n spire-mgmt exec spire-server-0 -c spire-server -- \
  /opt/spire/bin/spire-server x509 mint -spiffeID "$id" -ttl "$ttl" ${dns[@]+"${dns[@]}"} -output json </dev/null |
  python3 -I -c '
import base64, json, os, sys, textwrap

def pem(kind, der):
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
    return f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n"

def write(name, text):
    fd = os.open(os.path.join(sys.argv[1], name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)

m = json.load(sys.stdin)
write("svid.pem", "".join(pem("CERTIFICATE", base64.b64decode(c)) for c in m["x509_svid"]))
write("svid_key.pem", pem("PRIVATE KEY", base64.b64decode(m["private_key"])))
write("bundle.pem", "".join(pem("CERTIFICATE", base64.b64decode(c)) for c in m["root_cas"]))
' "$dir"
