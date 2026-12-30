#!/usr/bin/env bash
# Runs the drawbridge CLI against the cluster's API through kubectl
# port-forward, as the operator.
#
# The operator's identity is an X.509-SVID minted for this one run by the
# SPIRE server (scripts/mint-svid.sh), named after the user the Kubernetes
# API server says you are: spiffe://drawbridge.internal/operator/USER. Its
# roles are whatever policy/identities.json gives that ID; kind's admin is
# kubernetes-admin. It lives 15 minutes, in a private temporary directory
# deleted on exit.
#
#   scripts/gate-api.sh summary
#   scripts/gate-api.sh verdict sha256:...
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=${CLUSTER:-drawbridge}
port=${GATE_API_PORT:-18443}
k() { kubectl --context "kind-$cluster" "$@"; }

user=$(k auth whoami -o jsonpath='{.status.userInfo.username}')
if ! [[ $user =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "gate-api: kubectl user $user cannot be part of a SPIFFE ID" >&2
  exit 2
fi
id="spiffe://drawbridge.internal/operator/$user"

umask 077
dir=$(mktemp -d)
forward=
# The key goes first, whatever happens after.
cleanup() {
  rm -rf "$dir"
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true # reaped quietly, without bash's "Terminated"
  fi
}
trap cleanup EXIT

scripts/mint-svid.sh "$id" "$dir" 15m

# kubectl itself, not the k function: $! of a backgrounded function is a
# subshell, and killing it would leave the port-forward running.
kubectl --context "kind-$cluster" -n drawbridge-system port-forward --address 127.0.0.1 \
  svc/drawbridge-api "$port:8443" >/dev/null 2>&1 &
forward=$!
for _ in $(seq 100); do
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  sleep 0.1
done

# The certificate names the Service, not 127.0.0.1: check it by that name.
DRAWBRIDGE_API_URL="https://127.0.0.1:$port" \
DRAWBRIDGE_API_SERVER_NAME=drawbridge-api.drawbridge-system.svc \
DRAWBRIDGE_API_ID=spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-api \
DRAWBRIDGE_SVID_CERT="$dir/svid.pem" DRAWBRIDGE_SVID_KEY="$dir/svid_key.pem" DRAWBRIDGE_SVID_BUNDLE="$dir/bundle.pem" \
  drawbridge "$@"
