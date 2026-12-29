#!/usr/bin/env bash
# Runs the drawbridge CLI against the cluster's API through kubectl
# port-forward, with the token read from the cluster's Secret. The token
# stays in this process's environment; it is never printed.
#
#   scripts/gate-api.sh summary
#   scripts/gate-api.sh verdict sha256:...
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=${CLUSTER:-drawbridge}
port=${GATE_API_PORT:-18080}
k() { kubectl --context "kind-$cluster" "$@"; }

k -n drawbridge-system port-forward --address 127.0.0.1 svc/drawbridge-api "$port:8080" >/dev/null 2>&1 &
forward=$!
trap 'kill "$forward" 2>/dev/null || true' EXIT
for _ in $(seq 100); do
  curl -fsS -o /dev/null "http://127.0.0.1:$port/healthz" 2>/dev/null && break
  sleep 0.1
done

DRAWBRIDGE_API_TOKEN=$(k -n drawbridge-system get secret drawbridge-api -o jsonpath='{.data.token}' | base64 -d)
export DRAWBRIDGE_API_TOKEN
DRAWBRIDGE_URL="http://127.0.0.1:$port" drawbridge "$@"
