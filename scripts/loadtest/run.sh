#!/usr/bin/env bash
# Load-test a fresh API: an empty database, a freshly built API binary on
# :8443 with the development identities, then loadtest.py against it.
# "make loadtest" runs it; it needs "make db", vegeta, and the venv active
# (for the drawbridge CLI). Only the drawbridge_load database is dropped
# and recreated. Results go to .loadtest/.
#
#   LOAD_DB_URL=postgres://...@127.0.0.1:5432/drawbridge_load?... scripts/loadtest/run.sh
#
# The Makefile sets LOAD_DB_URL for "make db"'s container, next to DB_URL.
set -euo pipefail

out=.loadtest
db=drawbridge_load
url=${LOAD_DB_URL:?set LOAD_DB_URL (make loadtest does)}
# The API must use the database this script empties, and nothing else.
case $url in
  "postgres://"*"@127.0.0.1:5432/$db?"*) ;;
  *) echo "loadtest: LOAD_DB_URL must name $db on 127.0.0.1:5432" >&2; exit 1 ;;
esac

for tool in docker go vegeta drawbridge lsof; do
  command -v "$tool" >/dev/null || { echo "loadtest: $tool not found (for drawbridge: . .venv/bin/activate)" >&2; exit 1; }
done
if lsof -nP -iTCP:8443 -sTCP:LISTEN >/dev/null; then
  echo "loadtest: something already listens on :8443 (make run?); stop it first" >&2
  exit 1
fi

mkdir -p "$out"
docker exec drawbridge-db psql -U drawbridge -q -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db"
go build -o "$out/drawbridge-api" ./cmd/drawbridge-api
DRAWBRIDGE_DATABASE_URL="$url" "$out/drawbridge-api" migrate >"$out/migrate.log" 2>&1 ||
  { echo "loadtest: migrate failed; see $out/migrate.log" >&2; exit 1; }

# The binary itself, not "go run": $! is then the API, and the trap stops
# exactly that process.
DRAWBRIDGE_DATABASE_URL="$url" \
  DRAWBRIDGE_SVID_CERT=.dev-pki/api.pem DRAWBRIDGE_SVID_KEY=.dev-pki/api-key.pem \
  DRAWBRIDGE_SVID_BUNDLE=.dev-pki/bundle.pem DRAWBRIDGE_TRUST_DOMAIN=dev.drawbridge.internal \
  DRAWBRIDGE_IDENTITIES=policy/identities.json \
  "$out/drawbridge-api" >"$out/api.log" 2>&1 &
api=$!
trap 'kill "$api" 2>/dev/null; wait "$api" 2>/dev/null || true' EXIT

# shellcheck source=scripts/dev-env.sh
. scripts/dev-env.sh
for _ in $(seq 30); do
  drawbridge summary >/dev/null 2>&1 && break
  kill -0 "$api" 2>/dev/null || { echo "loadtest: the API exited; see $out/api.log" >&2; exit 1; }
  sleep 1
done
python3 -I scripts/loadtest/loadtest.py
