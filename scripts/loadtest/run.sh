#!/usr/bin/env bash
# Load-test a fresh API: an empty database, a freshly built API binary on
# :8443 with the development identities, then loadtest.py against it.
# "make loadtest" runs it; it needs "make db", vegeta, and the venv active
# (for the drawbridge CLI). Only the drawbridge_load database is dropped
# and recreated. Results go to .loadtest/.
#
# The API and the migrations sign in to it with the development
# certificates, as make run's do, so there is no password here.
# DB_CONTAINER and DB_PORT (the Makefile's) pick another dev database.
set -euo pipefail

out=.loadtest
db=drawbridge_load
container=${DB_CONTAINER:-drawbridge-db}
port=${DB_PORT:-5432}
tls="sslmode=verify-full&sslrootcert=.dev-pki/bundle.pem"
url="postgres://drawbridge_api@localhost:$port/$db?$tls&sslcert=.dev-pki/api.pem&sslkey=.dev-pki/api-key.pem"
migrate_url="postgres://drawbridge@localhost:$port/$db?$tls&sslcert=.dev-pki/migrate.pem&sslkey=.dev-pki/migrate-key.pem"

for tool in docker go vegeta drawbridge lsof; do
  command -v "$tool" >/dev/null || { echo "loadtest: $tool not found (for drawbridge: . .venv/bin/activate)" >&2; exit 1; }
done
if lsof -nP -iTCP:8443 -sTCP:LISTEN >/dev/null; then
  echo "loadtest: something already listens on :8443 (make run?); stop it first" >&2
  exit 1
fi

mkdir -p "$out"
# Owned by drawbridge, as make db's drawbridge is, so migrate may make
# the schema.
docker exec -u postgres "$container" psql -q -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db OWNER drawbridge"
go build -o "$out/drawbridge-api" ./cmd/drawbridge-api
DRAWBRIDGE_DATABASE_URL="$migrate_url" "$out/drawbridge-api" migrate >"$out/migrate.log" 2>&1 ||
  { echo "loadtest: migrate failed; see $out/migrate.log" >&2; exit 1; }

# Verdicts are asked as the deploy gate asks them, with the gate's
# budget: the development operator is a reader, whose budget (20 a second)
# is far below the rates measured. The gate identity exists only in this
# copy of the identities file, for this API, not in policy/identities.json.
python3 -I - policy/identities.json "$out/identities.json" <<'EOF'
import json, sys
doc = json.load(open(sys.argv[1]))
doc["identities"].append({"id": "spiffe://dev.drawbridge.internal/loadtest/gate", "roles": ["gate"],
                          "why": "make loadtest only: asks for verdicts as the webhook does"})
json.dump(doc, open(sys.argv[2], "w"), indent=2)
EOF

# The binary itself, not "go run": $! is then the API, and the trap stops
# exactly that process.
DRAWBRIDGE_DATABASE_URL="$url" \
  DRAWBRIDGE_SVID_CERT=.dev-pki/api.pem DRAWBRIDGE_SVID_KEY=.dev-pki/api-key.pem \
  DRAWBRIDGE_SVID_BUNDLE=.dev-pki/bundle.pem DRAWBRIDGE_TRUST_DOMAIN=dev.drawbridge.internal \
  DRAWBRIDGE_IDENTITIES="$out/identities.json" \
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
