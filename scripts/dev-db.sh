#!/usr/bin/env bash
# The development Postgres, set up the way the cluster's is: TLS 1.3 only,
# no plain TCP, and the API and the migrations signing in with certificates
# from .dev-pki/ (scripts/dev-db/pg_hba.conf maps their CNs to
# drawbridge_api and drawbridge). Unlike the cluster, the superuser,
# postgres, may also sign in with a password over TLS, from this machine
# only: the tests and the load test use it to make roles and databases.
#
#   scripts/dev-db.sh start    start a new container with a test database
#   scripts/dev-db.sh certs    give the running one the current .dev-pki files
#
# "make db" and "make run" call it. dev-pki makes a new CA every time, so
# make run hands the database the new one before the API connects.
# DB_PASSWORD (the superuser's) comes from the environment, which the
# Makefile sets, and is passed to docker by name so it is not on a command
# line. DB_CONTAINER and DB_PORT pick another container and port.
set -euo pipefail
cd "$(dirname "$0")/.."

name=${DB_CONTAINER:-drawbridge-db}
port=${DB_PORT:-5432}
image=postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084

# Copied in and made the postgres user's: Postgres refuses a key that
# others can read, and a bind mount keeps the host's owner.
install_certs='install -d -o postgres -m 700 /tls &&
  install -o postgres -m 600 /dev-pki/db.pem /dev-pki/db-key.pem /dev-pki/bundle.pem /tls/'

if [[ ! -f .dev-pki/db.pem ]]; then
  echo "dev-db: no .dev-pki/db.pem; run make dev-pki" >&2
  exit 1
fi

case ${1:-} in
start)
  export POSTGRES_PASSWORD=${DB_PASSWORD:?set DB_PASSWORD (make db does)}
  docker run -d --name "$name" -p "127.0.0.1:$port:5432" -e POSTGRES_PASSWORD -e POSTGRES_DB=drawbridge \
    -v "$PWD/.dev-pki:/dev-pki:ro" -v "$PWD/scripts/dev-db:/conf:ro" \
    -v "$PWD/internal/store/roles.sql:/docker-entrypoint-initdb.d/roles.sql:ro" \
    --entrypoint bash "$image" -c "$install_certs && exec docker-entrypoint.sh postgres \
      -c ssl=on -c ssl_min_protocol_version=TLSv1.3 \
      -c ssl_cert_file=/tls/db.pem -c ssl_key_file=/tls/db-key.pem -c ssl_ca_file=/tls/bundle.pem \
      -c hba_file=/conf/pg_hba.conf -c ident_file=/conf/pg_ident.conf" >/dev/null
  # Over TCP: while initdb runs, the image's temporary server listens on
  # its socket only.
  until docker exec "$name" pg_isready -q -h 127.0.0.1; do sleep 1; done
  docker exec -u postgres "$name" createdb drawbridge_test
  echo "dev-db: $name on 127.0.0.1:$port, databases drawbridge and drawbridge_test"
  ;;
certs)
  docker exec "$name" bash -c "$install_certs"
  docker exec -u postgres "$name" psql -qAt -c 'SELECT pg_reload_conf()' >/dev/null
  ;;
*)
  echo "usage: $0 start|certs" >&2
  exit 2
  ;;
esac
