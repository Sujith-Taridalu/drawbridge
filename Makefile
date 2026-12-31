# Common tasks. Run `make help` to list them.

# The development database (scripts/dev-db.sh). The API and the migrations
# sign in with .dev-pki certificates, as in the cluster. The tests sign in
# as the superuser with this throwaway password, which works only from this
# machine.
DB_CONTAINER ?= drawbridge-db
DB_PORT      ?= 5432
DB_PASSWORD  ?= drawbridge
DB_TLS        = sslmode=verify-full&sslrootcert=$(DEV_PKI)/bundle.pem
DB_URL       ?= postgres://drawbridge_api@localhost:$(DB_PORT)/drawbridge?$(DB_TLS)&sslcert=$(DEV_PKI)/api.pem&sslkey=$(DEV_PKI)/api-key.pem
MIGRATE_URL  ?= postgres://drawbridge@localhost:$(DB_PORT)/drawbridge?$(DB_TLS)&sslcert=$(DEV_PKI)/migrate.pem&sslkey=$(DEV_PKI)/migrate-key.pem
TEST_DB_URL  ?= postgres://postgres:$(DB_PASSWORD)@127.0.0.1:$(DB_PORT)/drawbridge_test?sslmode=require
export DB_CONTAINER DB_PORT

.PHONY: help db db-stop dev-pki run prometheus prom-check test test-integration fmt image lint-ci \
	gate-up gate-down gate-waivers gate-rescan e2e-kind loadtest

help: ## List the available targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

db: dev-pki ## Start a throwaway Postgres in Docker (TLS, certificate sign-in), with a second database for tests
	DB_PASSWORD='$(DB_PASSWORD)' scripts/dev-db.sh start

db-stop: ## Stop and delete the throwaway Postgres
	docker rm -f $(DB_CONTAINER)

# Development identities, in the trust domain policy/identities.json gives
# the development operator's roles in.
DEV_PKI := .dev-pki
DEV_TD  := dev.drawbridge.internal

dev-pki: ## Make throwaway development certificates in .dev-pki/ (valid one day)
	scripts/dev-pki.sh $(DEV_PKI) $(DEV_TD) api=/api@localhost operator=/operator prometheus=/prometheus \
		db=/db@localhost migrate=/migrate loadgate=/loadtest/gate

run: dev-pki ## Run the API over mutual TLS with fresh dev certificates (then: . scripts/dev-env.sh)
	scripts/dev-db.sh certs
	DRAWBRIDGE_DATABASE_URL='$(MIGRATE_URL)' go run ./cmd/drawbridge-api migrate
	DRAWBRIDGE_DATABASE_URL='$(DB_URL)' \
	DRAWBRIDGE_SVID_CERT=$(DEV_PKI)/api.pem DRAWBRIDGE_SVID_KEY=$(DEV_PKI)/api-key.pem \
	DRAWBRIDGE_SVID_BUNDLE=$(DEV_PKI)/bundle.pem DRAWBRIDGE_TRUST_DOMAIN=$(DEV_TD) \
	DRAWBRIDGE_IDENTITIES=policy/identities.json \
	go run ./cmd/drawbridge-api

prometheus: ## Run a local Prometheus that scrapes make run's API (http://127.0.0.1:9090)
	prometheus --config.file=deploy/prometheus/prometheus.yml --storage.tsdb.path=.prometheus \
		--web.listen-address=127.0.0.1:9090

prom-check: ## Check the Prometheus configuration and rules, and run the rules' unit tests (needs promtool)
	promtool check config --syntax-only deploy/prometheus/prometheus.yml
	promtool check rules deploy/prometheus/rules.yml
	promtool test rules deploy/prometheus/rules_test.yml

loadtest: dev-pki ## Load-test a fresh API on an empty database, results in .loadtest/ (needs make db, vegeta, the venv; ~10 min)
	scripts/dev-db.sh certs
	scripts/loadtest/run.sh

test: ## Run Go and Python tests that need no database
	go vet ./...
	go test -race ./...
	cd python && python3 -m pytest -q

test-integration: prom-check ## Run every test, including the SQL against a real Postgres
	DRAWBRIDGE_TEST_DSN='$(TEST_DB_URL)' go test -race -count=1 ./...
	cd python && python3 -m pytest -q

fmt: ## Format the Go code
	gofmt -w .

image: ## Build the API image as an OCI tarball (image.tar), as CI does
	docker buildx build --provenance=false --sbom=false --tag drawbridge-api:local \
		--output type=oci,dest=image.tar .
	cd python && python3 -m drawbridge image-digest ../image.tar

lint-ci: ## Lint the GitHub Actions workflow (needs actionlint and zizmor)
	actionlint
	zizmor .github/

gate-up: ## Start the deploy gate on a local kind cluster (or update it)
	scripts/gate-up.sh

gate-down: ## Delete the local deploy gate cluster and everything in it
	kind delete cluster --name drawbridge

gate-waivers: ## Load policy/waivers.json into the cluster's Drawbridge
	scripts/gate-api.sh waivers-load --commit "$$(scripts/waiver-commit.sh policy/waivers.json)" policy/waivers.json

gate-rescan: ## Rescan every image running in the cluster
	scripts/rescan.sh

e2e-kind: ## End-to-end test of the deploy gate on a throwaway cluster (~5 min)
	scripts/e2e-kind.sh
