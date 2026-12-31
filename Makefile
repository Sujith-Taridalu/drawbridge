# Common tasks. Run `make help` to list them.

DB_URL      ?= postgres://drawbridge:drawbridge@127.0.0.1:5432/drawbridge?sslmode=disable
TEST_DB_URL ?= postgres://drawbridge:drawbridge@127.0.0.1:5432/drawbridge_test?sslmode=disable
LOAD_DB_URL ?= postgres://drawbridge:drawbridge@127.0.0.1:5432/drawbridge_load?sslmode=disable

.PHONY: help db db-stop dev-pki run prometheus prom-check test test-integration fmt image lint-ci \
	gate-up gate-down gate-waivers gate-rescan e2e-kind loadtest

help: ## List the available targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

db: ## Start a throwaway Postgres in Docker, with a second database for tests
	docker run -d --name drawbridge-db -p 127.0.0.1:5432:5432 \
		-e POSTGRES_USER=drawbridge -e POSTGRES_PASSWORD=drawbridge -e POSTGRES_DB=drawbridge postgres:16
	@until docker exec drawbridge-db pg_isready -U drawbridge >/dev/null 2>&1; do sleep 1; done
	docker exec -i drawbridge-db psql -q -v ON_ERROR_STOP=1 -U drawbridge -d drawbridge < internal/store/roles.sql
	docker exec drawbridge-db createdb -U drawbridge drawbridge_test

db-stop: ## Stop and delete the throwaway Postgres
	docker rm -f drawbridge-db

# Development identities, in the trust domain policy/identities.json gives
# the development operator's roles in.
DEV_PKI := .dev-pki
DEV_TD  := dev.drawbridge.internal

dev-pki: ## Make throwaway development certificates in .dev-pki/ (valid one day)
	scripts/dev-pki.sh $(DEV_PKI) $(DEV_TD) api=/api@localhost operator=/operator prometheus=/prometheus

run: dev-pki ## Run the API over mutual TLS with fresh dev certificates (then: . scripts/dev-env.sh)
	DRAWBRIDGE_DATABASE_URL='$(DB_URL)' go run ./cmd/drawbridge-api migrate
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
	LOAD_DB_URL='$(LOAD_DB_URL)' scripts/loadtest/run.sh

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
