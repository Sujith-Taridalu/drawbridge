# Drawbridge

A security control plane for deployments. Drawbridge collects vulnerability
findings from several scanners, works out which ones matter, and (in later
phases) decides what is allowed to ship.

**Status: phase 1 of 6.** The findings service, risk prioritizer and CLI are
built and tested. The Trivy parser has been checked against real Trivy 0.77
output (image, filesystem and config scans) and the prioritizer against the
live EPSS and KEV feeds. A scan resolves only the kinds of finding it looked
for, so separate Trivy filesystem and config scans of one project can be
uploaded under one name. The Nessus parser has not yet been checked against
a real export. The deploy gate, workload identity and the rest are on the
[roadmap](#roadmap).

## What phase 1 does

- **Ingests** reports from Trivy (images, filesystems, IaC, secrets),
  SonarQube (static analysis) and Tenable Nessus (hosts) through one API.
- **Normalizes** them into a single finding model and **deduplicates** them,
  so the same problem reported twice, or by two scanners, is one row.
- **Tracks the lifecycle**: a finding is new, stays open, is resolved when no
  scanner reports it any more, and is reopened if it comes back.
- **Prioritizes** with threat intelligence: EPSS (how likely a CVE is to be
  exploited) and the CISA KEV catalog (CVEs being exploited now) turn a
  severity into a risk score and a fix deadline.

```mermaid
flowchart LR
    T[Trivy] --> CLI
    S[SonarQube] --> CLI
    N[Nessus] --> CLI
    CLI[drawbridge CLI<br/>Python] -->|POST /v1/scans| API
    P[Prioritizer<br/>Python] -->|GET findings<br/>POST enrichments| API
    EPSS[(FIRST EPSS)] --> P
    KEV[(CISA KEV)] --> P
    API[drawbridge-api<br/>Go] --> DB[(Postgres)]
```

The API is the only component that touches the database. Everything else is
a client of it, which gives one place to authenticate, authorize and audit.

## Quick start

You need Go 1.23+, Python 3.11+ and a Postgres 14+ database.

```sh
# 1. A database. Any Postgres works; this starts a throwaway one in Docker.
make db

# 2. The API. It refuses to start without a token of at least 32 characters.
export DRAWBRIDGE_DATABASE_URL='postgres://drawbridge:drawbridge@127.0.0.1:5432/drawbridge?sslmode=disable'
export DRAWBRIDGE_API_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
go run ./cmd/drawbridge-api

# 3. In a second terminal (export the same token there), install the CLI.
pip install -e ./python
```

Then run the demo, which walks through the whole lifecycle with the sample
reports in `samples/`. It needs an empty database: its scoring step uses
offline sample feeds and would overwrite real scores, so it refuses a
database that already has findings unless given `--force`.

```sh
./scripts/demo.sh
```

It uploads three reports, scores the findings, then uploads a scan of the
rebuilt image and shows four findings being resolved:

```
ID  RISK  SEV       KEV  EPSS   DUE   VULNERABILITY             COMPONENT      ASSET
10  98.0  critical  yes  0.944  7d    NESSUS-155999             8080/tcp       web01.lab.local
7   95.0  critical       -      7d    SECRET-aws-access-key-id  app/config.py  registry.example.com/web/nginx:stable
1   90.0  high      yes  0.710  7d    CVE-2023-4911             libc6          registry.example.com/web/nginx:stable
...
4   12.2  low            0.002  180d  CVE-2011-3374             apt            registry.example.com/web/nginx:stable
```

With your own scanners:

```sh
# Trivy's report does not record which scanners ran, so every Trivy upload
# says so with --scanners: the same value as trivy's own --scanners flag
# (its default for image and fs scans is vuln,secret).
trivy image --format json -o report.json nginx:1.25
drawbridge upload --source trivy --scanners vuln,secret report.json --idempotency-key "$CI_RUN_ID"

# A filesystem scan of "." does not say which project it was, so name it.
trivy fs --format json -o report-fs.json .
drawbridge upload --source trivy --scanners vuln,secret report-fs.json --asset github.com/acme/web

# trivy config looks only for misconfigurations. Declared as such, it can
# share the asset name with the fs scan without resolving its findings.
trivy config --format json -o report-config.json .
drawbridge upload --source trivy --scanners misconfig report-config.json --asset github.com/acme/web

drawbridge enrich          # fetches live EPSS and KEV data
drawbridge findings --min-risk 80
```

## API

All `/v1` routes need `Authorization: Bearer <token>`.

| Route | Purpose |
|---|---|
| `POST /v1/scans?source=trivy\|sonarqube\|nessus` | Upload a raw report. For Trivy, `scanners=` is required: the value of trivy's `--scanners` flag (`vuln`, `misconfig`, `secret`, `license`). Optional `Idempotency-Key` header makes retries safe. `asset=` names the scanned asset for reports that do not: required for a clean SonarQube export and for `trivy fs` or `trivy config` of a relative path such as `.`. |
| `GET /v1/findings` | List findings, riskiest first. Filters: `status`, `severity`, `asset`, `source`, `cve`, `kev`, `min_risk`, `limit`, `offset`. |
| `GET /v1/findings/{id}` | One finding. |
| `POST /v1/enrichments` | Attach EPSS, KEV, risk score and deadline to findings. Used by the prioritizer. |
| `GET /v1/summary` | Headline counts. |
| `GET /healthz`, `GET /readyz` | Liveness and readiness probes. No token needed. |

## How the risk score works

```
impact     = CVSS / 10                        (severity stands in if there is no CVSS)
likelihood = sqrt(EPSS)                       (0.5 if unknown, 1.0 for leaked secrets)
score      = 100 x impact x (0.3 + 0.7 x likelihood)
on the KEV list  ->  score is at least 90
```

| Score | Fix within |
|---|---|
| 80+ | 7 days |
| 60+ | 30 days |
| 30+ | 90 days |
| below 30 | 180 days |

The numbers live in one `Policy` object in `python/drawbridge/scoring.py`.
The reasoning behind them is in [docs/DESIGN.md](docs/DESIGN.md).

## Tests

```sh
make test               # Go unit tests and Python tests; no database needed
make test-integration   # also runs the SQL against a real Postgres
```

The store tests run against a real database on purpose: the interesting
logic (upserts, resolution, locking) is in the SQL, and a mock would not
exercise it.

## Layout

```
cmd/drawbridge-api/     the server binary: configuration, startup, shutdown
internal/finding/       the normalized finding model and its fingerprint
internal/parser/        one file per scanner format
internal/store/         Postgres: schema migrations and all SQL
internal/api/           HTTP routes, middleware, input validation
python/drawbridge/      CLI, API client, threat feeds, risk scoring
samples/                example scanner reports and feed snapshots
docs/                   design document, code walkthrough, interview questions
```

## Known limits

- The files in `samples/` are hand-written in each scanner's format, for the
  demo. The EPSS values in `samples/feeds/` are illustrative. Real scanner
  output for the parser tests is in `internal/parser/testdata/`; so far it
  covers Trivy only.
- Authentication is one shared bearer token. It proves the caller knows the
  secret, not who the caller is. Phase 4 replaces it.
- Uploading a scan filtered by severity (for example
  `trivy --severity HIGH`) resolves every finding the filter left out.
  Always upload the full report. Filtering by scanner is safe as long as
  `--scanners` says what ran.
- `--scanners` is trusted. Declaring `secret` for a scan that did not look
  for secrets resolves the asset's open secrets. The API catches the
  opposite mistake (a report holding a kind it did not declare), not this
  one, because the report cannot show what was not looked for.
- A Windows path such as `C:\src\app` in a Trivy filesystem report is
  treated as relative and needs `--asset`.

## Roadmap

1. **Core** (done): ingest, lifecycle, prioritizer, API, CLI.
2. **Pipeline**: CI that scans Drawbridge itself with Trivy and SonarQube,
   builds an SBOM and signs the image.
3. **Deploy gate**: a Kubernetes admission webhook that blocks images that
   are unsigned, unscanned or over policy.
4. **Zero Trust**: SPIFFE/SPIRE workload identities and mutual TLS between
   every component; the bearer token goes away.
5. **Hardening**: short-lived database credentials, tamper-evident audit
   log, metrics, load tests.
6. **Stretch**: attestation checks before secrets are released (simulated).
