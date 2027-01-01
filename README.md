# Drawbridge

A security control plane for deployments. Drawbridge collects vulnerability
findings from several scanners, works out which ones matter, and (in later
phases) decides what is allowed to ship.

**Status: phase 5 of 6.** Phases 1 to 5 are merged: the findings service
and CLI, the build pipeline, the deploy gate, Zero Trust (no shared token;
every caller has a SPIFFE identity, all traffic to the API is mutual TLS,
and each identity may call only what it needs), and hardening (metrics and
objectives, a load test, certificate sign-in to Postgres, a hash-chained
audit log, limits, a verdict cache with two API replicas, and an inventory
of running digests). Main's CI is green and its images are signed. The
end-to-end test runs on a local kind cluster; the deploy gate has not run
on any cluster but kind. The Nessus parser has still not been checked
against a real export. Phase 6 has not started; it and the rest are on the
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

## What phase 2 adds: the build pipeline

Every push and pull request to main runs `.github/workflows/ci.yml`:

    test ──┬── sast ───┐
           └── build ──┴── gate ── sign (push to main only)

- **test**: Go and Python tests, the SQL against a real Postgres, coverage.
- **sast**: SonarQube Cloud analysis and its quality gate, then
  `drawbridge sonar-export` writes every issue into one file.
- **build**: the image (`Dockerfile`: a static binary on distroless,
  non-root, bases pinned by digest) as an OCI tarball, its CycloneDX SBOM,
  and Trivy scans of the image and the repository.
- **gate**: starts Drawbridge from the image just built, uploads this run's
  results, scores them live with EPSS and KEV, loads the reviewed waivers
  from `policy/waivers.json`, and runs `drawbridge gate`, which asks the
  API for its verdict (policy: risk above 80, KEV, secrets and unscored
  findings fail).
- **sign**: pushes the exact digest the gate judged to
  `ghcr.io/sujith-taridalu/drawbridge`, signs it with keyless cosign and
  attests the SBOM.

Why it is built this way is in [docs/DESIGN.md](docs/DESIGN.md), "The
build pipeline".

## What phase 3 adds: the deploy gate

On a Kubernetes cluster (a local kind cluster for now), a pod is admitted
only if every image it names, init and `kubectl debug` containers
included, is:

1. **referenced by digest**, never a tag;
2. **signed by this repository's CI on main**: sigstore policy-controller
   checks the signature and the SBOM attestation (identity, issuer, Rekor);
3. **known to Drawbridge and within policy**: scanned for vulnerabilities
   and secrets in the last 7 days, scored, nothing over 80 unless waived,
   no KEV finding and no secret.

The Drawbridge webhook asks the API (`POST /v1/verdicts`), so CI and the
cluster apply the same rules (`internal/policy`) and the same waivers
(`policy/waivers.json`). A pod nobody can judge is denied. Audit mode is
the rollout mode and the break-glass, and it is recorded. Decisions and
trade-offs: [docs/DESIGN.md](docs/DESIGN.md), "The deploy gate".

```sh
make gate-up            # kind cluster, Drawbridge, webhook, policy-controller (needs docker, kind, kubectl, helm)
scripts/import-image.sh ghcr.io/sujith-taridalu/drawbridge@sha256:...   # Trivy scan into Drawbridge
kubectl run app --image=ghcr.io/sujith-taridalu/drawbridge@sha256:...   # admitted, or told why not
scripts/gate-api.sh verdict sha256:...                                  # the same question from the CLI
make gate-waivers       # load policy/waivers.json
scripts/gate-mode.sh audit "INC-42: KEV in base image, fix due Friday"  # break-glass, recorded
scripts/gate-mode.sh enforce "INC-42 closed"
make gate-rescan        # rescan every image the cluster is running (run daily)
make e2e-kind           # the end-to-end test on a throwaway cluster
```

A ten-minute demo to run by hand, with the expected output of every
command: [docs/DEMO.md](docs/DEMO.md).

## What phase 4 adds: identities instead of a token

There is no shared secret any more. Every caller of the API presents an
X.509-SVID, a short-lived certificate naming its SPIFFE ID, over mutual
TLS 1.3, and the API allows each identity only the routes its roles
cover. Roles are assigned in `policy/identities.json`, which is reviewed
like the waiver file. Anything not listed is refused.

| Caller | Identity | Roles |
|---|---|---|
| The webhook, in the cluster | from SPIRE, by service account | `gate`: ask for verdicts, nothing else |
| An operator, through `scripts/gate-api.sh` | minted by SPIRE for 15 minutes, named after the kubectl user | `reader`, `uploader`, `prioritizer`, `waiver-loader`, and since phase 5 `auditor` |
| CI's gate job | a throwaway CA and SVIDs made for that run | the first four |
| `make run`, tests, the demo | `scripts/dev-pki.sh` | the same five as the operator |
| Ad-hoc waivers (`waiver-admin`) | nobody | |
| Prometheus (phase 5) | `spiffe://drawbridge.internal/ns/monitoring/sa/prometheus`; a dev one for `make prometheus` | `metrics`: read `/metrics`, nothing else |

- **Rotation without restarts.** SVIDs live an hour in the cluster.
  spiffe-helper renews them on disk and the API and webhook reload them.
  The end-to-end test runs with two-minute certificates and checks that
  every admission still gets a verdict across several rotations.
- **No stale connections.** The API checks the caller's certificate again
  on every request, not only at the handshake, so a long-lived connection
  cannot outlive its certificate. Clients drop old connections when they
  reload, and retry once when the API says the connection went stale.
- **Accountability.** Every request is logged with its caller. Each scan
  records who uploaded it (`drawbridge scan ID`), each waiver who created
  and who revoked it, and each file waiver the commit it came from.
- **The health check uses TLS too**, with the server's own identity.

Decisions and trade-offs: [docs/DESIGN.md](docs/DESIGN.md), "Zero Trust".

## What phase 5 adds: hardening

- **Metrics.** The API serves `GET /metrics` to the `metrics` role, and
  the webhook serves metrics on its own mutual-TLS port (9443) to an
  allowlist. Both write Prometheus's text format, with no new dependency.
  They count requests by route, verdicts, ingests by size, failed verdict
  requests, refused certificates, the database pool and when each
  process's certificate expires. `deploy/prometheus/rules.yml` turns three
  service level objectives into burn-rate alerts, each tested with
  `promtool test rules`. `make prometheus` runs a local Prometheus against
  `make run`.

| Objective | Target |
|---|---|
| Verdict availability, at the webhook | 99.9% over 30 days |
| Verdict latency, at the API | 99% within 300 ms |
| Ingests of at most 10,000 findings | 99% succeed within 5 s |

Decisions and trade-offs: [docs/DESIGN.md](docs/DESIGN.md), "Metrics and
service level objectives".

- **Load test.** `make loadtest` drives a fresh API with 200,000
  findings through uploads, listings and verdicts;
  [docs/LOADTEST.md](docs/LOADTEST.md) records the machine, the method and
  the figures before and after three fixes: ingest batched 1,000 findings
  to a statement (a 10,000-finding scan went from 9.3 s, past its
  objective, to 0.5 s), image verdicts that list ten findings and count
  the rest (a large pod's answer stays well under what the webhook
  reads), and no JIT compilation in the API's database sessions (the
  default listing's p99 from 448 to 227 ms at 200,000 findings).
- **Database credentials.** There is no database password in the
  cluster. Postgres serves its own SPIRE certificate and accepts only TLS
  1.3 with a client certificate: the API's SVID signs it in as
  `drawbridge_api`, which reads and writes rows but owns nothing, and a
  migrations Job with its own identity signs in as the schema's owner.
  The superuser is reachable only over the socket inside the pod. The API
  retires each database connection at a third of its certificate's
  lifetime, and refuses a database beyond loopback without verified TLS
  and a certificate. `make db` runs Postgres the same way. Decisions and
  trade-offs: [docs/DESIGN.md](docs/DESIGN.md), "Database credentials".
- **Audit log.** Scans, scores, waiver changes, deploy denials and
  refused calls are recorded in a hash-chained log, chained by the
  database, which the API's role may only append to.
  `drawbridge audit verify --anchor FILE` recomputes every hash outside
  the API and checks that the chain still passes through the head it saw
  last time. It is tamper-evident, not tamper-proof: whoever can write the
  table directly can rewrite events after the last anchor, and no check
  proves that every event was written. A lost write beside a denial is
  counted and alerted on. Decisions and trade-offs:
  [docs/DESIGN.md](docs/DESIGN.md), "Audit log".
- **Limits.** Each identity has a request budget, sized by its role
  (the gate's far above what the load test measured, a reader's 20 a
  second); over it, 429 with `Retry-After`, before the role check, so a
  flood of refused requests cannot flood the audit log. At most four
  uploads are ingested at once; the next waits up to a second, then gets
  503. The CLI waits and retries reads and keyed uploads only. A request
  whose client hangs up is logged at info as 499 and counted apart, not
  as a server error, while its time still counts towards latency.
  Decisions and trade-offs: [docs/DESIGN.md](docs/DESIGN.md), "Limits".
- **Riding out an API outage.** The API runs two replicas with a
  disruption budget; the e2e test evicts one while pods are admitted, and
  every admission gets its verdict. When the API still cannot answer
  (unreachable, timed out, 5xx or 429), the webhook decides a pod from
  verdicts the API gave in the last minute, if it has one for every image,
  and says so to the deployer, in the API server's audit log and in a
  counter. A refusal from the API is never overruled. The cost is that an
  allow can outlive a revoked waiver by up to that minute during an
  outage; `DRAWBRIDGE_VERDICT_CACHE_TTL=0s` turns it off. Postgres is
  still one instance: a restart took about 13 seconds of verdicts, and
  losing its node would lose all data. Decisions and trade-offs:
  [docs/DESIGN.md](docs/DESIGN.md), "Verdict cache and two API replicas".
- **Knowing what runs.** A reporter in the cluster,
  `drawbridge-inventory`, lists the pods every 30 seconds through the
  Kubernetes API (with the standard library, as a service account that may
  only list pods) and sends the image digests they name to the API, as its
  own SPIFFE identity. A digest that is running stays in the default view
  whatever its scan age, which closes the current-image blind spot;
  `drawbridge inventory` lists running digests never scanned or not
  scanned within the scan age, the ones to rescan first, and the summary
  counts them. The deploy gate does not read the inventory, so the
  reporter cannot admit or deny a pod. An inventory older than 10 minutes
  is ignored and opens a ticket. Decisions and trade-offs:
  [docs/DESIGN.md](docs/DESIGN.md), "Inventory of running digests".

### Verify an image

```sh
IMAGE=ghcr.io/sujith-taridalu/drawbridge@sha256:...   # always by digest
ID=https://github.com/Sujith-Taridalu/drawbridge/.github/workflows/ci.yml@refs/heads/main
cosign verify --certificate-identity "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE"
cosign verify-attestation --type cyclonedx --certificate-identity "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE"
```

### One-time setup on GitHub

1. **SonarQube Cloud**: import the repository (Free plan). Check that the
   organization and project keys match `SONAR_ORGANIZATION` and
   `SONAR_PROJECT_KEY` at the top of `ci.yml`. Under Administration →
   Analysis Method, turn **Automatic Analysis off** (CI analysis and
   automatic analysis cannot both run). Set a **new code definition**
   (for example "Previous version"), or the quality gate shows "Not
   computed".
2. Create a SonarQube Cloud token and save it as the repository secret
   `SONAR_TOKEN`.
3. After the first push to main, the image appears under the repository's
   Packages. GitHub's documentation says a package linked to a repository
   inherits the repository's access permissions but not its visibility, so
   check rather than assume: the `cosign verify` commands above work
   without logging in only if the package is public. For this repository
   they did after the first push (2026-12-29). To change it: the package
   page → Package settings → Change visibility.
4. Once a run on main is green, make the `gate` job a required status check
   for main.

### Exit codes

The CLI exits 0 on success, 1 when the gate or a digest check fails, and 2
on any error (bad input, the API or a feed unreachable). CI fails on both,
but the log says which happened.

## Quick start

You need Go 1.23+, Python 3.11+ and a Postgres 14+ database.

```sh
# 1. A database: a throwaway Postgres in Docker, set up like the
#    cluster's (TLS only; the API and the migrations sign in with
#    .dev-pki certificates). If you have a drawbridge-db container from
#    before phase 5's database change, run make db-stop first.
make db

# 2. The API, over mutual TLS only. make run first makes throwaway
#    development certificates in .dev-pki/ (scripts/dev-pki.sh, valid a day),
#    hands the database the new CA and runs the migrations.
make run

# 3. In a second terminal, from the repository root: install the CLI and
#    give it the development operator's identity.
pip install -e ./python
. scripts/dev-env.sh
```

Then run the demo, which walks through the whole lifecycle with the sample
reports in `samples/`. It needs an empty database: its scoring step uses
offline sample feeds and would overwrite real scores, so it refuses a
database that already has findings unless given `--force`.

```sh
./scripts/demo.sh
```

It uploads three reports, scores the findings, uploads a scan of the
rebuilt image (a new digest, so a new release whose findings are tracked
separately), then a SonarQube export without the fixed issue, which
resolves it:

```
ID  RISK  SEV       KEV  EPSS   DUE   VULNERABILITY             COMPONENT      ASSET
10  98.0  critical  yes  0.944  7d    NESSUS-155999             8080/tcp       web01.lab.local
7   95.0  critical       -      7d    SECRET-aws-access-key-id  app/config.py  registry.example.com/web/nginx@sha256:a…
1   90.0  high      yes  0.710  7d    CVE-2023-4911             libc6          registry.example.com/web/nginx@sha256:a…
...
4   12.2  low            0.002  180d  CVE-2011-3374             apt            registry.example.com/web/nginx@sha256:a…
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

Every route needs mutual TLS: a client certificate from the trust bundle
whose one URI SAN is a SPIFFE ID in the server's trust domain. Each route
also needs one of the roles shown, given to the caller's ID in
`policy/identities.json`; anything else gets 403. Every route but the
health probes spends from the caller's budget; over it, 429 with
`Retry-After`. An upload that finds four others in progress waits up to
a second, then gets 503 with `Retry-After`.

| Route | Role | Purpose |
|---|---|---|
| `POST /v1/scans?source=trivy\|sonarqube\|nessus` | uploader | Upload a raw report. For Trivy, `scanners=` is required: the value of trivy's `--scanners` flag (`vuln`, `misconfig`, `secret`, `license`). Optional `Idempotency-Key` header makes retries safe. `asset=` names the scanned asset for reports that do not: required for a clean SonarQube export and for `trivy fs` or `trivy config` of a relative path such as `.`. |
| `GET /v1/scans/{id}` | reader | One scan: what it found and changed, and who uploaded it. |
| `GET /v1/findings` | reader | List findings, riskiest first. Filters: `status`, `severity`, `asset`, `source`, `cve`, `kev`, `min_risk`, `limit`, `offset`. Image digests neither scanned within the scan age nor running are left out unless `stale=include`. |
| `GET /v1/findings/{id}` | reader | One finding. |
| `POST /v1/enrichments` | prioritizer | Attach EPSS, KEV, risk score and deadline to findings. Used by the prioritizer. |
| `GET /v1/summary` | reader | Headline counts, including `stale_image_assets` and the running images never or not recently scanned. |
| `PUT /v1/inventory` | inventory | The digests pods run now, replacing the caller's last report: at most 5,000, with repositories, namespaces and pod counts. Sent by the inventory reporter. |
| `GET /v1/inventory?state=&limit=&offset=` | reader | Running digests with their state (`unscanned`, `stale`, `current`), the ones to rescan first, from inventories reported in the last 10 minutes. |
| `GET /v1/verdict` | reader | CI gate: every open finding judged against the policy, with violations and waived findings. |
| `POST /v1/verdicts` | gate, reader | Deploy gate: `{"digests": [...]}` (at most 64) judged one by one. The gate also sends `admission` (the pod, namespace, user, UID and mode), and its denials are recorded in the audit log; only the gate may send it. |
| `GET`/`POST /v1/waivers`, `POST /v1/waivers/{id}/revoke` | reader / waiver-admin | List waivers (`?all=true` includes expired and revoked); create an ad-hoc one or revoke one (waiver-admin, held by nobody). |
| `PUT /v1/waivers/file` | waiver-loader | Make the API's file waivers match a reviewed waiver file; `commit` names the git commit it came from. |
| `GET /v1/audit?after=&limit=` | auditor | Audit events after a sequence number, oldest first, at most 1,000 a page. |
| `GET /v1/audit/head` | auditor | The latest event's `seq` and `hash`, to keep outside the cluster. |
| `GET /metrics` | metrics | Prometheus text format: requests by route, verdicts, ingests, the database pool, certificate expiry. |
| `GET /healthz`, `GET /readyz` | any identity | Liveness and readiness probes, for any authenticated identity. |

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
make e2e-kind           # the deploy gate on a throwaway kind cluster
make prom-check         # Prometheus config and alert rules, with their unit tests
make loadtest           # load test a fresh API (needs make db and vegeta; about 10 min)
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
internal/policy/        the gate's rules, shared by CI and the deploy gate
internal/mtls/          SPIFFE identities from files: mutual TLS, reloads, per-request checks
internal/admission/     the admission webhook: AdmissionReview, images, decision
internal/metrics/       Prometheus text exposition: counters, gauges, histograms
cmd/drawbridge-webhook/ the webhook binary: TLS, configuration, shutdown
cmd/drawbridge-inventory/ the inventory reporter binary: its loop and configuration
internal/inventory/     the reporter: pods from the Kubernetes API, their digests, the API client
deploy/kind/            the kind cluster, Drawbridge manifests, policies
deploy/prometheus/      alert rules for the objectives, their tests, a local config
policy/                 waivers.json (accepted risks) and identities.json (who may call what)
scripts/                demo, dev-pki, gate-up, gate-api, gate-mode, imports, the kind e2e test, the load test
python/drawbridge/      CLI, API client, threat feeds, risk scoring
samples/                example scanner reports and feed snapshots
docs/                   design document, code walkthrough, demo script, load test, interview questions
.github/                CI workflow and Dependabot configuration
Dockerfile              the image (API, webhook and inventory reporter binaries)
sonar-project.properties  SonarQube Cloud analysis settings
```

## Known limits

- The files in `samples/` are hand-written in each scanner's format, for the
  demo. The EPSS values in `samples/feeds/` are illustrative. Real scanner
  output for the parser tests is in `internal/parser/testdata/`; so far it
  covers Trivy only.
- Whoever can exec into the SPIRE server can mint any identity, the
  webhook's included; that is how `gate-api.sh` gets the operator's.
- A waiver's recorded commit is what the loader says, not a proof.
- Uploading a scan filtered by severity (for example
  `trivy --severity HIGH`) resolves every finding the filter left out.
  Always upload the full report. Filtering by scanner is safe as long as
  `--scanners` says what ran.
- `--scanners` is trusted. Declaring `secret` for a scan that did not look
  for secrets resolves the asset's open secrets. The API catches the
  opposite mistake (a report holding a kind it did not declare), not this
  one, because the report cannot show what was not looked for.
- Waivers excuse only a score above 80. A KEV finding or a leaked secret
  blocks publishing until it is fixed; at deploy time the only way past
  one is audit mode (the break-glass).
- The deploy gate runs on kind only. Drawbridge in the cluster runs an
  image built from the checkout, because the signed releases predate the
  webhook binary and are amd64 only. Scans are imported by hand or by
  `scripts/rescan.sh`; nothing rescans in the cluster yet.
- A running image stays in the default view only while the inventory is
  fresh (reported within 10 minutes); when the reporter is down, it
  falls back to "scanned within 7 days". The inventory lists digests only,
  so a pod that names its image by tag alone is counted, not listed; the
  gate refuses those outside its exempt namespaces.
- The inventory reporter may list every pod, and a pod list carries full
  specs, environment values included. It sends only digests, repositories,
  namespaces and counts, but a compromised reporter could read them all.
- When both admission webhooks deny a pod, which one's message kubectl
  shows is not fixed.
- An identity with the uploader role (the operator, CI) can upload a clean
  scan for any digest. The scan records who did it.
- The webhook's serving certificate (checked by the kube-apiserver) is
  still made by `gate-up.sh`.
- Postgres matches a client certificate by its CN, which SPIRE takes from
  the registration's DNS name, not by its SPIFFE ID: a workload registered
  with the API's DNS name would sign in as the API. Registrations need
  cluster-admin. A kind cluster whose database predates certificate
  sign-in has to be recreated (`make gate-down`, then `make gate-up`).
- Under the current scoring, code and misconfiguration findings score at
  most 61.75, so they never trip the CI gate's score limit; SonarQube's
  quality gate covers code.
- If EPSS or KEV is unreachable from CI after retries, the gate fails
  (exit 2) and the run has to be retried.
- No Prometheus runs in the kind cluster yet; the e2e test scrapes as
  Prometheus's identity through port-forwards.
- One API replica answered 40 to 50 verdicts a second for pods of 64
  images with 300 findings each on a laptop (docs/LOADTEST.md); past that,
  requests time out rather than being refused: the per-identity limits
  keep the gate's budget above that on purpose, and nothing sheds verdict
  load yet (two options, with their costs, are in DESIGN.md section 7).
  Pods of one image ran at 400 a second with p99 under 10 ms.
- Postgres is one instance on a node-local volume, with no backups. The
  API's second replica does not change that.
- During an API outage a pod can be admitted on a verdict up to a minute
  old; such an admission is in the Kubernetes audit log, not the API's
  hash-chained one.
- Request budgets are per API replica, and are fixed in the code, not
  configured.
- A Windows path such as `C:\src\app` in a Trivy filesystem report is
  treated as relative and needs `--asset`.

## Roadmap

1. **Core** (done): ingest, lifecycle, prioritizer, API, CLI.
2. **Pipeline** (done): CI that scans Drawbridge itself with Trivy and
   SonarQube, gates on the results, builds an SBOM and signs the image.
3. **Deploy gate** (built, on kind): a Kubernetes admission webhook that
   blocks images that are unsigned, unscanned or over policy; since phase
   5 Drawbridge also knows which digests are running. Next: a multi-arch
   release image the cluster can run, and rescans inside the cluster.
4. **Zero Trust** (done, on kind): SPIFFE/SPIRE workload identities,
   mutual TLS to the API, deny-by-default roles, and no bearer token; the
   health check moved to TLS, and SonarQube closed `go:S5332` as fixed.
   Next: GitHub OIDC for CI calling a long-lived
   Drawbridge, and scans attested by CI so an uploader cannot vouch for
   an image alone.
5. **Hardening** (done): metrics and service level objectives, a load
   test with its fixes, database sign-in by SPIRE certificate with a
   runtime role that owns nothing, a tamper-evident audit log,
   per-identity limits with ingest slots, a verdict cache used only when
   the API cannot answer, two API replicas, and an inventory of running
   digests. Later: a limit on
   verdict work or a smaller verdict query (DESIGN.md section 7, item 7),
   a replicated Postgres with point-in-time recovery, rotating the
   webhook's serving certificate without a restart, and Prometheus in the
   cluster.
6. **Stretch**: attestation checks before secrets are released (simulated).
