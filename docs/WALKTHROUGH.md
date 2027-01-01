# Code walkthrough

A guided reading order for the code (phase 1, then the phase 2 pipeline from
stop 9, then the phase 3 deploy gate from stop 13, then phase 4's identities from
stop 18), written for someone who knows
Python and security but is new to Go. Each stop lists what to read, the Go
ideas it introduces, and questions to answer out loud before moving on. If
you can answer them without looking, you can defend that file in an
interview.

Before you start, run the demo once (`make run`, then `. scripts/dev-env.sh`
and `./scripts/demo.sh` in another terminal) so you have seen
the behavior the code produces.

## Go for a Python programmer

| Go | Closest Python idea | What is different |
|---|---|---|
| `package finding` | a module | One folder is one package. Names starting with a capital letter are public; lowercase names are private to the package. |
| `type Finding struct {...}` | a dataclass | Fields have fixed types. There is no inheritance. |
| `func (f Finding) Fingerprint() string` | a method | The receiver `(f Finding)` is `self`. `(f *Finding)` receives a pointer, so the method can modify the original. |
| `value, err := doThing()` | `try` / `except` | Errors are ordinary return values. You check `if err != nil` right away. Nothing is thrown. |
| `fmt.Errorf("context: %w", err)` | `raise X from e` | Wraps an error with context. `errors.Is` and `errors.As` look through the wrapping. |
| `defer f.Close()` | `with` / `finally` | Runs when the surrounding function returns, whichever way it returns. |
| `*float64` | `Optional[float]` | A pointer can be `nil`. Used here for "no CVSS score", which is different from a score of 0. |
| `[]string`, `map[string]bool` | `list`, `dict` | Typed. Append with `x = append(x, item)`. |
| `interface { Ping() error }` | a Protocol | A type satisfies an interface by having the methods. It never says so explicitly. |
| `go func() {...}()` | starting a thread | Goroutines are cheap; a server runs one per request. |
| `context.Context` | no direct equivalent | Carries a deadline and a cancel signal down the call chain. When a client disconnects, the database query is cancelled too. |
| `` `json:"vuln_id"` `` | field aliases | Struct tags tell the JSON encoder what to call each field. |

## Reading order

### 1. `internal/finding/finding.go`: the data model

Everything else exists to produce, store or serve this struct.

Go ideas: structs, named string types as enums, methods, pointer receivers
(`Normalize` changes the finding, `Fingerprint` only reads it).

- Why is the scanner's name not part of the fingerprint? What would break
  if it were?
- Why are severity and title left out of the fingerprint?
- What is the NUL byte after each field for? Construct two findings that
  would collide without it.
- Why does `Normalize` remove NUL bytes and invalid UTF-8? What happens in
  Postgres if it does not?
- Why is `CVSS` a `*float64` and not a `float64`?

### 2. `internal/parser/`: one file per scanner

Start with `parser.go` (the registry), then `trivy.go`, `sonarqube.go`,
`nessus.go`.

Go ideas: `io.Reader` (a stream of bytes, like a file object), function
types, decoding JSON and XML into structs, type assertions.

- Why do parsers take an `io.Reader` rather than a `[]byte`?
- In `trivy.go`, the `Secrets` struct has no `Match` field. Why is leaving
  a field out a security control?
- Why does Trivy's `UNKNOWN` severity map to medium, not info?
- Why does the SonarQube parser reject a partial export instead of
  ingesting what it has?
- Why does the Nessus parser decode one `<ReportHost>` at a time?
- What is an XXE attack, and why is this XML parser not exposed to one?
  (There is a test that proves it.)
- A Nessus host with only informational items produces no findings. Why
  must it still appear in `Assets`?

### 2a. `internal/parser/testdata/`: real scanner output

Read `testdata/README.md`, then the `TestTrivyReal...` tests in
`parser_test.go` and `trivyCVSS` and `isRelativePath` in `trivy.go`.

- The hand-written samples passed every test. Why did they not catch the
  bugs that real output found?
- Why does `trivyCVSS` prefer v3 and only then fall back to v2? What would
  the risk score use for a v2-only CVE without the fallback?
- Within one CVSS version, why is NVD's score preferred over the highest
  vendor score? When would you choose the other way?
- `trivy fs .` names the artifact `.`. Walk through what happens when two
  teams upload clean scans of their own repositories under that name.
- Why refuse the upload instead of naming the asset after the absolute path
  or the git commit?
- Why is the name given with `?asset=` trusted as is, while Trivy's own
  name is checked?
- Trivy masks secrets in its JSON. Why does the parser still leave the
  `Match` and `Code` fields out of its struct?

### 2b. Coverage: what a scan looked for

Read `ScanResult.Covered` in `finding.go`, `trivyCoverage` and
`refuseTrivyOptions` in the parser package, the coverage checks at the top of
`prepareScan` in `internal/api/handlers.go`, and
`TestResolutionIsLimitedToCoveredKinds` in `postgres_test.go`.

- Why does SonarQube's coverage come from the parser, while Trivy's has to
  come from the uploader?
- Why is a missing `?scanners=` an error rather than defaulting to
  trivy's own default of `vuln,secret`?
- A report holds a secret but `?scanners=misconfig`. Why refuse it rather
  than ingest it with coverage widened to include secrets?
- Which mistake in `?scanners=` can the API not detect, and why not?
- Why do Nessus and SonarQube refuse `?scanners=` instead of ignoring it?
- Why is `license` accepted and then ignored?

### 3. `internal/store/migrations/001_init.sql`: the schema

Read the SQL before the Go that uses it.

- What is the `sightings` table for? Walk through two scanners reporting
  the same CVE, then one of them stopping.
- Why is `idempotency_key` unique but nullable?
- Which index serves `GET /v1/findings` with default parameters? Which one
  serves "which assets have CVE-2023-4911"?
- The `CHECK` constraints repeat validation the Go code already does. Why
  have both?
- `002_scan_coverage.sql` adds a column instead of editing `001_init.sql`.
  What would go wrong on a database that had already run 001 if 001 were
  edited?
- Scans from before 002 get `covered = '{}'`. Why an empty list rather
  than a guess such as every kind?

### 4. `internal/store/postgres.go`: the core logic

`IngestScan` is the most important function in the project. Read it with
section 4 of DESIGN.md open beside it.

Go ideas: `database/sql`, transactions, `defer tx.Rollback()`, a batch
of rows sent as one JSON parameter (`upsertFindingsSQL`),
`sql.NullFloat64` for nullable columns, small interfaces (`rowScanner`).

- Trace three uploads by hand: first scan, identical rescan, patched
  rescan. What does each step do to `findings` and `sightings`?
- Why is `defer tx.Rollback()` safe when the function later commits?
- What goes wrong without the advisory lock? Why are locks taken in sorted
  order?
- Why not deduplicate uploads on the SHA-256 of the body?
- `ListFindings` builds its `WHERE` clause from fixed fragments; `Summary`
  and the queries in `gate.go` are single literals, with `$2 IS NULL OR …`
  for an optional filter. Where does user input enter each? Why can
  neither form cause SQL injection, and why does the listing keep the
  assembled form? (DESIGN.md, "Optional filters in SQL")
- `ON CONFLICT ... DO UPDATE` sets `status = 'open'`. What scenario is that
  for?
- The demo prints "scan 1" and then "scan 3". Where did 2 go?
- A scan with 50,000 findings: how many statements run? How would you cut
  that down?
- Both resolution statements now end in `f.kind = ANY(...)`. Trace
  `trivy fs`, then `trivy config`, then `trivy fs` without the leaked
  key: which `sightings` rows are deleted at each step?
- Why does `IngestScan` refuse an input with no coverage, when
  `prepareScan` already checks for it?

### 5. `internal/store/postgres_test.go`: proof that it works

Each test is a scenario from step 4, written down.

- Why do these tests use a real Postgres rather than a mock?
- `TestConcurrentScansOfOneAsset`: what exactly would it print if the lock
  were removed? (Try it: in `IngestScan`, replace
  `pg_advisory_xact_lock(hashtextextended($1, 0))` with
  `hashtextextended($1, 0)` and run the test.)

### 6. `internal/api/`: the HTTP layer

Order: `server.go`, `auth.go` (routes and roles), `middleware.go`, `handlers.go`.

Go ideas: `http.Handler`, middleware as functions that wrap handlers,
interfaces declared by the consumer (`Store`), `context.WithValue`.

- The `Store` interface is declared in the `api` package, not in `store`.
  What does that buy?
- Why does a bearer token prove less than mutual TLS does? (Phase 4
  replaced the token; stop 19 has the rest.)
- Why does `/healthz` not check the database, while `/readyz` does?
- In `handleIngest`, what does `http.MaxBytesReader` prevent? What does
  `io.TeeReader` do, and why is the body never held in memory as a whole?
- Why does `internalError` hide the real error from the client?
- Why is a caller's `X-Request-ID` only accepted if it matches a strict
  pattern?
- Which status code does each failure produce: unknown scanner, oversized
  body, malformed report, report with no asset, database down?

### 7. `cmd/drawbridge-api/main.go`: startup and shutdown

Go ideas: goroutines, channels, `select`, signal handling.

- Why does `main` call `run` instead of doing the work itself?
- What does each server timeout protect against?
- What happens to an upload in progress when Kubernetes sends SIGTERM?
- Why does the server bind to `127.0.0.1` by default?
- Why does the server refuse to start when `DRAWBRIDGE_API_TOKEN` is set,
  instead of ignoring it?

### 8. `python/drawbridge/`: scoring and the CLI

Order: `scoring.py`, `feeds.py`, `enrich.py`, `client.py`, `cli.py`.

- Explain the risk formula to someone non-technical. Why multiply impact by
  likelihood instead of adding them?
- A critical CVE with EPSS 0.001 scores lower than a high CVE with EPSS
  0.9. Defend that.
- Why the square root on EPSS? What would you say to someone who calls it
  arbitrary?
- Why does a KEV listing override EPSS?
- Why does the prioritizer call the API instead of writing to Postgres?
- Why does the client refuse anything but `https://`, even on loopback?
  (Stop 20 has the rest of the client.)
- What information does Drawbridge send to FIRST when it asks for EPSS
  scores? Is that a concern, and what is the alternative?
- `scripts/demo.sh` refuses a database that already has findings. Why is
  that a guard against mistakes and not a security control? How does
  `tests/test_demo.py` test a shell script?

### 9. `Dockerfile` and the `healthcheck` mode in `main.go`

Read the Dockerfile top to bottom, then `healthcheck()` in
`cmd/drawbridge-api/main.go` and its tests in `main_test.go`.

- Why two stages? What is in the final image, and what is deliberately not?
- Why pin base images by digest, and what keeps the pins from going stale?
- The image has no shell. How does the Docker health check work anyway, and
  why does it rewrite `0.0.0.0` to `127.0.0.1`? Since phase 4 it speaks
  mutual TLS: whose certificate does it present, and what does it expect
  the server to be?
- Why does the image keep the loopback default instead of listening on
  every interface?
- Why `USER 65532:65532` as numbers rather than `nonroot`?

### 10. The digest chain: `trivyDigest` in `parser/trivy.go` and `python/drawbridge/oci.py`

Read `trivyDigest` and `TestTrivyImageDigest`, then `manifest_digest` and
`tests/test_oci.py`.

- What is the difference between a manifest digest and a config digest?
  Which one did the old code store for a local scan, and why was that wrong?
- Why refuse a declared digest that contradicts the report's
  `RepoDigests`, instead of preferring one of them?
- `manifest_digest` reads the tarball without extracting it. What attack
  does that avoid?
- Why refuse an image index, rather than pick the first manifest in it?
- `label_sbom` names the image in the SBOM by repository and digest. The
  attestation's subject already carries the digest. What does putting it
  in the document itself add, and why is the purl's name only `drawbridge`?
- Walk the digest from the build job to the signature. At which points is
  it recomputed from bytes, and why not just pass it along?

### 11. `.github/workflows/ci.yml`: the pipeline

Read the header comment, then each job. Keep DESIGN.md "The build pipeline"
open beside it.

- Why `permissions: {}` at the top, and which job gets `id-token: write`?
  What could an attacker do with that permission in another job?
- Why pin actions to SHAs when they have version tags?
- Why `pull_request` and not `pull_request_target`? What happens on a pull
  request from a fork?
- How does the gate job get identities for its API and CLI, why is the CA
  key deleted, and why not a repository secret? Why does the container
  run as the runner's user?
- Why does the gate run the built image instead of `go run`?
- A feed is down. Follow the run from `enrich` to the end. What fails,
  with which exit code, and what does a person do next?

### 12. `cli.py` `gate` and `sonar-export`, `sonar.py`, retries in `feeds.py`

- Why is an unscored finding a gate violation?
- A high-severity secret scores exactly 80.0. Why do secrets fail by rule
  (`--fail-on-secret` in phase 2, a rule in `internal/policy` now) instead
  of changing the comparison to `>=` or raising the score?
- Why exit 2 for errors instead of 1?
- Why does `sonar-export` refuse at 10,000 issues, and why check that the
  total does not change between pages?
- Which feed failures are retried, which are not, and why is the number of
  retries bounded?
- Why does `sonar-export` write to a temporary file and rename it?

### 13. `internal/policy/policy.go`: one set of rules for both gates

Read `Evaluate` (CI's question: may this build ship?), then `EvaluateImage`
(the cluster's: may this digest run?), then `Waiver.matches`. Go ideas:
pure functions that take `now` as an argument so tests control time;
`slices.Contains`; a full slice expression `rs[:n:n]` so `append` cannot
overwrite the caller's array.

- Which reasons can a waiver excuse, and which can it never? Why?
- Why must the latest scan have looked for secrets, not only
  vulnerabilities, before it can vouch for an image?
- Why are old scores a reason to deny, separately from old scans?
- A critical finding has a 60-day waiver. What happens, and why is the
  limit 30 days?
- Why does the policy take `now` as a parameter instead of calling
  `time.Now()`?

### 14. `internal/store/gate.go` and `migrations/003_deploy_gate.sql`

`ImageEvidence` (`DISTINCT ON` picks each digest's latest scan),
`SyncWaiverFile` (one transaction, one advisory lock), and the CHECK
constraints on the waivers table. Then `currentImageCondition`, the stale
filter shared by listings and the summary.

- Why does `ImageEvidence` return an entry for every digest asked about,
  even unknown ones?
- `SyncWaiverFile` refuses a key whose content changed. Why not update it?
- The API validates waiver lengths and dates, and the table checks them
  again. Why both?
- What would go wrong if two waiver loads ran at once without the lock?
- Why did digest-keyed assets need the "current image" filter, and what
  does that filter get wrong (the blind spot)?

### 15. `internal/api/gate.go`: verdicts and waivers over HTTP

`handleVerdicts`, `handleWaiverFile`, and `decodeJSON`
(`MaxBytesReader` plus `DisallowUnknownFields`). Tests:
`internal/api/gate_test.go`, against the fake store.

- Why are unknown JSON fields an error here?
- Why does every verdict response include the policy it applied?
- Why can `POST /v1/waivers` not set a file key?
- Why is the limit 64 digests per request, and where else does 64 appear?
- An ad-hoc waiver is logged. What does the log line contain, and what
  must it never contain?

### 16. `internal/admission/` and `cmd/drawbridge-webhook/main.go`

`Images` (three container lists), `Digest` (the regular expression),
`Decide` (enforce versus audit), `alreadyAdmitted` (updates), and
`NewAPIClient` (https only, and the API's SPIFFE ID). The fixtures in
`testdata/` are AdmissionReview requests as the API server sends them.
Go ideas: `json.RawMessage` to decode the pod later; an interface
(`Verdicts`) so tests can fake the API; `context.WithTimeout`.

- Why write the AdmissionReview structs by hand instead of importing
  `k8s.io/api`?
- Why is `name:tag@sha256:…` accepted?
- Drawbridge is down. What does the deployer see in enforce mode, and in
  audit mode?
- Why judge only new images on an UPDATE? What would break otherwise?
- Why does the client refuse redirects? What does it check about the
  server besides its DNS name?

### 17. `deploy/kind/` and the scripts: the gate on a cluster

`webhook.yaml` (failure policy, timeout, exempt namespaces),
`cluster-image-policy.yaml`, `exclude-label-policy.yaml`,
`drawbridge.yaml` (security contexts, NetworkPolicies), then
`scripts/gate-up.sh`, `scripts/gate-mode.sh`, `scripts/e2e-kind.sh` and
`scripts/e2e/replay.py`.

- Why is drawbridge-system exempt from the gate, and what does that
  exemption cost?
- Why does the ClusterImagePolicy require two attestations and no plain
  signature?
- Walk through a break-glass: who can do it, what changes, and where is
  it recorded?
- Why does the webhook pod sleep 5 seconds before it stops, and why does
  `gate-mode.sh` wait for the old pods to be deleted rather than for the
  rollout to finish? What went wrong in audit mode without both?
- How does the replay test show that a signature cannot be moved to
  another image? Why was the "twin" worth adding?
- The NetworkPolicies key on labels. Who can defeat them, and what
  replaces labels in phase 4?

### 18. `internal/mtls/`: identities from files

Order: `id.go` (what a SPIFFE ID is, and `IDFromCert`), `source.go`
(`Source`, `Reload`, `Watch`, `VerifyPeer`, `ServerConfig`,
`clientConfig`), `http.go` (`HTTPClient`, `retryStale`), then
`source_test.go` and the certificate factory in `mtlstest/`.
Go ideas: `atomic.Pointer` to swap a value other goroutines read;
`tls.Config.GetConfigForClient` and `VerifyConnection`; a custom
`http.RoundTripper`.

- Why must an X.509-SVID have exactly one URI SAN? What could a
  certificate with two do?
- `Reload` loads, verifies and only then swaps. What happens to a
  half-written renewal, and why is that the right behavior?
- Why is the server's TLS configuration built per handshake?
- The handshake already verified the client. Why does `VerifyPeer` check
  the chain again on every request? Describe the keep-alive finding.
- Why are session tickets off, given that the test shows Go refuses to
  resume with an expired certificate?
- Why does a reload close idle connections, and why is that not enough on
  its own? Why is a stale refusal safe to retry, and why only that one?
- `TestClientRetriesAStaleConnectionOnce` issues a second request while
  the first is held. Why was that needed to make the test fail without
  the retry?
- `mtlstest` is not a `_test.go` file, yet SonarQube counts it as test
  code. What does `imports_test.go` check, why does it read files behind
  build tags too, and what would it not catch?

### 19. `internal/api/auth.go` and `policy/identities.json`: who may call what

`routes()`, `authorize`, `withAuthentication`, `LoadIdentities`; then
`TestRouteAccess` and `wantAccess` in `server_test.go`, and the
`fakePeers` that stands in for TLS there.

- What does "deny by default" mean here, concretely? Show where a new
  endpoint with no access decision would fail.
- Why are roles in a reviewed file rather than in the certificate?
- Why does the webhook hold `gate` alone? Why may readers also ask for
  verdicts?
- Who holds `waiver-admin`, and why?
- Why does `LoadIdentities` refuse an entry with no `why`?
- The identities file lists IDs from three trust domains. Can CI's
  identity call the cluster's API? Why not?
- Which status does each failure get: no certificate, a stale one, a
  valid identity without the role?

### 20. The callers: `python/drawbridge/client.py`, the scripts, and `deploy/kind/`

`Identity.context`, `_Connection.connect`, `Client._request`; then
`scripts/dev-pki.sh`, `scripts/mint-svid.sh`, `scripts/gate-api.sh`,
`deploy/kind/spire-values.yaml`, `spire-identities.yaml`, and the
spiffe-helper sidecars in `drawbridge.yaml`. Tests:
`python/tests/conftest.py` (a TLS stand-in API), `test_client.py`, and
the "identities", "rotation" and "network" sections of
`scripts/e2e-kind.sh`.

- Why does the Python client open a new connection for every request?
  What does that cost, and why is it fine for a CLI?
- Through a port-forward the URL says `127.0.0.1`. How does the client
  still check the server's name, and why not turn the hostname check off?
- What does `dev-pki.sh` do with the CA key, and why?
- Who can mint the operator's certificate, and what else could they mint?
- How does SPIRE decide a pod is the webhook? Why can copying its label
  not get a pod the webhook's identity?
- Why is spire-mgmt exempt from both admission webhooks?
- The e2e test sends admissions for four minutes while two-minute
  certificates rotate. What failure is it looking for, and why would it
  show up as "could not decide"?
- The rotation check only needs the certificate the API presents, yet its
  `openssl s_client` probe presents a certificate of its own. Why does the
  test break without one, and why is the probe's ID given no roles?
- Why is the readiness probe an exec probe now?

### 21. `internal/metrics/`, and where it is wired in

`metrics.go` (`vec.get`, `Histogram.Observe`, `writeSample`); then
`internal/api/metrics.go` (`withMetrics`, `observeIngest`),
`internal/admission/metrics.go` (`Instrument`), `AllowOnly` in
`internal/mtls/http.go`, `metricsServer` in `cmd/drawbridge-webhook/main.go`,
and `deploy/prometheus/rules.yml`. Tests: `metrics_test.go` in each of the
three packages, `allow_test.go`, `deploy/prometheus/rules_test.yml`, and the
"metrics" section of `scripts/e2e-kind.sh`.

- Why is the route label read from `r.Pattern` after `next.ServeHTTP`
  returns, and not from `r.URL.Path`? Why does `withMetrics` have to sit
  inside `withAuthentication` for that to work?
- What stops a caller creating a million series? What happens at the 501st?
- A histogram bucket is "less than or equal". Where does
  `sort.SearchFloat64s` put an observation of exactly 0.3, and why does the
  latency objective depend on that?
- Why is verdict availability measured at the webhook and latency at the
  API?
- Why does the webhook need a second port for metrics? What would break
  if the admission port asked for client certificates?
- Prometheus cannot check a SPIFFE ID. What does it check instead, and who
  could exploit the difference?
- Explain the two windows in a burn-rate alert. Why does the ingest alert
  have one window and a minimum count instead?
- Why are the database pool and certificate expiry read at scrape time
  (`GaugeFunc`) instead of copied into a gauge?

### 22. `scripts/loadtest/` and what it changed

`loadtest.py` (`Run.go`, `fraction`, `trivy_report`, `vegeta`), `run.sh`, then
docs/LOADTEST.md. The three changes: `upsertFindingsSQL`, `ingestBatch`
and the batch loop in `IngestScan` (`internal/store/postgres.go`);
`Verdict.Brief` (`internal/policy/policy.go`) and `maxListedPerImage`
(`internal/api/gate.go`); `jit=off` in `store.Open`. Tests:
`ingest_batch_test.go` and `open_test.go` in `internal/store`,
`TestBriefListsAFewAndCountsAll`, and `verdict_size_test.go` in
`internal/api`.

- Why does the harness go through the API instead of writing rows into
  Postgres, and why is an open-loop load generator (vegeta) the right
  tool for an admission path?
- The synthetic findings come from SHA-256, not `random`. What does that
  buy when comparing a before run with an after run?
- `jsonb_to_recordset` takes the whole batch as one parameter. Why is
  that still safe from SQL injection, and what does it cost compared
  with `COPY`?
- Why must `IngestScan` refuse a scan with the same fingerprint twice now,
  when the per-finding version did not have to?
- What would a verdict answer over 4 MiB do to the webhook, and why is
  "list ten, count all" safe for the decision?
- What is JIT in Postgres, why did it slow a 64 ms query to 150 ms, and
  why is a startup parameter better than `ALTER DATABASE` here?
- At 400 requests a second only 2.6% of 64-digest verdicts succeeded. Why
  is that worse than refusing most of them, and which phase 5 change
  addresses it?
- Which figures in docs/LOADTEST.md would you expect to move on a real
  database host, and which would not?

### 23. Database credentials: `internal/store/transport.go`, `roles.sql`, and the database pod

`checkTransport` and `connMaxAge` in `internal/store/transport.go`, and
where `Open` calls them; `internal/store/roles.sql` and
`migrations/005_runtime_role.sql`; `Pending` in `migrate.go`;
`migrate` and `waitForSchema` in `cmd/drawbridge-api/main.go`. Then the
cluster: the `drawbridge-db` StatefulSet, `drawbridge-db-auth` and
`db-helper.conf` in `deploy/kind/drawbridge.yaml`, `deploy/kind/migrate.yaml`,
the two new entries in `spire-identities.yaml`, and the "migrations" step
of `scripts/gate-up.sh`. Locally: `scripts/dev-db.sh` and
`scripts/dev-db/`. Tests: `transport_test.go` and `roles_test.go` in
`internal/store` (and `testStore`, which now runs as `drawbridge_api`),
`TestWaitForSchema`, and the "database" and "rotation" sections of
`scripts/e2e-kind.sh`.

- Walk through `pg_hba.conf` line by line. Which line does the API's
  connection match, which does a plain TCP connection match, and what
  happens to a connection no line matches?
- Postgres reads the certificate's CN, not its SPIFFE ID. Where does the
  CN come from, who can get a certificate with the API's CN, and why is
  the e2e check for it written to pass?
- Why does the API's role get rows but not ownership, and why may it read
  `schema_migrations` but not write it?
- Why does the server wait for migrations instead of running them, or
  exiting when they are missing?
- Why is the pool's connection age a third of the certificate's lifetime,
  not a half, and not a fixed number?
- spiffe-helper signals Postgres with SIGHUP. Why does it read the PID
  from `external_pid_file`, and what did the spike see without it?
- `checkTransport` lets a password through on loopback. Why is that
  acceptable, and why does it look at `hostaddr` before `host`?
- The image's entrypoint wants a superuser password. Where does this one
  come from, who knows it, and why not `POSTGRES_HOST_AUTH_METHOD=trust`?

### 24. The audit log: `006_audit_log.sql`, `internal/store/audit.go`, `python/drawbridge/audit.py`

Start with `internal/store/migrations/006_audit_log.sql`: the table's
checks, `audit_field` and `audit_hash`, then `audit_chain` (the
trigger) and the grants at the end. Then `internal/store/audit.go`
(`insertEvent`, `commitWithAudit`, `AppendAudit`) and where each
action calls it: the end of `IngestScan` and `ApplyEnrichment` in
`postgres.go`, `CreateWaiver`, `RevokeWaiver` and `SyncWaiverFile` in
`gate.go`. In the API: `internal/api/audit.go` (`recordBeside`,
`admissionInput.validate`, `recordDenials`), the admission in
`handleVerdicts` (`gate.go`), and `authorize` in `auth.go`. In the
webhook: `admissionOf` in `internal/admission/admission.go`. Then the
verifier, `python/drawbridge/audit.py`, and `cmd_audit_verify` in
`cli.py`. Tests: `audit_test.go` in `internal/store` and
`internal/api`, `TestTheAdmissionIsDescribedToTheAPI`,
`python/tests/test_audit.py`, the audit alerts in
`deploy/prometheus/rules_test.yml`, and the "audit log" section of
`scripts/e2e-kind.sh`.

Go ideas: a `struct` literal with anonymous types for JSON details,
`errors.As` to read a SQLSTATE from the driver's error (in the tests), a helper that
owns both the last statement and the commit so the rule cannot be broken
by a caller.

- Why does the database compute the hash, not the API, and what would a
  compromised API still be able to do?
- Walk through what happens when two transactions append at once. Where
  does each wait, what snapshot does each read the last event from, and
  what stops them both from writing seq 8?
- Why is each field preceded by its length? Construct two events that
  would hash the same if the fields were just concatenated.
- Why is `details` stored as `text` and not `jsonb`, and why is `at`
  hashed as a formatted string?
- Why is an ingest's event its last statement, and what did the spike
  measure when it was the first?
- A deploy denial's event has a 100 ms lock timeout and is not in the
  verdict's transaction. Why is it allowed to fail, and how do you find
  out when it does?
- What does `SET search_path = pg_catalog` on the functions protect
  against? Show the attack.
- The API's role can insert into `audit_events`. Why can it not set
  `seq` or `hash`, and what stops the table's owner from updating a
  row?
- Who can still rewrite the log, and exactly what does the anchor change
  about that? What does a passing `verify` never prove?
- Why does verification run in the CLI and not in an API endpoint?

### 25. Limits and abandoned requests: `internal/api/limits.go`

`roleBudgets`, `limiter.take` and `budgetFor`, then where
`withinBudget` is called in `authorize` (`auth.go`), and why before
the role check. Then `ingestSlot` and where `handleIngest` takes it
(`handlers.go`). Then abandonment: `withDeadline`, `clientGone` and
`outcome`, and where they are read: `withMetrics` (`metrics.go`),
`withLogging` (`middleware.go`), `internalError` (`server.go`) and
`observeIngest`. The order of the middleware in `Handler`
(`server.go`) matters; read its comment. The ingest objective's two
recording rules in `deploy/prometheus/rules.yml`. The CLI's retry loop in
`_request` (`python/drawbridge/client.py`). Tests:
`internal/api/limits_test.go`,
`TestWhenTheWebhookGivesUpItCountsTheFailureAndDenies`,
`python/tests/test_retry.py`, the ingest cases in
`deploy/prometheus/rules_test.yml`, and the "limits" section of
`scripts/e2e-kind.sh`.

Go ideas: a mutex around a map, a buffered channel as a semaphore, a
`select` over a channel, a timer and a context, `context.WithTimeout`
and the difference between `Canceled` and `DeadlineExceeded`, why a
middleware must not replace the request the mux will record its route on.

- Walk through `take` for a reader's 41st request in one second. What
  does it return, and what `Retry-After` does the client see?
- Why is the budget checked before the role check, and what would an
  attacker with an unlisted SVID be able to do to the audit log otherwise?
- Why do all unlisted identities share one bucket? What would one bucket
  each cost, and who could make that happen?
- Why are the health probes exempt, and what does that leave open?
- Why is the gate's budget above the API's measured capacity, and what
  does that mean for the 64-image verdicts in docs/LOADTEST.md?
- Why is an ingest slot taken before the body is read, and what can a
  slow uploader do because of that?
- A request's context was canceled. How does the API know whether the
  client left or the server's own deadline passed, and why did that need
  a deadline the API did not have before?
- Why does a 404 written after the client left keep its status, while a
  500 becomes 499?
- An abandoned request's duration is still observed. What would be
  hidden if it were not?
- The CLI retries a keyed upload but not a waiver. Why?

### 26. The verdict cache and two API replicas: `internal/admission/cache.go`

`Cache.Verdicts` first: it always asks the API, and only then decides
whether the cache may answer. Then `keep`, `lookup` and `fresh`, and
where `Unavailable` comes from: `unavailableError` in `client.go`,
and which answers get it. Then how a cached verdict reaches the deployer:
`Verdict.Cached` and `Age`, `judgement` in `podReasons`, and the end
of `Decide` (`admission.go`), `Metrics.decided` and the handler's log
line. In `cmd/drawbridge-webhook/main.go`, `verdictSource` (why the
order of the two wrappers matters) and `cacheTTL`. In
`deploy/kind/drawbridge.yaml`, the API Deployment's replicas, rollout
strategy, spread and `preStop`, and its PodDisruptionBudget. Tests:
`internal/admission/cache_test.go`,
`TestAPIClientSaysWhenTheAPICouldNotAnswer`,
`TestAFailedCallIsCountedEvenWhenTheCacheAnswers`, `TestCacheTTL`, and
the "failure" and "replicas" sections of `scripts/e2e-kind.sh`.

Go ideas: a custom error type with `Unwrap` and `errors.As`, a mutex
around a map, a struct field with `json:"-"`, wrapping an interface to
add behaviour (the cache and the instrumented client are both
`Verdicts`), the built-in `max`.

- The API revokes a waiver at 12:00:10. It last allowed the image at
  12:00:00, and goes down at 12:00:20. Until when can a pod with that
  image be admitted, and why not longer however long the outage lasts?
- Why does a 403 from the API not fall back to the cache, while a 503
  does? What would an operator lose if it did?
- A pod has two images; one was judged 20 seconds ago, the other never.
  The API is down. What happens, and why not decide the first from the
  cache?
- Why are denials cached, when the point was to ride out outages for
  pods that should run?
- The cache wraps the instrumented client, not the other way round. What
  would the availability objective show during an outage if the order
  were swapped?
- A pod decided from the cache leaves no event in the API's audit log.
  Where is it recorded, and what does that record not have?
- Why does the e2e "failure" section scale the webhook down to one
  replica first?
- What stops someone who can create pods from using the cache to exhaust
  the webhook's memory?
- Why did the API need no code change to run two replicas? Name the state
  that would have made it hard.
- What does `maxUnavailable: 0` with a disruption budget of one protect
  against, and what does neither protect against?
- With two API replicas, what is the single point of failure, how long
  did it take the gate down for on kind, and how much data would losing
  its node lose?

### 27. The inventory of running digests: `internal/inventory/`

Start with `kube.go`: `InCluster` and `NewKube` (what the client trusts,
why it follows no redirect, why the token is read on every request), then
`Pods`: the paging loop, the bounds, and what a 410 means. Then
`collect.go`: `Collect` and `repository`, and which references are
counted rather than listed. `client.go` sends the report;
`report` in `cmd/drawbridge-inventory/main.go` runs `round` every interval,
logging counts only, and `round` sends nothing when a listing fails. On the API side, `internal/api/inventory.go`
(`handleReportInventory` and `handleInventory`), `currentView` in
`handlers.go`, and in the store `ReplaceInventory` and `Inventory` in
`internal/store/inventory.go`, `007_inventory.sql`, and the running-image
clause of `currentImageCondition` in `gate.go`. In
`deploy/kind/drawbridge.yaml`, the reporter's ServiceAccount,
ClusterRole, NetworkPolicy and projected token volume, and how
`scripts/gate-up.sh` fills in the API server's address. Tests:
`internal/inventory/*_test.go`, `internal/api/inventory_test.go`,
`inventory_contract_test.go`, `internal/store/inventory_test.go`,
`TestAFailedListingSendsNothing`,
`TestTheLoopReportsEveryIntervalAndLogsCountsOnly`, the `DrawbridgeInventoryStale` cases
in `deploy/prometheus/rules_test.yml`, and the "inventory" section of
`scripts/e2e-kind.sh`.

Go ideas: `http.Client.CheckRedirect` and `http.ErrUseLastResponse`,
`url.Values` for a query string, `io.LimitReader` around a body,
`x509.CertPool` with one CA, a `for` loop driven by a continue token,
`time.Ticker` with a context, `slices.Sorted(maps.Keys(m))` (iterators), `jsonb_to_recordset` in
Postgres with `ON CONFLICT ... DO UPDATE`.

- Why can a reporter that lies about what runs not get a pod admitted?
  What can it do?
- The reporter reads 40 pages and the 41st fails. What does the API hold
  afterwards, and why is that better than sending 40 pages' worth?
- Why is a report keyed by the caller's SPIFFE ID rather than by a cluster
  name in the body?
- Why does the reporter take digests from the pod spec rather than
  `containerStatuses[].imageID`? What did kind show?
- A NetworkPolicy rule for the `kubernetes` Service's address let nothing
  through. Why, and what does `gate-up.sh` write in instead?
- Why is the report row upserted before the digests are replaced? What
  happens to two concurrent reports without that?
- What may the reporter's service account do, and what does a pod list
  still expose that a security reviewer would ask about?
- The reporter stops. What changes in the listings, when, and who hears
  about it?
- Why is there no audit event for a report that changes nothing?

## System design practice

Use the project as rehearsal. Take ten minutes each, out loud:

1. "Design a system that ingests vulnerability scans from many scanners."
   Draw this architecture from memory, then say what you would change for
   10,000 assets and 50 million findings (DESIGN.md section 7).
2. "How do you know a vulnerability is actually fixed?" The sightings
   model, clean scans, partial reports.
3. "How would you secure this service?" Walk the threat model table:
   what is mitigated today, what is not, and which phase closes each gap.
4. "This endpoint is slow under load. What do you do?" Measure first, then
   the ordered list in section 7.
5. "Design a deploy gate for 500 clusters." Where does the policy live,
   what happens when the gate is down, how do exceptions work, and how
   do you know what is running?
