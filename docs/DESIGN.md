# Drawbridge design

This document explains what Drawbridge is for, how it works (the findings
service, the build pipeline, and the deploy gate), and why it is built the
way it is. Each decision lists the alternative that was not
chosen, because the trade-off is the interesting part.

## 1. Problem

A platform team runs several scanners. Each has its own report format, its
own severity scale and its own idea of what a "finding" is. That produces
three problems:

1. **No single list.** Nobody can answer "what is open on this image?"
   without opening three tools.
2. **No memory.** A scanner reports what it sees today. It does not say
   what is new, what was fixed, or what came back.
3. **No priority.** Sorting by severity puts thousands of "critical" CVEs
   that nobody exploits ahead of a "high" one that is being exploited today.

Drawbridge phase 1 solves these three. Later phases use the result to make
an enforcement decision at deploy time.

### Goals

- One normalized finding model across scanners.
- Correct lifecycle: new, open, resolved, reopened, with no manual steps.
- Safe to retry and safe under concurrency.
- Priorities based on real-world exploitation, with a visible policy.

### Non-goals (for now)

- Replacing the scanners. Drawbridge consumes their output.
- A web UI. The API and CLI are the interface.
- Multi-tenancy.

## 2. Architecture

```
scanner report ──> CLI ──mTLS──> API ──SQL──> Postgres
                                  ^
EPSS + KEV feeds ──> prioritizer ─┘
```

| Component | Language | Responsibility |
|---|---|---|
| `drawbridge-api` | Go | Parse, validate, store, serve. Judges verdicts for both gates (`internal/policy`). The only database client. |
| `drawbridge` CLI | Python | Upload reports, list findings, run the prioritizer, load waivers. |
| Prioritizer | Python | Join findings with EPSS and KEV, compute score and deadline. |
| `drawbridge-webhook` | Go | Kubernetes admission: refuse tags, ask the API about each image digest. An API client. |
| `drawbridge-inventory` | Go | Lists the cluster's pods and tells the API which digests run, so running images stay in view. An API client; the gate does not read what it sends. |
| policy-controller | (sigstore) | Kubernetes admission: verify each image's signature and SBOM attestation. |
| Postgres | | All state. |
| SPIRE | (SPIFFE) | Issues each workload an X.509-SVID: a short-lived certificate naming its SPIFFE ID. |

The deploy gate, in a cluster:

```
kubectl apply ──> kube-apiserver ──┬──> drawbridge-webhook ──mTLS──> API ──> Postgres
                                   │      (digest? scanned? in policy?)
                                   ├──> policy-controller ──> registry, Sigstore
                                   │      (signed by ci.yml on main?)
                                   └──> ValidatingAdmissionPolicy (CEL)
                                          (no label that turns checks off)

drawbridge-inventory ──list pods──> kube-apiserver
        └──────────mTLS──────────> API (which digests run)
```

Every admission webhook must allow the pod; the API server calls them in
parallel.

**Why the API is the only database client.** The prioritizer could write
scores straight into Postgres, and that would be less code. It would also
mean two programs share a schema, two programs hold database credentials,
and there are two places to add authorization and audit logging later. With
a single writer, phase 4 can give the prioritizer an identity that is
allowed to call exactly one endpoint.

**Why Go for the service and Python for the tooling.** The service is long
running, concurrent and handles untrusted input, which suits a compiled,
statically typed language with a strong standard library. The tooling is
short scripts that glue feeds to an API, which suits Python.

## 3. Data model

```
scans ──< scan_assets          one row per upload, with the kinds it covered; every asset it covered
findings                       one row per problem per asset
sightings (finding, source)    which scanner currently reports which finding
```

A **finding** is identified by its fingerprint:

```
sha256(asset type, asset, vulnerability ID, component, location)
```

Left out on purpose:

- **The scanner name**, so two scanners reporting the same CVE in the same
  package on the same asset produce one finding with two sightings.
- **Severity, title, description, fixed version.** These change between
  scans (a CVE is re-scored, a fix is released) without the problem being a
  different problem.

Each field is followed by a NUL byte before hashing, so `("ab", "c")` and
`("a", "bc")` cannot collide. Input is stripped of NUL bytes first, so the
separator cannot be forged.

## 4. Ingestion

`POST /v1/scans` runs these steps. Steps 3 to 8 are one database
transaction.

1. **Bound the input.** The body is capped before any of it is read.
2. **Parse and normalize.** The parser streams the body while a SHA-256 is
   computed over the same bytes. Every string is forced to valid UTF-8,
   stripped of NUL bytes and truncated. Findings are validated and
   deduplicated by fingerprint. The parser also says which kinds of
   finding the report covers, and a finding of any other kind is refused.
3. **Record the scan.** If the idempotency key was used before, stop and
   return the original result.
4. **Lock each asset** the scan covers, in sorted order.
5. **Load prior state** for all fingerprints in one query.
6. **Upsert each finding** and record a sighting for this scanner, 1,000
   findings to a statement.
7. **Resolve.** For each covered asset, delete this scanner's sightings
   of the covered kinds that this scan did not refresh, then mark findings
   of those kinds with no sightings left as resolved.
8. **Commit.**

The rule in step 7 is: *a finding is open while at least one scanner still
reports it.* It follows that a scan must list every asset it covered, even
assets with nothing wrong, or a fully patched host would keep its old
findings forever. It also follows that a scan's silence counts only for
what it looked for (see coverage, below).

## 5. Decisions and trade-offs

### Idempotency: client key, not content hash

Retries are a fact of life in CI. The uploader may send an
`Idempotency-Key`; a repeated key returns the first result and changes
nothing.

*Alternative rejected:* deduplicate on the SHA-256 of the body. It needs no
client cooperation, but it is wrong. If a deployment is rolled back, the
scanner can produce a report that is byte-for-byte identical to an earlier
one, and that report must be ingested because the state has changed back.
The hash is still stored, for audit.

### Concurrency: one advisory lock per asset

Two scans of the same asset could interleave: both read "nothing known",
both count three new findings, and resolution runs against a half-written
state. A transaction-scoped Postgres advisory lock per asset serializes
them. Locks are taken in sorted order so two multi-asset scans cannot
deadlock. `TestConcurrentScansOfOneAsset` fails if the lock is removed.

*Alternative rejected:* `SERIALIZABLE` isolation. It is correct, but it
turns conflicts into errors the application must retry, and it serializes
more than is needed. Scans of different assets do not conflict and should
not wait for each other.

### Partial reports are refused

SonarQube pages its API. One page of five would make every issue on the
other four look fixed. The parser compares the reported total with the
number of issues present and rejects the upload if they differ. Failing
loudly is better than silently closing real findings.

The same hazard exists for filtered scans (`trivy --severity HIGH`), which
the service cannot detect. It is documented as a known limit.

### Coverage: a scan resolves only what it looked for

A scan's silence about something it did not look for is not evidence that
it was fixed. Uploaded for the same checkout, `trivy config` (which looks
only for misconfigurations) used to resolve the leaked secrets found by
`trivy fs`, and the next `trivy fs` resolved the misconfigurations.

Every parser now returns the kinds of finding its report covers. SonarQube
issues exports cover code and Nessus host scans cover vulnerabilities, by
the nature of the format. Trivy's JSON does not record which scanners ran
(checked against real 0.77 output and the `Report` type of that version),
so a Trivy upload must declare them with `?scanners=`, using the names of
trivy's own `--scanners` flag. Unknown names are refused; `license` is
accepted and ignored, as license findings are not stored. A report that
holds a kind outside its declaration is refused, because the declaration
is then provably wrong. The store resolves only findings of covered kinds
and knows nothing about scanner names. Each scan row records its coverage,
so an audit can say why a finding was or was not resolved.

*Alternatives rejected:*

- **Infer coverage from the report.** Trivy writes a result per lockfile or
  config file it read, but a secret scan that finds nothing writes nothing.
  The case that most needs resolving, a secret removed, would look like a
  scan that never ran.
- **Default to trivy's defaults (vuln,secret) when nothing is declared.**
  Convenient, and wrong for every `trivy config` upload, silently. A
  missing declaration costs one flag; a wrong guess costs a leaked secret
  shown as fixed.
- **A separate source name per scan type** (`trivy-config`). It isolates
  the two scans through the existing per-source sightings, but it puts a
  Trivy special case into the API's vocabulary, breaks for any other mix of
  scanners, and records nothing a reviewer could audit.
- **Resolve only the kinds present in this report.** A scan that finds no
  secrets would never resolve one.

*Limit:* the declaration is trusted. Declaring `secret` for a scan that did
not look for secrets resolves that asset's secrets. The refusal above
catches the opposite mistake only.

### Misconfiguration IDs survive Trivy upgrades

Trivy 0.77 names a check `DS-0002` in `ID` and writes no `AVDID`, which
upstream marks deprecated. Older versions wrote `ID: DS002` and
`AVDID: AVD-DS-0002`. The ID is part of the fingerprint, so the parser
drops the `AVD-` prefix and both forms give `DS-0002`. Otherwise
upgrading the scanner would resolve every misconfiguration and open it
again under a new name, losing its history and deadline.

*Alternative rejected:* map `DS002` to `DS-0002` by reformatting digits.
Older reports always carried `AVDID` alongside, so the prefix rule covers
them without guessing at a naming scheme.

### Asset names for filesystem scans: the uploader names them

`trivy fs .` and `trivy config .` write the path they were given as the
`ArtifactName`, so every project scanned from its own directory is called
`.`. Used as the asset name, that makes all of them one asset, and a clean
scan of one project resolves the findings of another. The Trivy parser
therefore refuses a filesystem or repository report whose name is a
relative path, unless the uploader names the asset with `?asset=`. The
error says so. An absolute path or a repository URL is accepted as is.

*Alternatives rejected:* derive a name from the git metadata Trivy adds to
repository scans. It holds the branch and commit, and a remote URL only
when the checkout has one, which is the case that most needs help. Or use
the absolute path of the checkout: on CI it changes with the runner, so the
same repository would become a new asset on every machine. An explicit
name costs one flag and cannot be wrong in a way nobody notices.

### Parser tests use real scanner output

The files in `samples/` were written by hand for the demo. Checked against
a real Trivy 0.77 scan, the parser silently dropped CVSS v2 scores (old CVEs
have nothing else) and accepted `.` as an asset name. Neither showed up in
tests, because the hand-written files encoded the same assumptions as the
parser. Trimmed real output now lives in `internal/parser/testdata/`, each
file with a note on how it was made, and each bug found that way has a test
that fails without its fix.

*Alternative rejected:* commit full, untrimmed reports. A Trivy image report
is about 5 MB, mostly package lists the parser ignores, and a reviewer
cannot see which part a test depends on.

### Risk score

```
score = 100 x (CVSS / 10) x (0.3 + 0.7 x likelihood),  at least 90 if on KEV
```

- **Impact times likelihood** is the standard definition of risk. CVSS
  measures impact; EPSS estimates the probability of exploitation in the
  next 30 days. Parsers take the CVSS v3 base score and fall back to v2
  when that is all there is, as it is for many CVEs from before 2015.
- **The 0.3 floor** keeps a critical flaw with no known exploitation above
  trivial ones. Likelihood predictions can be wrong, and impact is certain.
- **Square root of EPSS.** EPSS is heavily skewed: most CVEs score close
  to zero, and 0.1 is already far into the top tail. Used
  raw, a critical CVE with a 26% chance of exploitation would get a
  90-day deadline. The square root stretches the low end so that such a
  CVE lands in the 30-day band.
- **KEV overrides prediction.** Observed exploitation beats a model.
- **Leaked secrets get likelihood 1.** They need no exploit.
- **Unknown likelihood is 0.5.** Misconfigurations and code findings have
  no EPSS. Neutral is more honest than best case or worst case.

*What this is not:* it ignores context such as whether the asset faces the
internet, whether the vulnerable code is reachable, and how critical the
asset is to the business. Those are the next inputs to add, and commercial
tools differentiate on exactly them.

The deadline clock starts at `first_seen`, so re-running the prioritizer
never pushes a deadline back.

### Small dependency footprint

The Go service has one dependency outside the standard library (the
Postgres driver). The Python tooling has none at runtime; its test tools
(pytest, and coverage.py for SonarQube) are pinned by hash in
`python/requirements-dev.txt` and never ship. For a security
tool that holds credentials and parses hostile input, every dependency is
attack surface and patching work.

*Cost:* `pgx` is the more capable driver (binary protocol, `COPY`, richer
type support) and would be the choice once bulk loading matters.

### Pagination: limit and offset

Simple, and fine at this size. It degrades on deep pages (Postgres still
walks the skipped rows) and can skip or repeat rows if the data changes
between requests. Keyset pagination fixes both and is the planned change
if listings grow large.

### Optional filters in SQL: two forms, chosen per query

User input only ever reaches SQL as a numbered parameter; the question is
how a query says "apply this condition only if the caller asked".

- **The findings listing assembles its WHERE clause** (`ListFindings`):
  each filter the caller set adds one fixed fragment such as
  `f.status = $1`, numbered in order. Unset filters leave no trace in the
  SQL, so the planner sees only real conditions and can pick the index
  that fits that combination (`findings_open_risk_idx` for the default
  "open, riskiest first").
- **Queries with one fixed shape are single literals**, including their
  optional parts: `Summary` uses `$2::timestamptz IS NULL OR (…)` for the
  current-image filter, and `ListWaivers` uses `$1 OR (…)` for "all".
  The text a reviewer reads is exactly the text that runs. (SonarQube's
  go:S2077 flagged the first versions, which joined constant pieces; they
  were safe, but needed a second reading to prove it.)

*The trade-off.* `$n IS NULL OR cond` costs nothing when the plan is made
with the parameter values: lib/pq sends each query as an unnamed
statement, which Postgres plans at bind time, and it folds `NULL IS NULL`
away (measured below: the custom plan's filter has no `$2` in it). Under
a reused generic plan, which a driver with a statement cache can trigger,
the condition stays in the plan and its `OR` can rule out an index. That
is harmless for `Summary`, a full pass over the table by design, and
would be costly for the listing, so the listing keeps the assembled form.
*Rejected:* one literal listing query with a `$n IS NULL OR` per filter.
Eight optional conditions in one plan is exactly the case where generic
plans go wrong.

*Measured* (50,000 open findings on 200 digests of one repository, 180 of
them last scanned 30 days ago; `EXPLAIN ANALYZE` with the API's own SQL
and values):

| Query | Plan | Time |
|---|---|---|
| Listing page (`status=open`, current images, 25 rows) | Index Scan on `findings_open_risk_idx`, the current-image test as a filter (854 rows read for 25) | 0.6 ms |
| Listing total (`count(*)`, same filters) | Seq Scan on findings | 160 ms |
| Listing total, `stale=include` (the phase 2 query) | Index Only Scan on `findings_open_risk_idx` | 12 ms |
| Summary, current images | Seq Scan, as before phase 3 | 165–205 ms |
| Summary, generic plan | Same Seq Scan, filter keeps `$2 IS NULL OR` | 194 ms |

The page still uses its index. The total does not: the current-image test
is an `OR` over columns the partial index does not hold, so counting reads
the whole table. See section 7.

### The build pipeline

`.github/workflows/ci.yml` runs five jobs:

    test ──┬── sast ───┐
           └── build ──┴── gate ── sign (push to main only)

**Build once, push only after the gate.** The build job produces the image
as an OCI tarball and never pushes it. The gate judges that tarball. Only
then does the sign job push it and sign it. *Rejected:* push first and scan
the registry copy. That is simpler (Trivy scans a registry image directly)
but a rejected image would sit in the registry, pullable by tag, until
someone deletes it. *Rejected:* rebuild in each job. Two builds of one
commit need not produce the same digest, so the gate would have judged a
different image from the one that ships.

**The digest chain.** The thing a deploy references, a registry serves and
cosign signs is the *manifest* digest. Every job proves it holds the same
image by that digest:

1. build computes it from the tarball (`drawbridge image-digest`, which
   reads `index.json`, requires exactly one image manifest and checks that
   the manifest blob hashes to its digest) and outputs it;
2. gate checks the tarball against build's output, uploads the Trivy report
   with `--digest`, judges it, and outputs the digest it judged;
3. sign checks the tarball against *gate's* output before pushing, pushes
   with `skopeo copy --preserve-digests` (which fails rather than rewrite
   the manifest), re-hashes the manifest the registry now serves, and signs
   only that digest.

*Rejected:* `docker push` of a loaded image. Docker's classic image store
compresses the layers again on push and writes a new manifest, so the
pushed digest need not be the one that was scanned. *Rejected:* trusting job outputs
alone. An artifact can be replaced between jobs; recomputing the hash from
the bytes costs a second.

The buildx provenance and SBOM attestations are off: they wrap the manifest
in an image index, and then "the image's digest" has two answers. The SBOM
is attached with cosign instead, after the gate.

Trivy names the image in its SBOM after the directory it read, which in CI
is a temporary path on the runner. Before the SBOM is attested,
`drawbridge sbom-label` sets the top-level component's name to the
repository, its version to the manifest digest, and its package URL to
`pkg:oci/drawbridge@sha256%3A…?repository_url=ghcr.io%2Fsujith-taridalu%2Fdrawbridge`
(the purl spec's `oci` type: no namespace, the registry in
`repository_url`). Nothing else in the SBOM changes, and it is changed
before signing, so the signature covers the result. *Rejected:* running
Trivy from a directory named like the image, so the path reads as a
name. That works by accident, and there is still no digest in the
document.

**Record the manifest digest, never Trivy's config digest.** A Trivy scan of
a local image or OCI layout has no `RepoDigests`; its `ImageID` is the
config digest, which nothing downstream uses. The parser used to store it.
Now it never reads `ImageID`. The uploader declares the manifest digest
with `?digest=`; it must be `sha256:` plus 64 lower-case hex digits, applies
only to image reports, and is refused if it contradicts the report's own
`RepoDigests`. Phase 3 looks images up by this digest. *Rejected:* computing
the digest on the server. The server never sees the image, only a report
about it.

**Threat feeds down: fail closed, retry the run.** The gate needs live EPSS
(api.first.org) and KEV (cisa.gov) data, and the build needs Trivy's
database. Feed fetches retry transient failures (connection errors,
timeouts, 429 and 5xx) four times with waits of 2, 4 and 8 seconds. If a
feed is still down, `drawbridge enrich` exits 2, the gate job fails, and the
run is retried by hand once the feed is back. The gate also treats any
unscored open finding as a violation, so a skipped or failed enrich cannot
produce a pass.

*Cost:* an outage at FIRST or CISA blocks publishing from main, and turns
every pull request red, until it is over. That includes an urgent security
fix to Drawbridge itself. *Rejected:* fail open (gate on whatever scores
exist). Then anyone who can make a feed unreachable from the runner (an
outage, a block, a DNS problem) switches the gate off, and the failure is
silent. *Rejected:* gate on a snapshot committed to the repository. It
never fails for feed reasons, but goes stale: a CVE added to KEV this
morning would not block. If CISA turns out to be unreliable from GitHub's
runners, the fallback to consider is CISA's own mirror of the catalog on
GitHub (`cisagov/kev-data`), not a weaker gate.

When there are no open findings, enrich has nothing to score and fetches
nothing, so a feed outage does not block a clean build.

**Exit codes: 0 pass, 1 policy, 2 error.** CI treats both 1 and 2 as
failure, but the log says which: "blocked by policy" needs a fix or a
waiver, "could not decide" needs a retry.

**The gate's policy.** The gate fails on any open finding scored above 80,
on KEV, on any leaked secret, or on any finding not scored at all. (In
phase 2 these were the CLI flags `--max-risk 80 --fail-on-kev
--fail-on-secret`; phase 3 moved the rules into the API, see "The deploy
gate".) Under the current scoring, findings
without EPSS data (code, misconfigurations) can score at most 61.75
(critical impact 0.95 × likelihood factor 0.65), so they never trip the
score limit; SonarQube's own quality gate blocks those.

**Secrets fail the gate by rule, not by score.** A critical leaked secret
scores 95, but a high one scores exactly 80.0 and, because the comparison
is strict, passes a limit of 80. A leaked credential needs no exploit:
anyone who can read the image or the repository can use it, so its score
says little about the risk. So any open secret fails, whatever its score,
the same way KEV overrides the score for known exploitation. *Rejected:* changing the comparison to
`>=`. That would also block every other finding at exactly 80 and change
what the limit means everywhere. *Rejected:* raising the secret score.
The score drives fix deadlines too, and the problem is the gate's policy,
not the ranking.

**Per-run identities.** The gate job makes a throwaway CA and SVIDs for
its API and its CLI (`scripts/dev-pki.sh`), deletes the CA key once they
are signed, and starts the API with them. They live only as long as the
runner. *Changed in phase 4:* this was a random bearer token, masked with
`::add-mask::`; see "Zero Trust" below. *Rejected:* a repository secret.
That would be long-lived, shared across runs, and readable by every
workflow in the repository, to protect an API that exists for ten minutes.

**The gate runs the built image.** It loads the verified tarball into
Docker with `skopeo copy oci-archive:… docker-daemon:…` (the runner's Docker
uses the classic image store, whose `docker load` cannot read an OCI
tarball), checks that the loaded image is the config the gated manifest
names, and runs it with `--network host`, `--read-only`, `--cap-drop ALL` and
`no-new-privileges`. Host networking keeps the image's loopback default:
the API is reachable only from inside the runner. *Rejected:* `go run` in
the gate. It would test the source, not the artifact that ships.

**Keyless signing.** cosign gets a short-lived certificate from Sigstore's
Fulcio using the job's GitHub OIDC token, signs the digest, and records it
in the Rekor transparency log. A verifier checks the certificate identity
(this workflow file, on `refs/heads/main`) and the issuer. *Rejected:* a
cosign key pair in repository secrets. Long-lived, needs rotation, and
anyone with the secret can sign as us without a log entry anyone watches.

**Least privilege in CI.** `permissions: {}` at the top; each job asks for
`contents: read`; only sign gets `packages: write` and `id-token: write`,
and only on pushes to main. Checkouts do not keep the token
(`persist-credentials: false`). Every action is pinned to a commit SHA,
because tags can be moved. The trigger is `pull_request`, never
`pull_request_target`, so pull request code never runs with secrets; fork
pull requests get no secrets and skip SonarQube. The workflow is linted
with actionlint and zizmor.

*Accepted gap:* `SONAR_TOKEN` is a repository secret, not an environment
secret (zizmor's `secrets-outside-env` in its auditor mode). An environment
restricted to main would protect it better but would stop pull request
analysis. The token can only submit analyses to this project.

**Supply chain of the build itself.** Base images are pinned by digest;
`go mod verify` checks the module downloads. Python test tools are installed
with `--require-hashes` from `python/requirements-dev.txt`, including
setuptools, so `--no-build-isolation` can install the CLI without pip
fetching an unhashed build backend. The gate and sign jobs run the CLI
from source (`PYTHONPATH=python`) with no third-party Python at all.
Dependabot proposes updates to actions, base images, Go modules and the
pinned Python tools, but only for releases at least seven days old.

**Trivy database cache.** The database changes daily, so the cache key is
the date. Caches written on a pull request are visible only to that pull
request, so main only restores a database that main downloaded. The Go
module cache is off: one dependency is not worth a cache entry another run
could poison.

**Coverage.** SonarQube Cloud's default quality gate requires 80% coverage
on new code (ignored under 20 new lines). Without coverage reports every
change would fail it, so CI produces Go (`coverage.out`) and Python
(`coverage.xml`, from coverage.py, a test-only dependency) reports.

### The deploy gate

Phase 3 gates what runs, not only what ships. On a cluster, a pod is
admitted only if every image it names (containers, init containers,
ephemeral containers) is (1) referenced by digest, (2) signed by this
repository's CI workflow on main, and (3) known to Drawbridge, scanned
recently enough, and within policy, allowing for waivers.

**One policy, in the API.** `internal/policy` holds every rule. Two
endpoints apply it: `GET /v1/verdict` judges every open finding (CI's
question: may this build ship?) and `POST /v1/verdicts` judges image
digests (the cluster's question: may these images run?). `drawbridge gate`
and the webhook only ask and report. The numbers come from the API's
configuration (`DRAWBRIDGE_MAX_RISK`, default 80; `DRAWBRIDGE_MAX_SCAN_AGE`,
default 7 days, at most 30); KEV, secrets and unscored findings always fail
and have no switch. Each response says which policy it applied.
*Rejected:* the rules in the webhook, or kept in the CLI. Two copies of a
policy drift, and the one that drifts is the one nobody tests.
*Rejected:* OPA Gatekeeper or Kyverno. A second policy language and a
second component, to evaluate rules that need Drawbridge's data anyway.

**Two webhooks, each doing one job.** Drawbridge's webhook checks digests
and scans; sigstore policy-controller checks signatures. *Rejected:*
verifying signatures inside our webhook with sigstore-go. It is the
right library, but it brings a large dependency tree (TUF, Rekor and
Fulcio clients, crypto) into a service with one dependency, and it would
make us the maintainers of the part that is easiest to get subtly wrong.
policy-controller is Sigstore's own admission controller. The cost: the
API server calls the webhooks in parallel, so when both deny, which
message the deployer sees is not fixed; a signature check takes about 1.5
to 2 seconds, with no cache we could see.

**Attestations, not signatures.** CI signs with cosign v3, which writes
the signature as a Sigstore bundle. policy-controller v0.15.1 (the first
release built on cosign v3) verifies bundle-format *attestations* but not
bundle-format *signatures*: "bundle support for image signatures is not
yet implemented", in v0.13.1, v0.15.1 and main. A cosign v3 signature is
itself a DSSE envelope with the predicate type
`https://sigstore.dev/cosign/sign/v1`, so the ClusterImagePolicy requires
two attestations from the main identity: that one and the CycloneDX SBOM.
*Rejected:* signing in the old format in CI. It would undo phase 2's
choice to follow cosign's current default, to suit one verifier.

**Pinning policy-controller.** Chart 0.10.8 with the image overridden to
v0.15.1 by digest, whose own signature was checked
(`release.yaml@refs/tags/v0.15.1`). The chart's lease-cleanup hook used
the moving tag `latest-dev`; it is pinned too. The chart's pod-mutating
webhook (`policy.sigstore.dev`) is deleted after install: it rewrites
tags to digests, so a tag would pass the digest rule while naming whatever
the tag pointed to at that moment. Reinstalls uninstall first (after
deleting the policy, so its finalizer is cleared): an upgrade fails on a
field policy-controller's own webhook manages.

**Signature replay is tested, not only reasoned about.** Reading the
source showed that the attestation path binds the in-toto statement's
subject digest to the image being admitted. The end-to-end test checks
it: in a throwaway local registry it copies our signed release with its
bundles (admitted), then attaches the same bundles to an older release and
to a "twin" (the release's layers under a new manifest digest). Both are
rejected ("provided artifact digest does not match any digest in
statement"). GHCR has no referrers API, so the bundles live under cosign's
fallback tag `sha256-<hex>`, which the test rewrites.

**Digests, not tags.** A tag can be moved after the check. Both webhooks
refuse tags; `name:tag@sha256:…` is accepted because the runtime pulls the
digest. Scans are keyed by digest too: phase 3 names an image asset
`repository@sha256:…`, so each release is its own asset.

**Fresh evidence.** A digest needs a scan within the scan age that looked
for vulnerabilities and secrets (a scan that did not look cannot vouch),
and scores within the scan age, because a score carries KEV status and an
old one misses a CVE added to KEV since. The scan age is 7 days:
`scripts/rescan.sh` rescans what is running, and `drawbridge inventory`
lists the running digests that need it.

**Old releases leave the default view.** With digest-keyed assets, every
release's findings stay open forever: `findings` would list each CVE once
per release ever scanned, `summary` would count them all as overdue, and
`enrich` would rescore them all. Listings and the summary now show only
image digests scanned within the scan age (the same window the deploy
gate accepts); `--include-stale` (`?stale=include`) shows the rest, and the
summary counts `stale_image_assets`. *Rejected:* resolving an older
release's findings when a newer one is scanned. Nothing was fixed, and the
older release may still be running. *Rejected:* keying images by
repository, which has the same flaw.

**The current-image blind spot.** "Current" meant recently scanned, not
running. An image that is still running but has not been rescanned
dropped out of view while its pods kept running, which is the opposite
of what an operator needs. Since phase 5 Drawbridge knows which digests
run, and "current" means scanned within the scan age or running (section
5, "Inventory of running digests"). `scripts/rescan.sh` still rescans what
runs, and `drawbridge inventory` says which running digests need it.

**Failure: closed, with a way around.** `failurePolicy: Fail` and a
5-second timeout; the webhook gives the API 3 seconds, so the deployer
hears "could not decide: …" from us, not a timeout. Two webhook replicas
and a disruption budget keep an upgrade from blocking pods. Since phase 5
the API runs two replicas too, and the webhook decides from verdicts under
a minute old when the API cannot answer (section "Verdict cache and two
API replicas"). The gate never
covers kube-system, the other system namespaces, cosign-system or its own
namespace, or it could not start or restart itself. A pod that is already
running is not touched by an outage: restarting a container is not an
admission. New pods (a rollout, a rescheduled pod) are.

**Updates judge only new images.** On a pod UPDATE the webhook judges only
images that `oldObject` did not have: a `kubectl debug` container, or a
swapped image. A label change or a controller removing a finalizer (the Job
controller does) is not re-judged; otherwise a stale scan could leave a pod
stuck terminating.

**Audit mode, and break-glass.** `DRAWBRIDGE_WEBHOOK_MODE=audit` admits
what enforce would deny, with a warning to the deployer and audit
annotations (`gate.drawbridge.dev/decision: would-deny`) on the pod's
audit event. It is how the gate is rolled out, and it is the break-glass
for what no waiver covers: a known exploited vulnerability or a leaked
secret in an image that must run now. `scripts/gate-mode.sh audit "reason"`
switches the webhook, sets its failurePolicy to Ignore (so even a broken
gate can be stepped around) and sets the ClusterImagePolicy to warn.
policy-controller still refuses tags in warn mode. *Who can do it:* anyone
allowed to patch the webhook Deployment in drawbridge-system, the
ValidatingWebhookConfiguration and the ClusterImagePolicy, which in this
setup is cluster-admin. *What it leaves:* the reason, who and when as
annotations on the webhook configuration; every one of those changes, at
RequestResponse level, in the API server's audit log (enabled in the kind
config); a log line per decision from the webhook; the would-deny
annotation on each pod admitted; and the warning kubectl printed. The
end-to-end test checks the audit log. Switching back to enforce does not
evict what was admitted meanwhile. A switch is a rolling restart of the
webhook, and `gate-mode.sh` returns only when the old pods are gone, so the
mode it prints is the mode the next pod gets; each webhook pod pauses 5
seconds before stopping (`preStop`) so the API server never calls one that
has already gone. Without that pause, the first admission after a switch
timed out: denied in enforce mode, and admitted with no warning or record
in audit mode. CI has no break-glass: a KEV finding
blocks publishing until it is fixed, because a build can wait in a way a
production incident cannot.

**Waivers.** A waiver excuses one vulnerability (by ID, with an optional
component) in every digest of one image repository, until it expires. It
excuses only a score above the limit: a KEV finding, a secret or an
unscored finding fails whatever any waiver says, and secrets cannot be
waived at all ("rotate the secret"). Expiry is required, at most 90 days,
and a waiver covers a critical finding only if it runs 30 days or less.
Waived findings are reported next to the violations, never hidden.

*One source of truth.* `policy/waivers.json` is the reviewed list. CI
loads it into each run's throwaway database before the gate, and the
cluster's Drawbridge loads the same file (`make gate-waivers`), so the two
gates cannot disagree. Loading makes the API's file waivers match the file:
new keys are created, a key no longer in the file is revoked, and a key
whose content changed, or a revoked key reused, is refused, so the history
of a key never changes. `drawbridge waive` still creates ad-hoc waivers
through the API, for the cluster; they are logged, listed with
`drawbridge waivers`, and marked as bypassing review.

*How the file is protected, accurately.* This is a one-person repository
with no required approvals. A `CODEOWNERS` file would enforce nothing
here, so there is none. The control today is that a change to the file
reaches main only through a pull request whose required checks pass, and
git history records who made it. A team would add a `CODEOWNERS` entry
for `policy/` and require code-owner approval, so nobody waives their own
finding. The same holds for `policy/identities.json`, which decides who
may call what. Since phase 4 an ad-hoc waiver needs the `waiver-admin`
role, which nobody holds.

*Changed from the phase 2 design.* That design kept waivers only in the
API, keyed by finding fingerprint. Two things changed it: CI's database
lives for one run, so it cannot hold waivers; and a fingerprint includes
the asset, which is now a digest, so a fingerprint waiver would need
renewing for every release. A waiver no longer lapses when its finding is
resolved: it is matched by vulnerability and component, so it applies again
if the finding comes back before it expires. The 90-day limit bounds that.
*Rejected:* `.trivyignore`, for the reasons given then: no expiry, every
asset, and no record in Drawbridge.

**Webhook TLS.** The API server only calls webhooks over TLS.
`scripts/webhook-certs.sh` makes a P-256 certificate for the Service name,
valid 30 days, from a CA made for it whose private key is then deleted, so
nobody can mint another certificate the API server would trust for this
webhook. `gate-up.sh` renews it when a week is left. *Rejected:*
cert-manager: another controller to install and trust, for one
certificate. *Rejected:* a long-lived certificate, which nobody would
notice leaking.

**Drawbridge in the cluster.** drawbridge-system runs Postgres (a
StatefulSet with a volume), the API, and the webhook, under the restricted
pod security standard, with no service-account tokens and default-deny
NetworkPolicies: Postgres takes connections only from the API, the API
only from the webhook (operators use `kubectl port-forward`), and the API
has no egress beyond Postgres. Secrets are made by `openssl rand` in
`gate-up.sh` and never printed. Since phase 4 the webhook calls the API
over mutual TLS with its SPIFFE identity (see "Zero Trust" below). The images are
built from the checkout and loaded into kind: the signed releases on main
predate the webhook binary, and they are amd64 only.

**No Kubernetes libraries.** The webhook reads about ten fields of
`admission.k8s.io/v1`, a stable API. They are written out as Go structs,
checked against fixtures and the real API server in the end-to-end test.
*Rejected:* `k8s.io/api`, which would bring dozens of modules for those
fields.

**The namespace label that turns checks off.** policy-controller skips any
namespace labelled `webhooks.knative.dev/exclude`, so whoever can label a
namespace could turn signature checks off there. A ValidatingAdmissionPolicy
(CEL, built into the API server, no webhook to fail) refuses the label, and
`gate-up.sh` refuses to start if a namespace already has it.

**Tests.** Policy rules are unit-tested in `internal/policy`; the SQL
against real Postgres; the endpoints against the fake store; the webhook
against AdmissionReview fixtures, and its server over real TLS; the
replay setup (`scripts/e2e/replay.py`) against fake registries, which is
why CI measures its coverage with the CLI's. `scripts/e2e-kind.sh` runs 41 checks on a
throwaway kind cluster against the real API server, policy-controller,
SPIRE and Sigstore: admitted, tag, unsigned, never scanned, over policy
then waived, KEV not waivable, break-glass and back, replay, Drawbridge
down, init and debug containers, ReplicaSet pods, the label policy, the
audit log, the NetworkPolicies, and since phase 4 the identities (each
role's limits, an unknown identity, a foreign CA, an expired certificate,
the uploader recorded) and rotation: four minutes of admissions with
two-minute SVIDs. The last run had 71 admissions, all decided, while each
webhook replica and the API reloaded their identity 5 times; the API
logged no stale refusal, so closing idle connections on reload was
enough there, and the retry is exercised by the unit tests only.

### Zero Trust: identities instead of a token (phase 4)

Until phase 4 every caller held one bearer token, so the API could not
tell the webhook from CI from an operator, and anyone with the token
could do anything: upload a clean scan for any image, create a waiver
outside review. Phase 4 removes the token. Every caller proves an
identity with mutual TLS, and the API allows each identity only the
endpoints it needs.

**Identities are SPIFFE IDs in X.509 certificates.** An X.509-SVID is a
short-lived certificate whose one URI SAN is a SPIFFE ID such as
`spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-webhook`.
`internal/mtls` checks it with the standard library: the chain against
the trust bundle, exactly one URI SAN, a well-formed ID in the expected
trust domain. Each server accepts one trust domain; the identities file
may list several (the cluster, CI and development each have their own),
but a server only ever trusts its own bundle.

**SPIRE issues the cluster's identities.** The SPIRE agent attests each
pod through the kubelet and issues an SVID only when a ClusterSPIFFEID
names the pod's namespace, label and service account; the ID is built
from the service account, which a pod cannot fake. The chart's default
entry, which gives every pod in the cluster an identity, is turned off,
and so are the OIDC and test entries. The CA is our own subject on a
P-256 key, not the chart's example.org on RSA-2048. SPIRE's namespace is
exempt from both admission webhooks, like cosign-system: the gate's own
identities come from SPIRE, so SPIRE must be able to restart without
the gate. *Rejected:* cert-manager's csi-driver-spiffe. In the spike it
needed cert-manager's default approver disabled, a manual approval of
its CA, per-pod RBAC to create CertificateRequests and an fs-group
attribute on every volume. It put no trust bundle in the volume, and its
CA key lives in a Kubernetes Secret, readable by anyone who can read
Secrets in that namespace.

**A sidecar fetches the SVID; the Go code reads files.** spiffe-helper
runs next to the API and the webhook (a native sidecar, so it starts
first and the main container waits for its readiness: an SVID on disk).
It writes the SVID, key and bundle to an in-memory volume and renews
them at half their lifetime. `mtls.Source` checks the files every 5
seconds and swaps in a new identity only once it has loaded and
verified; a half-written or broken renewal keeps the current one and is
logged. *Rejected:* go-spiffe, which talks to the agent directly. It
would add 8 modules (gRPC, protobuf, go-jose, x/net, x/sys, x/text,
genproto) and 135 non-standard packages to a service that has 10 today,
and took a toy binary to 17.3 MB against the API's 12.3 MB. The cost of
the sidecar: one more container per pod, and up to 5 seconds before a
renewal is used, against a renewal 30 minutes before expiry.

**Authorization is deny by default, written as a table.** Each route in
`internal/api/auth.go` names the roles that may call it, and routes can
only be registered from that table. A test checks every route against
every role, and against an access map written out in the test, so a new
endpoint fails the tests until someone decides who may call it.
`policy/identities.json` gives each SPIFFE ID its roles, with a reason;
the API refuses to start on an unknown role, a malformed or repeated ID,
or an entry without a reason. It is reviewed like the waiver file. The
webhook holds `gate` alone: it can ask for verdicts and read nothing
else, because it is the identity most exposed to the cluster. Asking for
verdicts only reads, so readers may too. `waiver-admin`, for ad-hoc
waivers that skip review, is held by nobody; waivers come from the
reviewed file, loaded by `waiver-loader`. *Rejected:* roles inside the
certificate (a custom extension or the ID's path). Changing who may do
what would then mean reissuing certificates, and SPIRE, not a reviewed
file in this repository, would decide access.

**Callers outside the cluster, and no fallback.** There is no token mode
for anything, not even loopback: a fallback is a downgrade path.

- *The operator* runs `scripts/gate-api.sh`, which mints a 15-minute SVID
  from the SPIRE server through `kubectl exec`, named after the user the
  Kubernetes API server says they are
  (`spiffe://drawbridge.internal/operator/kubernetes-admin` on kind), and
  deletes it on exit.
- *CI's gate job* makes a throwaway CA and two SVIDs for that run
  (`scripts/dev-pki.sh`), deletes the CA key once they are signed, and
  runs its API and CLI with them. Nothing outlives the runner.
  *Rejected for now:* GitHub's OIDC tokens. They would prove the caller is
  this workflow without a CA of our own, but the API would have to verify
  JWTs (RS256 against GitHub's published keys) and pin claims such as
  `repository_id`, a second authentication path to build and test; and
  inside one job the API and the CLI already share a machine. It is on
  the roadmap for when CI calls a long-lived Drawbridge.
- *Development and tests* use `scripts/dev-pki.sh` too: `make run`, the
  Python tests and the demo.

**TLS session resumption: tickets are off.** A resumed session skips the
certificate exchange, so it could in principle keep a certificate alive
past its expiry or the removal of its CA. The spike tested Go 1.27: with
tickets on, it refuses to resume with an expired client certificate
("expired certificate") or one whose CA has left the bundle ("unknown
certificate authority"). The API turns tickets off all the same:
clients keep connections open, so resumption saves little, and without
it nothing depends on a library detail staying true. *Rejected:* keeping
tickets and relying on that test.

**Keep-alive connections are re-checked on every request.** The spike
found the real gap: a second request on an open connection, after the
client's certificate had expired, got 200. A handshake checks a
certificate once; HTTP keep-alive then reuses the connection for as long
as both sides like. So the API verifies the peer's chain again, against
the current bundle at the current time, on every request
(`withAuthentication`). A request whose certificate has gone stale gets
401 with `Drawbridge-Auth: stale-certificate` and `Connection: close`,
before any handler runs.

That has a consequence for clients. A pooled connection made with the
client's previous certificate becomes invalid when that certificate
expires, and for the webhook, which fails closed, a refusal is a denial:
roughly one wrongful "could not decide" per certificate lifetime. So:

- *The Go client* (the webhook) closes its idle connections whenever its
  certificate reloads; new connections use the new one. A connection
  that is busy during a reload can still go back to the pool, so a
  request refused as stale is retried once on a new connection. Only
  that refusal is retried: it comes before any handler runs, so nothing
  happens twice.
- *The Python client* does not pool at all: each request opens a new
  connection with a TLS context read from the files at that moment, and
  retries a stale refusal once. A CLI makes a handful of requests, so
  the extra handshakes cost little.
- Unit tests show each behavior and fail without it. The kind end-to-end
  test runs with two-minute SVIDs and sends an admission every two
  seconds for four minutes: every one must get a verdict, while each
  webhook replica reloads its identity at least three times.

**A refusal must not reset the connection.** The first end-to-end run
found this: a POST refused before its body was read (403 for an identity
without the role) killed the test's `kubectl port-forward`. The Python
client sent `Connection: close`, so Go's server, which normally reads up
to 256 KiB of an unread body to keep the connection usable, did not
bother; it closed the socket with the body still unread, the kernel
answered with a TCP reset, and kubectl treats a reset from the pod as
"lost connection to pod". The client no longer sends the header; it
closes the connection itself after the response. A refused body larger
than 256 KiB can still end a port-forward; `gate-api.sh` opens one per
command, so that costs one command, not a session.

*Rejected:* capping connection age below the certificate lifetime. Go's
`http.Transport` has no maximum connection age, so it would take a
wrapper around every connection, and the cap would have to track
whatever lifetime SPIRE is configured with.

**Rotation.** SVIDs live an hour (SPIRE renews at half that); SPIRE's CA
lives a day. Nothing restarts to pick up a certificate: the e2e test
checks that the API's serial changes with zero container restarts, and
that a one-minute certificate is refused once it has expired.

**The health check speaks mutual TLS.** `drawbridge-api healthcheck`
calls `/healthz` on loopback with the server's own SVID, checking the
server's DNS name and expecting its own SPIFFE ID. The kubelet cannot
present a certificate, so the readiness probe runs the binary (an exec
probe), as Docker's HEALTHCHECK already did. This retired the plain-HTTP
health check behind the accepted SonarQube finding `go:S5332`, which
SonarQube closed as fixed (below, "Accepted risks").

**Accountability.** Every request is logged with its caller's ID; every
scan records who uploaded it (`drawbridge scan ID`), every waiver who
created and who revoked it. A waiver loaded from the file also records
the git commit the file was in. That commit is the loader's claim:
`scripts/waiver-commit.sh` prints HEAD only when the file is tracked and
unchanged, and a loader could still name any commit. It narrows a
question ("which reviewed change granted this?") but proves nothing on
its own; a signed commit, checked by the API, would. The CLI does not run
git itself, so it never searches PATH for a program to run.

**Still static.** The webhook's serving certificate, which the
kube-apiserver checks against the caBundle, is made by `gate-up.sh` and
lives 30 days; rotating it without a restart is on the roadmap. Postgres
had a password in a Secret until phase 5 ("Database credentials" below).

**The test certificate factory is test code, and a test keeps it so.**
`internal/mtls/mtlstest` makes CAs and SVIDs for the tests of three
packages, so it cannot be a `_test.go` file, and Go's coverage counts
each package's own tests only: SonarQube saw 88 new lines of source at 0%.
It is classed as test code in `sonar-project.properties` on one
condition, checked by `TestOnlyTestsImportThisPackage`: no Go file but a
`_test.go` file may import it. The test parses every Go file in the
module, whatever its build tags, because a tagged file is still one
build flag away from shipping. Without the check, the classification
would be a claim; a CA-making package imported by a binary would
also be a way to mint trust inside the process, and SonarQube would no
longer look at it as source. *Rejected:* `go test -coverpkg=./...`,
which credits a package with lines that other packages' tests happen to
run. That raises every package's number, not only this one's, and makes
the gate easier to pass for the wrong reason. *Rejected:* checking
`go list -deps` of the two binaries, which sees only what builds today
with the default tags, and misses a new binary.

### Metrics and service level objectives (phase 5)

**Hand-written exposition, standard library only.** `internal/metrics` is
about 400 lines: counters, gauges and fixed-bucket histograms written in
Prometheus's text format (0.0.4). `promtool check metrics` passes on the
API's and both webhook replicas' output (the kind e2e test runs it).
*Rejected:* the official client library, `client_golang`. It is the
standard choice, but it brings `prometheus/common`, `client_model`,
`procfs`, `protobuf` and more with it, about eight modules where the
service has one today, for a format that fits on a page. *Cost:* no exemplars, no native
histograms, no OpenMetrics; if those are needed, the library is the
answer.

**Labels come from the code, never from the caller.** Requests are counted
by route pattern (`GET /v1/findings/{id}`), read from `r.Pattern` after the
mux has routed, never by path: a path carries finding IDs and whatever a
caller sends, and each distinct value would be a new series held in memory
forever. A request that matches no route is `unmatched`. Each metric also
stops at 500 series and counts the rest under `overflow`, so a mistake
costs one series, not the process. There are no per-caller or per-image
labels. They would help to debug, but they would also put every SPIFFE ID
and every digest into the metrics, and their number grows with the cluster.

**Metrics are behind an identity like everything else.** `GET /metrics` on
the API needs the `metrics` role, which only the scraper holds
(`spiffe://drawbridge.internal/ns/monitoring/sa/prometheus`, and a
development one for `make prometheus`), and that role allows nothing
else. The webhook serves metrics on a second port, 9443, with mutual TLS
and an allowlist (`DRAWBRIDGE_METRICS_CLIENTS`); with the variable unset
there is no listener. The admission port cannot carry metrics: the
kube-apiserver connects to it without a client certificate, so that
port cannot ask for one. Network policies open 9443, and the API's 8443,
to pods labelled `app.kubernetes.io/name: prometheus` in `monitoring`.
*Rejected:* unauthenticated metrics, which is common practice. Counts of
denials, failed verdicts and refused certificates show an attacker when
the gate is struggling, and an open port is an exception to "every port
authenticates". *Rejected:* metrics on the admission port, for the reason
above.

**Prometheus checks names, not SPIFFE IDs.** Its `tls_config` verifies the
server's certificate chain and DNS name. So the webhook's SVID now also
carries the DNS name `drawbridge-webhook-metrics.drawbridge-system.svc`
(a headless Service of that name lists the replicas). The name is
deliberately not the admission Service's, which is served with a
separate certificate the kube-apiserver trusts. A workload that SPIRE
gives that DNS name could pose as the server to the scraper and feed it
false numbers. Only whoever can create SPIRE registrations
(cluster-admin) can do that: see the threat model.

**Not yet in the cluster.** No Prometheus runs in kind. The e2e test
scrapes as the Prometheus identity, minted by SPIRE, through
port-forwards, and checks that other identities are refused and that a
pod outside `monitoring` cannot reach the webhook's metrics port. That a
pod *in* `monitoring` can is not tested: such a pod would itself have to
pass the deploy gate. `make prometheus` runs a real Prometheus against
`make run` with the same rules.

#### Service level objectives

| Objective | Measured by | Where | Alerts (deploy/prometheus/rules.yml) |
|---|---|---|---|
| Verdict availability: 99.9% of verdict requests answered, over 30 days | `drawbridge_webhook_verdict_requests_total{result="error"}` over all | at the webhook: an API that is down records nothing, but the webhook counts every verdict it could not get | page at 14.4x the budget rate over 1 h and 5 min; ticket at 6x over 6 h and 30 min |
| Verdict latency: 99% of `POST /v1/verdicts` within 300 ms, over 30 days | `drawbridge_http_request_duration_seconds`, bucket `le="0.3"` | at the API (the webhook allows 3 s; 300 ms leaves the rest for the network, retries and policy-controller) | page at 14.4x over 1 h and 5 min; ticket at 6x over 6 h and 30 min |
| Ingest: 99% of ingests of at most 10,000 findings succeed within 5 s | `drawbridge_ingest_duration_seconds{size="le_10k"}`: good is `result="ok"` and `le="5"` | at the API, from the request's start; reports the API refuses (malformed, too large) are the caller's failure and are not ingests | ticket at 6x over 6 h, with at least ten ingests in the window |

Burn-rate alerts follow the multiwindow pattern of Google's SRE workbook.
The long window shows the budget really is being spent; the short one
shows it still is, so an alert clears soon after a fix. At 14.4x, an
hour spends 2% of 30 days' budget. Ingests come a few an hour, too few
for a five-minute window to mean anything, so they get one long window
and a minimum count. With no traffic, a ratio is NaN, which compares
false: an idle gate does not page. Three alerts are not about objectives:
`DrawbridgeCertificateNotRenewed` (under a quarter of the SVID's lifetime
left, with SPIRE renewing at half; this works whatever the TTL, because
the issue time is exported too), `DrawbridgeTargetDown` (the objectives
are blind while it lasts) and `DrawbridgeDatabasePoolSaturated`.

**Audit writes have no error budget.** Each failed write beside an answer
is a denial that happened but is missing from the hash chain, so the
target is zero, and alerting is by count, not by burn rate:
`DrawbridgeAuditEventLost` opens a ticket on any loss in an hour, and
`DrawbridgeAuditWritesFailing` pages at ten in ten minutes, which means
the chain has stopped recording. Until then the Kubernetes audit log is
the only record of deploy denials ("Audit log", below, says what it
holds). The counter starts at zero for every kind; a series that first
appears at 1 has no earlier sample, and `increase()` would miss the
first loss.
`promtool test rules` runs each alert against made-up series, firing and
quiet (`make prom-check`, part of `make test-integration`). CI does not
run it yet: CI would have to download Prometheus.

*Rejected:* alerting on the p99 itself (`histogram_quantile`). A quantile
from buckets is interpolated, and a p99 above 300 ms for five minutes
says nothing about how much of the month's budget is gone. Counting the
requests over 300 ms is exact, because 0.3 is a bucket bound.

### Load test: what it changed (phase 5)

The load test (docs/LOADTEST.md) turned section 7's predictions into
numbers and found three things worth fixing. The harness is a Python
script that drives the API as a client (the CLI for uploads, vegeta for
verdicts and listings), so it needs nothing the project does not already
use; vegeta is a tool on the developer's machine, not a dependency. The
synthetic findings are derived from SHA-256 rather than drawn from
`random`, so every run uploads the same data and a before run and an
after run differ only in the code.

**Batched ingest.** Findings go to Postgres 1,000 at a time, as one JSON
parameter that `jsonb_to_recordset` turns into rows, and one statement
upserts them and records their sightings. Rejected: `unnest` over
fourteen parallel arrays (fourteen `pq.Array` parameters that must stay
aligned, and a nullable score that needs its own array type); `COPY`
into a temporary table (fastest, but more statements, a table per
transaction and the driver's copy protocol to explain); one multi-row
`VALUES` list (SQL text built per batch, and Postgres allows at most
65,535 parameters). The values are still parameters, never SQL text. A
batch cannot upsert the same finding twice (Postgres refuses "ON CONFLICT
DO UPDATE command cannot affect row a second time"), so `IngestScan`
refuses a scan with a duplicate fingerprint; the API merges duplicates
before that, so it is a bug check. Past a few hundred rows a bigger batch
saved little; 1,000 keeps one parameter to a few megabytes.

**Image verdicts list a few findings and count them all.** Each verdict
in `POST /v1/verdicts` lists at most 10 violations and 10 waived
findings, and carries `violation_count` and `waived_count`. The
decision and its reasons are computed from everything, as before.
Rejected: raising the webhook's 4 MiB read limit (the answer grows with
the findings, so any limit is crossed by some pod: 17 MB for 64 images
of 200 findings with long fields); listing nothing (people reading
`drawbridge verdict` should see which waivers are being used, and the
first few are enough to act on). CI's gate (`GET /v1/verdict`) still
lists everything: it judges one run and prints the table.

**No JIT in the API's sessions.** The API sends `jit=off` in each
connection's startup message (`pq.NewConfig`, then the `Runtime` map).
Postgres compiled the default listing's count on every request, and spent
longer compiling than running it. Rejected: `ALTER DATABASE` or
`ALTER ROLE ... SET jit = off` in a migration (needs ownership, does not
reach connections opened before it, and makes behaviour depend on which
database the API was pointed at); raising `jit_above_cost` (some
bigger table crosses it again); `postgresql.conf` (not ours to change on
a managed database). JIT helps long analytical queries, which this
service does not run.

### Database credentials: certificates, not passwords (phase 5)

**Decision.** Postgres signs callers in by their SPIRE certificates, and
serves its own. There is no database password anywhere in the cluster.
- The API and the migrations Job connect with `sslmode=verify-full`,
  which checks Postgres's SVID against SPIRE's bundle and the Service's
  DNS name, and present their own SVID as the client certificate.
- `pg_hba.conf` (in `deploy/kind/drawbridge.yaml`) lets the superuser
  in only over the Unix socket inside the pod, refuses every plain TCP
  connection (`hostnossl ... reject`), and allows only the two roles over
  TLS, each only with a certificate (`cert map=spiffe`).
- Postgres accepts TLS 1.3 only, and the API asks for TLS 1.3 only.

*Rejected:* Vault's database secrets engine. It issues short-lived
passwords, but adds a server, its storage and unsealing, a way for the
API to sign in to Vault, and Vault's own admin credential for Postgres: a
second root of trust to defend. *Rejected:* a broker of our own, which
would be a home-made Vault. *Rejected:* keeping the password in a Secret
(phase 4): a static secret that anyone who can read Secrets in the
namespace can replay, and the database traffic was not encrypted.

**What Postgres actually checks: the CN, not the SPIFFE ID.** Postgres
matches a client certificate by its CN (or by its whole subject with
`clientname=DN`); it does not read the URI SAN that holds the SPIFFE ID.
SPIRE sets the CN to the first DNS name in the workload's registration
(`deploy/kind/spire-identities.yaml`), and `pg_ident.conf` maps
`drawbridge-api.drawbridge-system.svc` to `drawbridge_api` and
`drawbridge-migrate.drawbridge-system.svc` to `drawbridge`. So the
binding is "a certificate from SPIRE's CA with this DNS name", weaker
than the SPIFFE ID the API checks for its own callers. The spike, and now
the e2e test, show it: an SVID for another ID, registered with the API's
DNS name, gets the API's role. Only someone who can create SPIRE
registrations can do this, and they can already mint any identity.
*Rejected:* `clientname=DN`, because SPIRE's subject holds nothing more
than the CN. *Rejected:* a TLS proxy beside Postgres that checks SPIFFE
IDs and connects over the socket: one more component on the data path,
and Postgres would see every caller as the proxy. URI SAN matching in
Postgres itself is only a mailing-list proposal.

**Two roles; the API owns nothing** (`internal/store/roles.sql`).
- `drawbridge` owns the database and its schema. Only
  `drawbridge-api migrate` signs in as it, from a Job with its own
  identity (`deploy/kind/migrate.yaml`), which `gate-up.sh` runs before it
  waits for the API.
- `drawbridge_api` is the API's: rows only. Migration 005 grants it
  `SELECT, INSERT, UPDATE, DELETE` on every table and sets the same as the
  default for tables later migrations make. It may read
  `schema_migrations` but not write it, so it cannot make a migration run
  again.
- Both roles are made by a superuser once, when the database is made
  (initdb in the cluster, `make db`, CI, the store tests), because the
  role that runs migrations may change the schema but not make roles.
- The server no longer migrates at start. It calls `store.Pending` and,
  until nothing is pending, logs what it waits for and does not listen,
  so it is not ready. *Rejected:* exiting instead, which turns "the Job
  has not finished" into a crash loop with growing back-off.
- The store tests run every query as `drawbridge_api` (Postgres accepts
  `role` as a startup parameter), so a query that needs more than the
  grants fails the suite. Without migration 005's grants, 19 tests fail.

*Rejected:* the API migrating as the owner, as before. Then a compromised
API can drop or alter any table, and the audit log that comes next would
be the API's to rewrite.

**The superuser.** Reachable only over the socket, by peer
authentication as the `postgres` OS user: anyone who can exec into the
database pod is superuser. The image's entrypoint will not run initdb
without a superuser password, so an init container writes a random one to
an in-memory volume. Nobody stores or uses it, and `pg_hba.conf` has no
password line for it to match. *Rejected:*
`POSTGRES_HOST_AUTH_METHOD=trust`, which writes `host all all all trust`
into the data directory's own `pg_hba.conf`, one dropped `hba_file`
setting away from an open database.

**Rotation, server side.** Postgres reloads its certificate and CA bundle
on SIGHUP without dropping a connection. spiffe-helper sends it on each
renewal (`pid_file_name`, `renew_signal`), to the PID in Postgres's own
`external_pid_file`, and the pod shares one process namespace so the
helper can see the postmaster. The spike found why the PID file must be
Postgres's own: spiffe-helper also signals after its first write, and a
PID file written by a wrapper before the entrypoint ran let that signal
hit the entrypoint during initdb, which left a broken data directory. The
postmaster writes `external_pid_file` only once it runs with its signal
handlers. The e2e test starts from a fresh volume every run, and checks
that Postgres's certificate changes with no restart. *Rejected:*
restarting Postgres on renewal (drops every connection twice an hour);
a sidecar running `pg_ctl reload` (needs the superuser's socket).

**Rotation, client side.** lib/pq reads the certificate files each time
it opens a connection (checked in the spike), so new connections carry
the renewed certificate. Postgres checks a client certificate only when a
connection opens, and the spike saw a pooled connection still working
five minutes after its certificate expired. So the pool retires
connections at a third of the client certificate's lifetime
(`connMaxAge`; 40 s for the e2e test's two-minute SVIDs, 20 minutes for
an hour, at most 30). spiffe-helper renews at half, so a new connection's
certificate has at least half its lifetime left; a third leaves a margin
for `database/sql`, which closes an expired connection when it is next
returned to the pool or swept. The e2e test checks, after four minutes of
rotations, that every API connection's certificate serial is one the API
was issued during the run and has not expired. *Rejected:* a fixed age in
configuration, which a shorter SVID lifetime would silently outgrow.

**No downgrade.** `store.Open` refuses a database URL that reaches past
loopback unless it has `sslmode=verify-full`, a client certificate and
no password (`checkTransport`). With `hostaddr`, it judges the address
lib/pq connects to, not the name. On loopback or a Unix socket a password
over plain TCP is still allowed: CI's service containers (GitHub starts
them without configuration files, decision (a) of the phase 5 plan) and
nothing else. `make db` now runs Postgres the way the cluster does (TLS
1.3, no plain TCP, the API and migrations signing in with `.dev-pki`
certificates, `scripts/dev-db.sh`), and keeps a throwaway superuser
password, over TLS and from this machine only, for the tests. The load
test signs in with the development certificates too.

**What it cost.** Nothing the load test can see: run straight after
`main` on the same machine, every figure with TLS to the database was
within the spread of two runs (docs/LOADTEST.md, "Database TLS"). The
handshake is paid once per pooled connection, not per request.

### Audit log: tamper-evident, not tamper-proof (phase 5)

**What is recorded.** Security events, in one table, `audit_events`:

| Kind | Recorded when | Subject |
|---|---|---|
| `scan.ingested` | a scan is stored (not an idempotent replay) | `scan N` |
| `enrichment.applied` | risk scores are written | `findings` |
| `waiver.created`, `waiver.revoked` | an ad-hoc waiver is made or revoked (not a second revoke) | `waiver N` |
| `waivers.file_synced` | `policy/waivers.json` is loaded, even when nothing changed | `waiver file` |
| `admission.denied`, `admission.would_deny` | the deploy gate denies a pod, or would in audit mode | `pod NS/NAME` |
| `authz.denied` | a verified identity calls a route its roles do not allow | the route pattern |

Each event has `seq` (gap-free, from 1), `at` (the database's clock),
`kind`, `actor` (the caller's SPIFFE ID), `request_id` (the
`X-Request-ID` that is also in the API's log), `subject`, `details`,
`prev_hash` and `hash`. `details` is JSON, at most 64 KiB, built by the
API from its own counts and identifiers: never scanner content (no titles,
paths or package names from a report) and never a waiver's free-text
reason. A deploy denial carries what the gate saw: the admission UID,
namespace, pod, the deployer's username (made printable and cut to 256
bytes by the webhook), CREATE or UPDATE, dry run or not, the mode, and per
denied image its digest, violation count and first three reasons, each cut
to 200 bytes. So a denial of 64 images with hundreds of findings each stays
far under the limit (a test builds that case).

**Not recorded:** TLS handshakes the API refuses (there is no verified
identity to record, and anyone can cause them), stale certificates (401:
the identity no longer verifies), and admissions that never reach the
API: tag references, which an admission policy in the kube-apiserver
refuses before the webhook is asked, and pods in namespaces the gate does
not cover. Those stay in the logs, the metrics and the Kubernetes audit
log.

**The chain.** `hash = sha256(seq as 8 bytes || at || kind || actor ||
request_id || subject || details || prev_hash)`, each text field preceded
by its length in bytes as 4 bytes, big-endian, so no two different events
encode the same. `at` is hashed as text, `YYYY-MM-DDTHH:MM:SS.ffffffZ`
in UTC, because a timestamp's binary form is Postgres's business and the
verifier is not Postgres. `details` is `text`, not `jsonb`: `jsonb`
reorders keys and drops duplicates, so the bytes hashed would not be the
bytes written. The first event links to 32 zero bytes. A `BEFORE INSERT`
trigger does the chaining: it takes a transaction-level advisory lock,
reads the last event, and sets `seq`, `at`, `prev_hash` and `hash`,
whatever the insert said. The API never computes a hash, so a bug or a
compromise in the API cannot write a wrong link, only a wrong event under
its own name. Under READ COMMITTED each statement in the trigger takes a
fresh snapshot after the lock is granted, so it sees the event committed
just before; the primary key on `seq` turns any mistake there into an
error rather than a fork (a test removed the lock: duplicate key). The
functions run with `search_path = pg_catalog` and name
`public.audit_events` in full, so a temporary table of the same name
cannot feed the trigger a fake "last event" (a test tries).

**Where the lock is taken, and for how long.** The lock serializes every
writer of the log, so it must be held briefly. State changes (scans,
enrichments, waivers) write their event in their own transaction, as its
last statement, through one helper, `commitWithAudit`, that inserts and
commits together: the lock is held from that insert to the `COMMIT`, and the event
exists exactly when the change does. If the event cannot be written the
whole action rolls back, with a 5 s `lock_timeout` so an ingest does not
wait forever. The spike measured the alternative, the event first: lock
waits of 4.4 s, and verdicts timing out during an ingest
(`docs/LOADTEST.md`, "Audit log"). Deploy denials and refused calls are
written beside the answer, in a transaction of their own, with a 100 ms
`lock_timeout`; if that fails, the answer is sent anyway, the failure is
logged with the request ID and counted in
`drawbridge_audit_write_failures_total{kind}`. A denial is a denial
whether or not it is recorded; turning a failed write into a 500 would
change a precise "known exploited" into "could not decide", and in audit
mode, where the webhook fails open, admit the pod with no warning at all.
*Rejected:* failing the verdict when its event cannot be written, for those
reasons. *Rejected:* a lock-free insert with a separate sequencer that
chains events later. It never blocks a writer, but it can only prove the
order the sequencer saw, and an event not yet chained is unprotected until
it runs.

**Who can write what.** The table belongs to `drawbridge`, the
migrations' role. `drawbridge_api` may `SELECT` it and `INSERT` only
the five fields an event brings (`kind`, `actor`, `request_id`,
`subject`, `details`), never `seq`, `at` or a hash. The default
privileges of migration 005 would have given it `UPDATE` and `DELETE`,
so 006 revokes everything first. A second barrier, triggers refusing
`UPDATE`, `DELETE` and `TRUNCATE`, stops the owner's ordinary
statements too, and a mistake in a later migration. It does not stop the
owner deliberately: an owner may disable its own table's triggers, which
is why the owner is on the list of who can rewrite the log. Tested: as
the API's role, each of update, delete, truncate, inserting a `seq`,
disabling a trigger, `session_replication_role` and replacing a
function is "permission denied"; as the owner, "append-only".

**Verification happens outside the API.** `drawbridge audit verify`
(`python/drawbridge/audit.py`) pages through `GET /v1/audit`,
recomputes every hash with its own implementation (a shared test vector,
`internal/store/testdata/audit_vector.json`, pins it to the
database's), and checks that `seq` runs from 1 without gaps and that
every event links to the one before. It names the first event that is
wrong. Reading the log needs a new `auditor` role, held by the
operators: the log names callers and the pods they deployed, more than
`reader` needs. *Rejected:* a verify endpoint in the API. The API and its
database are what is being checked; an answer from them that the log is
intact is worth nothing if they are compromised.

**What a pass shows, and what it does not.** Tamper-evident, not
tamper-proof. Whoever can write the table directly can rewrite it: the
schema owner (the migrations Job's identity, so whoever can mint its SVID:
SPIRE or cluster admins), the superuser (anyone who may exec into
`drawbridge-db-0`) and anyone holding the disk or a backup. One edited
event fails verification at that event. But a rewrite that recomputes
every hash after the edit passes, because the chain only proves the events
agree with each other. The anchor closes that up to a point: `verify
--anchor FILE` checks that the chain still passes through the `(seq,
hash)` saved by the last check, then moves the anchor to the new head.
The file must live where the API, its database and the cluster cannot
write (an operator's machine, a ticket, a commit); `drawbridge audit head`
prints the head to paste elsewhere. A rewrite of events up to the last
anchor then fails; events after it are protected only from the next
check on. And no check proves completeness: an event that was never
written (an API compromised before it wrote it, a side write that timed
out) leaves no gap, because `seq` is assigned when an event is written.
The failure counter covers the second case; nothing in the log covers the
first. The e2e test shows each of these on kind, including the rewrite
that passes without an anchor and fails with one. *Rejected:* publishing
heads to a public transparency log (Rekor). It would make the anchor
independent of anyone here, but it puts a permanent, public record of an
internal security log's activity outside the organization, and a network
dependency on every check, to replace a file an operator keeps. A
company-run witness (another team's storage, write-once) is the step up
if one is needed.

**What the Kubernetes audit log still covers.** The kube-apiserver's audit
log (`deploy/kind/audit-policy.yaml`) records every pod admission at
Metadata level with the webhooks' annotations
(`gate.drawbridge.dev/decision`: allow, deny or would-deny; the reasons
in audit mode), and every change to the gate itself in full: webhook
configurations, admission policies, the signature policy, namespaces, and
the deployments in `drawbridge-system`. So a deploy denial whose event
was lost is still in that log, by pod and time, but without the
violations, and that log is not hash-chained: it is as good as whoever
keeps the control plane's disk. It records nothing about scans, waivers or
API calls; those have only this chain and the API's own log.

**Order of deployment.** The verdict request now carries the admission,
and the API rejects unknown fields, so the API must be deployed before
the webhook. An old webhook against a new API still works: the admission
is optional, and without it a denial is not recorded. A caller other than
the gate that sends an admission is refused and recorded as
`authz.denied`: only the gate may say which pod it is asking about.

### Limits, and requests the client abandons (phase 5)

**A budget per identity.** Each identity in `policy/identities.json` has
a token bucket (`internal/api/limits.go`), sized by the largest budget
among its roles:

| Role | Requests a second | Burst |
|---|---|---|
| `gate` | 500 | 1,000 |
| `reader`, `auditor` | 20 | 40 |
| `uploader`, `prioritizer` | 5 | 20 |
| `waiver-loader`, `waiver-admin`, `metrics` | 2 | 10 |
| any identity not in the file (one bucket for all of them) | 5 | 10 |

Over budget, the answer is 429 with `Retry-After` in whole seconds,
rounded up, so a client that waits that long finds a token. The bucket is
checked after authentication, because the identity is what is limited,
and before the role check, because the role check writes an
`authz.denied` event: without that order a flood of refused requests
would be a flood of audit events. Identities that are not in the file
share one bucket, so the number of buckets is the number of listed
identities plus one, whatever names callers present. The health probes
have no budget: the API's own readiness check is not in the file, and a
flood in the strangers' bucket must not make the API look down. Budgets
are per replica, so two replicas allow twice as much.

The gate's budget is deliberately above anything the load test measured
(400 one-digest verdicts a second, p99 7 ms): a verdict refused for
budget is a pod denied as "could not decide", so this limit only stops a
runaway or stolen webhook identity from taking everything. It does not
shed load: 64-image verdicts still saturate at 40 to 50 a second (section
7, item 7), and past that most of them time out rather than a few being
refused quickly. That would take a limit on verdict work in flight,
which is not built.

*Rejected:* `golang.org/x/time/rate`, a dependency for about 40 lines.
*Rejected:* limits by IP address. Callers arrive through a few node
addresses and port-forwards, and the identity, not the address, is what
the API authenticates. *Rejected:* per-route budgets: more numbers to
tune, with no caller that needs them.

**Ingest slots.** At most four ingests run at once, of the database
pool's 20 connections, so verdicts always find a connection. A slot is
taken before the body is read, so the slots also bound the memory uploads
hold (four times the 64 MiB body limit). An upload waits up to a second
for one, then gets 503 with `Retry-After: 2`. 503, not 429, because an
overloaded server is not the caller's fault, and for the same reason a
shed upload counts against the ingest objective. *Cost:* a slow uploader
holds its slot for as long as it takes to send the body, up to the read
timeout (2 minutes), so a holder of `uploader` can keep other uploads
waiting; it cannot touch verdicts, which take no slot.

**The CLI retries only what is safe to repeat.** On 429 or 503 it waits
the `Retry-After` the API sent and tries again, up to three attempts and
30 seconds a wait, for reads and for uploads with an idempotency key,
which the API stores once. Waivers, scores and the waiver file are sent
once, and the error says how long the API asked to wait. The webhook does
not retry at all: its budget is 3 seconds, and its budget at the API is
far above its traffic.

**Requests the client abandons.** A client that hangs up before the
answer (a webhook that gave up at its 3 s timeout, an operator's Ctrl-C)
cancels the request's context, the cancellation reaches the database, and
the query fails. Before this change that was logged as an internal error
and counted as a 500. Now:

- *How it is told apart.* Every request gets the server's own deadline,
  `RequestTimeout` (2 minutes, which is also the HTTP server's
  `WriteTimeout`). So the context says who ended it:
  `context.Canceled` means the client went away,
  `context.DeadlineExceeded` means the server ran out of time. A request
  is abandoned when its context is `Canceled` and the handler answered
  with a server error. A deadline, or a database error while the client
  is still waiting, is a real failure.
- *What is recorded.* It is logged at info, with status 499 (nginx's
  convention; no client ever receives it), and counted in
  `drawbridge_http_abandoned_total{route}`, not in
  `drawbridge_http_requests_total`, which counts answers. An answer
  that was decided (a 2xx or a 4xx) keeps its status even if the client
  left; if the client left while it was being written, the failed write
  is logged at info too. An answer is encoded before it is written, so a
  value that cannot be encoded (our bug) is still a 500 and an error.
- *Why that hides nothing.* Its duration still goes into the latency
  histogram, so a server slow enough to make clients give up still burns
  the latency objective. Verdict availability is measured at the webhook,
  and when the webhook is the client that gives up it counts the failed
  verdict request and denies the pod (a test checks both). The ingest
  objective, which is about time as well as success, leaves out an
  ingest abandoned within 5 seconds and counts one abandoned later as
  bad: it had already failed.
- *Rejected:* counting abandoned requests as failures, which lets an
  operator's Ctrl-C burn the budget and counts a webhook timeout twice;
  counting them as successes, which hides them; and leaving them out of
  the latency histogram too, which would hide exactly the slowness that
  makes clients give up.

### Verdict cache and two API replicas (phase 5)

**The webhook keeps recent verdicts, and uses them only when the API
cannot answer.** Before this, an API that was down or restarting denied
every pod as "could not decide", even one whose images were judged a
second earlier. Now each webhook replica keeps the API's verdicts by digest
(`internal/admission/cache.go`) and uses them on one condition: the call
failed in a way that says nothing about the images. That means the API
could not be reached, did not finish answering, failed with a 5xx, or
answered 429. It is HTTP's "stale if error" (RFC 5861): while the API
answers, every pod is judged by the API exactly as before. The rules:

- **A verdict lives at most a minute from when the API gave it**
  (`DRAWBRIDGE_VERDICT_CACHE_TTL`, 1m by default and at most 1m; `0s`
  turns the cache off). Using a verdict does not renew it, so however long
  an outage lasts, no verdict outlives the minute after the API's last
  answer. The e2e test waits that minute and sees the pod denied.
- **The cache never overrules an answer.** A 403 because the webhook lost
  its role, or a 400, is the API's decision and is returned as an error,
  so the pod is denied.
- **All of a pod's images, or none.** If any image has no fresh verdict,
  the API's error stands and the pod is denied as "could not decide".
  A pod partly judged from the past and partly not judged at all would be
  harder to explain than a denial.
- **Denials are kept too.** During an outage a pod with a known bad image
  is denied with its real reasons instead of "could not decide". A
  cached denial cannot let anything in, so keeping denials costs nothing.
- **It says so everywhere.** The deployer gets a warning ("decided from
  verdicts up to N s old"). The API server's audit log gets
  `gate.drawbridge.dev/verdicts: cache` beside the decision, the webhook's
  log a `cached` count, and `drawbridge_webhook_admissions_from_cache_total`
  counts each such admission. The failed call is still counted in
  `drawbridge_webhook_verdict_requests_total{result="error"}`, because the
  cache wraps the instrumented client (`verdictSource`, tested). The
  availability objective therefore measures the API, and the cache cannot
  hide an outage from it.
- **Bounded.** At most 4,096 digests per replica. When the cache is
  full, new verdicts are not kept until old ones expire. A verdict keeps
  only the reasons a denial message could show.

**What it costs.** The risk is a stale allow. Suppose a waiver is revoked,
a CVE is added to KEV, or a new scan finds something, and the API then
goes down. A pod whose images were allowed in the minute before the
outage is still admitted until that minute is up. Whoever can make the API
fail can choose when that happens, but cannot stretch it past the minute,
and a revocation that must not wait has `0s`. The other cost is
evidence: a pod decided from the cache leaves no `admission.denied` event
in the API's hash-chained log, because the API never heard of it. The
Kubernetes audit log is the record for those admissions, with the
decision and the `verdicts: cache` mark, and it is not chained.

*Rejected:*
- **A cache used first, for a few seconds.** It would cut verdict calls,
  which helps admission latency (section 7, item 6), but every revocation
  and KEV listing would then take up to the TTL to apply even while the
  API is healthy. That trade is not worth it while one call per pod is
  cheap.
- **A cache in the API.** It cannot help when the API is the thing that
  is down.
- **A shared cache (Redis).** A new component in the decision path, and
  a new thing to fail and to secure.
- **Caching allows only.** It would turn known denials into "could not
  decide", which is worse for the deployer and equal for safety.
- **A longer TTL.** Every minute added is a minute a revoked waiver still
  admits during an outage.

**Two API replicas.** The API keeps nothing of its own: findings,
waivers, idempotency keys and the audit chain are all in Postgres (the
chain's advisory lock works across connections from any replica). So a
second replica needs only manifests: `replicas: 2`, a
PodDisruptionBudget of `minAvailable: 1`, a rollout that starts a new
pod before it stops an old one (`maxUnavailable: 0`), a spread over
nodes where there are several, and the webhook's `preStop` sleep of 5
seconds, so a terminating pod answers while it leaves the Service. The
e2e test evicts one API pod while admissions run, as `kubectl drain`
would. Every admission got its verdict from the API, none from the cache,
and the budget refused to evict the second pod until the first was
replaced. Per replica: request budgets and ingest slots, so two replicas
allow twice each (section "Limits"), and the metrics. A port-forward
reads one pod; a cluster Prometheus would need one address per pod, as
the webhook's metrics have, and a network-policy rule. That is not built.

**Postgres is still one instance, and now the single point of failure.**
When it is down, every verdict the cache cannot answer is a denial, and
uploads fail; CI's keyed uploads are retried. Measured on kind (e2e,
"replicas"): Postgres stopped cleanly and was ready again about
9 seconds later, and the first verdict answered 13 seconds after the
pod was deleted. The API reconnected by itself, with no restart. Its
data is on a node-local volume. A pod restart loses nothing committed,
but losing the node or its disk loses everything: there are no backups
and no replica, so the data a failure could lose is all of it, and
recovery means a new database and every report uploaded again. *Rejected
for now:* a replicated Postgres with automatic failover (CloudNativePG,
Patroni). It is an operator, CRDs, replication and fencing to explain,
and certificate sign-in would have to work for every member. In
production the answer is a managed Postgres with a standby and
point-in-time recovery, or CloudNativePG with a synchronous replica and
WAL archiving. Either way, the RTO and RPO become numbers someone
chose.

### Inventory of running digests (phase 5)

**The problem it closes.** Listings and the summary show an image's
findings only while its digest was scanned within the scan age. An image
that keeps running but is not rescanned dropped out of view while its pods
ran: the current-image blind spot (section 5, "The deploy gate"). Now
Drawbridge knows what runs. A reporter in the cluster,
`drawbridge-inventory`, lists the pods every 30 seconds and sends the
digests to `PUT /v1/inventory`. "Current" now means scanned within the
scan age *or* running in an inventory reported within the last 10 minutes.
`drawbridge inventory` lists what runs with its state (never scanned, not
scanned within the scan age, current), the ones to rescan first; the
summary counts them.

**The gate does not read it.** A verdict still needs a fresh scan of every
digest; the inventory only decides what the listings and the summary
show. So a reporter that lies, or stops, cannot admit or deny a pod. That
is what lets the reporter be a low-trust component with broad read
access.

**Lists, with the standard library.** The reporter calls the Kubernetes
REST API itself: `GET /api/v1/pods` with `limit` and `continue`, 250 pods
a page, leaving out pods that have finished (`status.phase!=Succeeded,status.phase!=Failed`).
It trusts only the cluster's CA (the `kube-root-ca.crt` ConfigMap), needs
TLS 1.3, follows no redirects (the token must not go anywhere else), and
reads its token from a projected volume of ten-minute tokens on every
request. Pages, pods, and bytes per page are bounded. *Rejected:* the
client-go library, which would add dozens of modules for one paged GET;
the cost is about 200 lines of our own, tested against a fake API server.
*Rejected:* a watch. It is cheaper at scale, but it needs resync and
reconnect logic, and a missed event leaves the inventory wrong until the
next full list anyway. A list every 30 seconds is simple, and its cost is
in section 7.

**Whole or nothing.** The pages of one listing come from one snapshot, and
an expired snapshot (410 Gone) fails the round. Any failure, whether a
page, a bound, or a bad namespace, means nothing is sent, so the API keeps
the last complete list until it goes stale. *Rejected:* sending what was
read. A partial list would drop the digests of pods that are still
running, the same reasoning as refusing partial scan reports.

**Snapshots keyed by identity.** Each report replaces the reporter's
previous one in one transaction: the report row first, whose lock
serializes two reports from one reporter, then the digests. The reporter
is the caller's SPIFFE ID, so another cluster's reporter, with its own ID,
keeps its own rows and cannot overwrite these. *Rejected:* deltas, which
drift after one lost message. *Rejected:* a cluster name in the request
body, which any caller with the role could set to another cluster's.

**Digests from the spec, not the runtime.** An image counts as running
when a pod that has not finished names it by digest in its spec (init,
regular and ephemeral containers). That is the reference the gate judged.
*Rejected:* `status.containerStatuses[].imageID`. On kind it often names
something else: for images loaded into the node it was
`docker.io/library/import-2027-01-01@sha256:…` or a bare config ID
(`sha256:…`), which no scan is keyed by. Tag-only references are counted
(`unpinned`) and not listed, since they name no digest; the gate refuses
them outside its exempt namespaces.

**Bounded, and checked twice.** At most 5,000 digests, 4 repositories and
8 namespaces each (with the true namespace count), and 10 MB per request.
The reporter refuses to send more, and the API refuses to store more, with
the same constants, checked by a contract test. The largest report
allowed is 8.6 MB, so it fits the body limit. A repository name must be
printable, have no `@`, and be at most 255 bytes. The reporter drops a
name that fails this and keeps the digest. Pod specs are untrusted input
just as scanner output is: only digests, repositories, namespaces and
counts leave the reporter, never environment values, and it logs counts
only.

**Audited when it changes.** An `inventory.changed` event records digests
added and removed (at most 20 named each way; the counts are always
complete), with the reporter as actor. A report that changes nothing
writes no event. *Rejected:* an event per report: 2,880 a day per cluster
saying "nothing changed".

**Stale is loud, not silent.** The API exports the time of the last
report it accepted, `drawbridge_inventory_reported_timestamp_seconds`.
`DrawbridgeInventoryStale` opens a ticket when no replica has had one for
10 minutes, or none ever has. After that, running images fall back to
"scanned within the scan age", which is where this started; the gate is
unaffected.

**Least privilege.** The reporter has its own service account, with no
automounted token; a ClusterRole that may list pods and do nothing else
(the end-to-end test checks it cannot get, watch or exec into pods, or
read secrets); a SPIFFE ID whose only role, `inventory`, may call only
`PUT /v1/inventory`, with a budget of 1 request a second; and a
NetworkPolicy to the API and to the Kubernetes API server and nowhere
else. Measured on kind: the policy sees the connection after the
`kubernetes` Service's address has been translated, so a rule for the
Service address alone let nothing through. `scripts/gate-up.sh` therefore
writes in the API server's own address and port from the Service's
EndpointSlice. Listing pods is still a lot of access: a pod list carries
full specs, including environment values. *Rejected:* a metadata-only
list (`PartialObjectMetadataList`), which leaves out the images.
*Rejected:* an agent on each node asking the container runtime, which
needs host access, a far larger privilege.

### Open: a missing would_deny event in one end-to-end run

Unexplained, and recorded so the next occurrence can be read. On
2026-12-31 one clean `make e2e-kind` run of this branch failed at "a pod
admitted in audit mode is recorded as would_deny": the API's audit log
had no `admission.would_deny` event at all (its kinds were 3
`waivers.file_synced`, 8 `admission.denied`, 5 `scan.ingested`, 2
`enrichment.applied`, 20 `authz.denied`), so it was not an event under
another subject or with the wrong `dry_run`. Earlier in that run the pod
had been admitted with the audit-mode warning. The cluster was deleted
before anything else was read.

**What is ruled out.** The verdict cache: switching modes replaces the
webhook pods, so the pod that decided `breakglass` started with an
empty cache, and in every run since it was decided with `cached: 0`.
The gate's request budget (500 a second, 1,000 burst) against a test
that sends a few a second. An API rollout or eviction in progress: the
only ones are in the failure and replicas sections, which run after the
break-glass step.

**What is left.** Either the webhook's verdict call failed, and audit
mode admitted the pod with a "could not decide" warning (the check then
looked only for the warning's prefix), or the API answered but its side
write failed: it waits at most 100 ms for the chain lock ("Audit log")
and sends the answer anyway, counting and logging the failure. The first
is the gate working as designed on a flaky call. The second is the
accepted gap in the chain, but it would still need a cause: nothing
else in the test writes to the log during that step.

**Attempts to reproduce.** Three full runs passed right after the
failure; then seven more in a row (79 minutes, each 79 of 79), with
every pod's logs saved every 5 s so that replaced pods kept theirs. None
of the seven had an ERROR line from any API pod, or a "could not decide"
other than the one the failure section causes on purpose.

**What the next occurrence will show.** The break-glass check now
requires the KEV reason, so a failed verdict call fails there, and
`fail()` prints the webhooks' "could not decide" lines. A new check
right after it looks for the event while the API and webhook pods that
decided the pod are still running. Before, the pods were replaced by the
time the audit-log section looked, taking their logs with them. If the
write failed, `fail()` prints the API's "audit write failed" line with
its error. The Kubernetes audit log, which outlives the pods, has the
admission's `gate.drawbridge.dev/` annotations either way.

**Seen while looking, not changed.** The API's readiness probe runs
`drawbridge-api healthcheck`, which calls `/healthz`: the process and its
SVID, not the database. A replica that lost its own database connection
(a database certificate that failed to reload, say) would stay in the
Service and answer verdicts with 500 while the other could answer. A
probe on `/readyz` would take it out, but would also take both out
together when the one Postgres is down, leaving the webhook connection
errors instead of 500s; either way the pod is decided as "could not
decide" or from the cache. It played no part here: no database event
comes before the break-glass step, and no API pod logged an error.

### Accepted risks

Findings the owner has reviewed and accepted rather than fixed. Each has
a reason and a point at which it is looked at again. An accepted finding
is recorded in the tool that raised it (so the tool's history shows who
accepted it and when) and here (so the reason survives the tool).

| Finding | Where | Accepted | Reason | Revisit |
|---|---|---|---|---|

None at present. The one accepted so far, SonarQube `go:S5332` ("Using
HTTP protocol is insecure", the plain-HTTP health check in
`cmd/drawbridge-api/main.go`), was accepted on 2026-12-29 because the
server had no TLS yet, with phase 4 as the point to revisit it. Phase 4
moved the health check to mutual TLS, and SonarQube Cloud's analysis of
main at the merge of pull request #5 (`32a44ee`, 2026-12-30) closed the
finding as fixed: it was fixed, not left accepted.

*Rejected:* suppressing it in code (`// NOSONAR`), for the same reason as
`.trivyignore` waivers: anyone who can open a pull request can suppress
their own finding. *Rejected:* rewriting the URL so the rule no longer
matches. That hides the finding without changing the risk.

### Integration tests against real Postgres

The upsert, resolution and locking logic is SQL. A mocked database would
test that the code calls the mock. The store tests therefore run against a
real Postgres and are skipped when none is configured. They run their
queries as `drawbridge_api`, the API's own role. The HTTP layer is
tested separately against a fake store, so those tests need no database.

## 6. Threat model

**What is worth protecting.** The findings database is a map of an
organization's weaknesses. In later phases Drawbridge also decides what may
deploy, so its integrity matters as much as its confidentiality.

**Trust boundaries.** (1) Network to API: since phase 4, only callers
with an SVID from the trust bundle get past the handshake, and only to the
routes their roles allow. (2) Scanner report content to the
parser: reports describe attacker-influenced things (package names, file
paths, image labels), so their content is untrusted even when the uploader
is authenticated. (3) API to database: since phase 5, verified TLS 1.3 both ways, and
the API's role holds rows only. (4) Prioritizer to external feeds. (5) CI: pull request
code, third-party actions and base images on one side; the registry,
signing identity and the gate's decision on the other. (6) The cluster:
whoever creates pods on one side; the kube-apiserver, the two admission
webhooks and the API behind them on the other. (7) Pod specs to the
inventory reporter: image references are whatever the pod's creator
wrote, so the reporter bounds and checks them as the parsers do reports.

| Threat | Mitigation so far | Gap, and where it closes |
|---|---|---|
| Unauthenticated access | Mutual TLS on every route, health checks included: TLS 1.3, a client certificate from the trust bundle, a SPIFFE ID in the trust domain; the API refuses to start with a token set | |
| Caller does more than its job | Deny by default: every route names the roles allowed, routes exist only in that table, and a test checks every route against every role; roles come from `policy/identities.json`, reviewed, refused at startup if malformed | Whoever can merge to that file can grant roles. |
| Credential theft in transit | No bearer secret is sent: TLS proves possession of a private key that never leaves the caller; CLI and webhook accept only https and check the server's SPIFFE ID as well as its name; no redirects followed | |
| Key theft at rest | SVIDs live an hour in the cluster (in-memory volumes), 15 minutes for the operator (mode-600 temporary files, deleted on exit), one run in CI; keys are never printed or logged | A stolen key works until its certificate expires. |
| Stale certificate kept alive by a long connection | The API re-checks the peer's chain on every request; session tickets are off; clients close idle connections on reload and retry a stale refusal once | |
| SPIRE server compromised, or exec into it | It is the root of every identity: whoever can exec into spire-server-0 can mint any SVID (gate-api.sh does exactly that for the operator). spire-mgmt is kept to cluster-admin, and its CA key never leaves the pod | cluster-admin can mint the webhook's identity. The e2e test does, to show that identity can only ask for verdicts. |
| A pod copies the webhook's labels to get its identity | SPIRE issues by service account, checked through the kubelet, not by label; the e2e test shows a pod with the label and another account gets "no identity issued" | Whoever can create pods as the webhook's service account gets its identity. A pod in drawbridge-system with the webhook's label also joins the webhook's Service: it cannot answer admissions (it has no serving key), but the calls sent to it fail, which denies pods in enforce mode and admits them unchecked in audit mode (`failurePolicy: Ignore`). The e2e test's own probes did this until they were deleted after use. Creating pods in drawbridge-system is already enough to mount the webhook's serving key, so RBAC on that namespace is the control. |
| Development or CI CA misused | `dev-pki.sh` deletes the CA key once it has signed; certificates live a day; each server trusts only its own trust domain, so CI's or development's identities mean nothing to the cluster | |
| Malicious report: resource exhaustion | Body size cap; streaming parsers; cap on findings per scan; field length limits; server timeouts; at most four ingests at once, each slot taken before the body is read; a budget per identity | A holder of `uploader` can keep the four slots busy for up to the read timeout; verdicts are unaffected. |
| Malicious report: injection | All SQL is parameterized; XML parser does not resolve external entities; strings forced to valid UTF-8 without NUL | Report text is returned as JSON. A future web UI must escape it. |
| Malicious report: false resolution | Partial exports refused; resolution scoped to the assets the scan names and the kinds of finding it covers; Trivy uploads must declare their scanners, and a report holding an undeclared kind is refused; Trivy reports that name only a relative path (`.`) are refused unless the uploader names the asset; coverage recorded per scan | Any identity with the uploader role can resolve any asset's findings by uploading a clean scan, or by over-declaring `?scanners=`; each scan records who did it, and the audit log keeps that record in its chain. |
| Secret leakage through the tool itself | Trivy's matched secret text is never decoded or stored; request bodies and headers are never logged | |
| Information leak in errors | Internal errors are logged with a request ID and returned as a generic message | |
| Log forging | Caller-supplied request IDs are accepted only if short and plain | |
| Poisoned threat feed | Feeds fetched over HTTPS only; size capped; strict parsing; values range-checked again by the API | A compromised feed could still raise or lower scores within valid ranges. Offline snapshots allow pinning. |
| Compromised database credentials | No password: the API signs in with its SVID (an hour in the cluster, renewed at half), checked by Postgres against SPIRE's bundle; the key lives in an in-memory volume; connections retire at a third of the certificate's lifetime; the API's role owns nothing | A stolen key and certificate sign in as the API until the certificate expires. |
| Tampering with history | A hash-chained audit log of scans, scores, waivers, denials, refused calls and inventory changes (section 5, "Audit log"; the rows on it further down) | Tamper-evident, not tamper-proof; findings and scans themselves are ordinary rows the API can change. |
| Image swapped between scan and publish | Built once as an OCI tarball; its manifest digest is recomputed and compared in every job; pushed with `--preserve-digests` and re-hashed from the registry before signing; signed by digest, never by tag | The sign job trusts the artifact store for availability, not integrity. |
| Unscanned or rejected image published | Nothing is pushed before the gate passes; sign needs gate; at deploy time, policy-controller admits only digests signed by ci.yml on main | A person with write access can still push to the registry by hand, but the cluster will not run it. |
| Malicious or hijacked GitHub Action | Every action pinned to a commit SHA; Dependabot updates with a 7-day cooldown; actionlint and zizmor | A pinned action can still be malicious at that SHA; review updates. |
| Compromised build dependency | Base images pinned by digest; `go mod verify`; Python test tools hash-pinned; no third-party Python in gate or sign | Build tools downloaded by actions (Trivy, cosign, the Sonar scanner) are trusted as the actions verify them. |
| Pull request code stealing secrets or tokens | `pull_request` trigger only; fork pull requests get no secrets and skip SonarQube; `permissions: {}` by default; checkouts keep no token; `id-token` and `packages` only in sign, only on main | Same-repository branches can read `SONAR_TOKEN`; an environment would narrow it. |
| Forged signature | Keyless cosign: short-lived certificate bound to this workflow on main, logged in Rekor; verified in the same job, and again at admission (identity, issuer, Rekor) | |
| Threat feed unreachable from CI | Bounded retries; then the gate fails closed (exit 2) and unscored findings count as violations | An outage blocks releases until it ends (see "Threat feeds down"). |
| CI cache poisoning | Trivy cache keyed by date; pull request caches cannot be restored on main; Go module cache off | |
| CI credential leak | Per-run CA and SVIDs made inside the job, CA key deleted after signing, keys in mode-600 files nothing prints, all gone with the runner | |
| Image moved under a tag after it was checked | Both webhooks refuse tags; scans, verdicts and signatures are all by digest; the tag-rewriting mutating webhook is removed | |
| Signature replayed onto another image | The attestation's in-toto subject must equal the admitted digest; tested end to end with an older release and a same-layers twin | |
| Unsigned or unscanned image deployed | Two admission webhooks with `failurePolicy: Fail`: signatures (policy-controller), digests and scan verdicts (Drawbridge); init and ephemeral containers included | Exempt namespaces (kube-system, cosign-system, drawbridge-system and the other system namespaces) are not checked: RBAC must keep workloads out of them. Static pods on a node bypass admission entirely. |
| Webhook switched off or edited | Only cluster-admin can patch or delete the webhook configurations, the ClusterImagePolicy or the label policy; every change is in the API server audit log with its reason annotation | cluster-admin can turn everything off. The audit log records it; nothing prevents it. |
| Namespace label turns off signature checks (`webhooks.knative.dev/exclude`) | A ValidatingAdmissionPolicy refuses the label; gate-up refuses to start if a namespace has it | cluster-admin can delete the policy. |
| A waiver created outside review | Ad-hoc waivers need `waiver-admin`, which nobody holds; file waivers need `waiver-loader` and record the loader and the commit; `drawbridge waivers` lists them, they expire within 90 days and cannot waive KEV, secrets or unscored findings | The commit is the loader's claim, not proof. |
| Forged clean scan | Uploads need the uploader role (the operator and CI's gate job); the webhook cannot upload; each scan records its uploader; a scan must cover vulnerabilities and secrets to vouch for an image | An uploader can still upload a clean scan for any digest and get it admitted (the e2e test does, with fixtures). Later: scans attested by CI, checked by the API. |
| Drawbridge unavailable | Fail closed ("could not decide"); two webhook replicas and two API replicas, each with a disruption budget; pods whose images were judged in the last minute are decided from the webhook's cache; running pods are unaffected; break-glass to audit mode | While the API or Postgres is down, no other new pod starts outside the exempt namespaces. Postgres is one instance. |
| Traffic between webhook and API read on the node network | Mutual TLS 1.3 | |
| A pod impersonates the webhook or API on the network | NetworkPolicies select pods by label; mutual TLS decides who the peer is | A pod labelled as the webhook gets through the NetworkPolicy, and then fails the handshake (the e2e test shows both). |
| Running pods not re-evaluated | Admission judges each pod once; audit-mode admissions are marked would-deny in the audit log | A pod admitted before its image gained a KEV finding keeps running. A periodic report of running pods against current verdicts would close it. |
| Admission during a mode switch | Webhook pods pause 5 s before stopping, so the API server never calls one that is gone; `gate-mode.sh` returns only when the old pods are deleted, so the printed mode is the mode served | Found while writing the demo: without both, a request right after a switch timed out, and in audit mode (failurePolicy Ignore) it was admitted with no warning and no would-deny record. |
| Running image drops out of view (the current-image blind spot) | The inventory reporter lists running digests every 30 seconds; a digest running in an inventory reported within 10 minutes stays in the default view whatever its scan age; `drawbridge inventory` lists running digests never or not recently scanned; a stale inventory opens a ticket | While the inventory is stale (reporter down, or over its bounds), running images fall back to "scanned within the scan age". Pods naming images by tag alone are counted, not listed. |
| The inventory reporter is compromised | It can only list pods and call `PUT /v1/inventory`; the gate never reads the inventory, so it cannot admit or deny a pod; its rows are keyed by its SPIFFE ID, so it cannot replace another reporter's; changes are audited with it as actor | It can read every pod spec, environment values included, and it can lie about what runs: hide a running digest from the listings, or keep a gone one in view. |
| A pod creator floods the inventory with digests | 5,000 digests per report at most, checked by the reporter and the API; past that the reporter sends nothing, the last complete report stands until it goes stale, and the stale alert fires | A cluster with more distinct digests than that has no inventory at all until the bound is raised. |
| A pod copies the reporter's label to pass its NetworkPolicy | The label buys a path to the Kubernetes API, not access: without the reporter's service account token it is whatever its own account may do, and without its SVID the Drawbridge API refuses it at the handshake (the same test as the webhook's label) | |
| Metrics read by anyone on the network | `GET /metrics` needs the `metrics` role, held only by the scraper; the webhook's metrics port speaks mutual TLS with an allowlist, and network policies open it only to Prometheus in `monitoring` | Metrics show traffic and denial rates, not findings, images or callers. |
| Series explosion through metrics labels | Label values come from code (route patterns, status codes, fixed words), never from requests; at most 500 series per metric, the rest under `overflow` | |
| Impostor feeds the scraper false metrics | Prometheus checks the server's chain against the SPIRE bundle and its DNS name | It cannot check a SPIFFE ID, so a workload SPIRE registers with the API's or the webhook's DNS name can pose as either to the scraper and hide an alert. Registrations need cluster-admin. |
| Test-only certificate code ships in a binary | `mtlstest` is not a `_test.go` file, so Go would let a binary import it; `TestOnlyTestsImportThisPackage` fails the test job if any non-test Go file, under any build tag, imports it | A copy of its code, rather than an import, would not be caught; review is the control for that. |
| A large pod's verdict too big for the webhook | Each image verdict lists at most 10 violations and 10 waived findings and counts the rest; a test builds the largest request the API accepts and checks the answer fits the webhook's 4 MiB read | Found by the load test: a pod of 64 images with 300 findings each got an answer of 4.0 to 4.7 MB, depending on its findings, at or past the 4 MiB the webhook reads; past it, the webhook denies the pod as "could not decide", without its reasons. |
| Another workload signs in to Postgres as the API | Postgres maps only the certificate's CN, which SPIRE takes from the registration's DNS name; registrations need cluster-admin; the database's NetworkPolicy admits only the API's and the migrations Job's labels | The e2e test shows the gap: an SVID for another ID with the API's DNS name gets `drawbridge_api`. Closes if Postgres matches URI SANs, or behind a proxy that checks SPIFFE IDs. |
| The API changes or drops the schema | `drawbridge_api` holds row privileges only and cannot write `schema_migrations`; tested by running every store test as that role, and in the e2e test | Row privileges still let a compromised API delete rows. The audit log (next) records changes; it cannot prevent them. |
| Schema owner's identity misused | Only the migrations Job's SVID maps to `drawbridge`; SPIRE issues it only to pods running as the `drawbridge-migrate` service account | Whoever can create pods as that account in `drawbridge-system`, or mint SVIDs, owns the schema. |
| Superuser reached through the pod | Socket only, by peer; no network line in `pg_hba.conf`; the initdb password is random, in memory, never stored | Anyone allowed to exec into `drawbridge-db-0` is superuser (the e2e test is, to look inside). |
| spiffe-helper in the database pod sees Postgres | The pod shares one process namespace so the helper can send SIGHUP; both run as uid 999; the helper image is pinned by digest | A compromised helper could signal Postgres or read its files through `/proc`. It already holds the database's private key. |
| Downgrade to plain or unverified database traffic | Postgres: `hostnossl ... reject`, TLS 1.3 minimum. API: refuses a URL beyond loopback without `verify-full`, a client certificate and no password, and asks for TLS 1.3 | A password on loopback (CI's throwaway service containers) is still accepted. |
| Pooled database connection outlives its certificate | The pool retires connections at a third of the certificate's lifetime; the e2e test checks every open connection's serial after four minutes of rotation | |
| Audit log rewritten by whoever can write its table: the schema owner, the superuser, anyone with the disk or a backup | Hash chain recomputed by an independent verifier; the API's role may only insert an event's own fields and read; triggers refuse update, delete and truncate even to the owner; an anchor kept outside the cluster makes a rewrite up to it fail | Tamper-evident, not tamper-proof: a consistent rewrite of events after the last anchor passes (the e2e test shows it). |
| A compromised API omits events, or writes false ones | The database, not the API, chains every event, and the API's role cannot change one once written, so what was recorded before the compromise stays as it was | The API writes the actor, so a compromised API can record anything under any name from then on; and the chain never proves completeness: an event never written leaves no gap. |
| Audit write lost beside a deploy denial (lock or database trouble) | The answer is sent anyway; the loss is logged with the request ID and counted; any loss opens a ticket, ten in ten minutes page; the Kubernetes audit log still has the admission and its decision | That record has no violations and is not chained. |
| A caller floods the log with refused requests | Only verified identities are recorded, by route pattern, never the path; each event is a few hundred bytes; the budget is checked before the role check, and identities not in the file share one small bucket (the e2e test floods it) | Up to that bucket's 5 a second, per replica, are still recorded. |
| A caller with a valid identity floods the API | A token bucket per identity, sized by role; 429 with `Retry-After`; health probes exempt so readiness cannot be starved | Per replica. The gate's budget is above the API's measured capacity on purpose, so a stolen webhook identity can still overload verdicts; nothing sheds verdict load yet. |
| An attacker makes the API fail so the webhook decides from old verdicts | The cache answers only when the API could not answer, never instead of asking; a verdict lives a minute from the API's answer and is not renewed by use; a pod with any image not cached is denied; a refusal (403, 400) is never overruled; every such admission is marked to the deployer, in the API server's audit log and in a counter | For up to that minute an allow given before a revocation, KEV listing or new scan still admits. `DRAWBRIDGE_VERDICT_CACHE_TTL=0s` closes it at the cost of denying everything in an outage. |
| A pod creator fills the webhook's cache with distinct digests | At most 4,096 entries per replica; a full cache keeps no new verdicts until old ones expire; reasons are bounded per verdict | During an outage, pods whose verdicts were not kept are denied as without a cache. |
| Admissions decided from the cache are missing from the API's audit chain | The API server's audit log records each one with its decision and `verdicts: cache` | That record is not chained. |
| Postgres lost with its node or disk | None yet: one instance on a node-local volume, no backups | Everything is lost. Production needs a managed or replicated Postgres with point-in-time recovery (section 5, "Verdict cache and two API replicas"). |
| A temporary table named `audit_events` feeds the chain a fake last event | The chain's functions run with `search_path = pg_catalog` and name `public.audit_events`; a test creates the shadow table | |
| Database password in a log | `store.Open` parses the URL itself and returns a fixed message when it does not parse; the parser's error, which quotes the URL, is dropped | Before, the same error came back from the first connection and was logged. |

## 7. What breaks first at scale

1. **Ingest round trips.** Measured (docs/LOADTEST.md): two statements
   per finding made a 10,000-finding scan take 9.3 s, missing the ingest
   objective every time, and a 50,000-finding scan 38 s. Fixed in phase 5
   with one statement per 1,000 findings: 0.48 s and 2.04 s.
2. **Long transactions holding asset locks.** Followed from the first and
   went with it: about 2 s instead of about 40 for 50,000 findings.
3. **Listing.** At 200,000 findings the default listing takes 158 ms at
   p50 (238 ms before JIT was turned off), the unfiltered one 80 ms, and
   a page at offset 40,000 261 ms. Its total (`count(*)` with the
   current-image filter) still tests every open finding. Fix: count
   current findings by joining the current image assets (which
   `findings_asset_idx` serves), or drop the exact total for "more
   pages: yes/no"; then keyset pagination and a join for sources.
4. **Enrichment.** Every open finding is re-scored each run. Fix: score
   per distinct CVE, then update findings in bulk.
5. **A single Postgres.** The API runs two replicas and could run more;
   the database is one instance, and it is now what takes the gate down:
   a restart cost about 13 seconds of verdicts on kind, and losing its
   node would lose everything (section 5, "Verdict cache and two API
   replicas"). Fix: a standby with failover and point-in-time recovery
   first, then read replicas for listings, then findings partitioned by
   asset.
6. **Admission latency.** Every new pod costs one verdict call (one per
   pod, not per image) and a signature check of 1.5 to 2 seconds per
   image, uncached as far as we could see. A rollout of hundreds of pods
   feels it first. The verdict cache built in phase 5 does not help here:
   it answers only when the API cannot. Fix: let it answer first for a
   few seconds too, at the cost of revocations taking that long to apply,
   and cache signature results per digest in front of policy-controller.

7. **Verdicts for large pods.** One replica answered 40 to 50 verdicts a
   second for pods of 64 images with 300 findings each on the test
   machine, limited by moving 19,200 rows (about 3 MB) per request from
   the database; past that, almost every request times out instead of
   the excess being refused. Still open: the per-identity limits leave
   the gate's budget above this on purpose (section 5, "Limits"), and the
   verdict cache answers only when the API fails. Two options, not built:

   - **Refuse excess verdict work quickly.** A limit on verdicts in
     flight per replica, like the ingest slots, answering 503 at once
     when it is full, so past capacity the gate sheds load instead of
     timing out. It is cheap to build, and it keeps the requests that
     are let in fast. What it costs: it adds no capacity. Every refused
     request is still a pod denied as "could not decide" (or decided
     from the cache), now in milliseconds rather than after 3 seconds,
     and each one counts against the availability objective. The limit
     must be sized per replica from the load test and re-measured
     whenever the query changes. Too low, and it denies pods the API
     could have judged.
   - **Move fewer rows.** Have the evidence query return only the
     findings that could break policy (risk above the limit or unscored,
     KEV, secrets, and the waivers that might cover them), plus counts
     per digest, and keep the decision itself in `internal/policy`.
     This raises capacity instead of shedding it: most of the 19,200
     rows per request are findings no rule would act on. What it costs:
     the SQL filter restates part of the policy, and if the two drift, a
     finding the filter drops but the policy would deny on is a wrongful
     allow. So the filter must stay a superset of what the policy reads,
     a test against real Postgres must check that the policy decides the
     same on the filtered rows as on all of them, and every policy change
     must update both. Verdict answers would also list fewer findings,
     with counts for the rest.

   The first protects the API, the second makes the work smaller; they
   can be combined, the second first.

8. **The inventory's pod list.** Every 30 seconds the reporter lists
   every pod with its full spec, 250 to a page. At 50,000 pods that is
   200 requests and hundreds of megabytes every round for the API server,
   most of it fields the reporter throws away, and the round is refused
   past 50,000 pods or 5,000 digests. Fix: a watch with a periodic full
   list, or a longer interval (up to 5 minutes is allowed), and one
   reporter per cluster sending to the API rather than more often.

Items 1 to 3 and 7 are measured (docs/LOADTEST.md, with the machine and
method); the others are still predictions.
