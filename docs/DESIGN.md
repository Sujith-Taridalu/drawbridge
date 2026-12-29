# Drawbridge design

This document explains what Drawbridge is for, how phase 1 works, and why it
is built the way it is. Each decision lists the alternative that was not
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
scanner report ──> CLI ──HTTP──> API ──SQL──> Postgres
                                  ^
EPSS + KEV feeds ──> prioritizer ─┘
```

| Component | Language | Responsibility |
|---|---|---|
| `drawbridge-api` | Go | Parse, validate, store, serve. The only database client. |
| `drawbridge` CLI | Python | Upload reports, list findings, run the prioritizer. |
| Prioritizer | Python | Join findings with EPSS and KEV, compute score and deadline. |
| Postgres | | All state. |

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
6. **Upsert each finding** and record a sighting for this scanner.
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
Postgres driver). The Python tooling has none at runtime. For a security
tool that holds credentials and parses hostile input, every dependency is
attack surface and patching work.

*Cost:* `pgx` is the more capable driver (binary protocol, `COPY`, richer
type support) and would be the choice once bulk loading matters.

### Pagination: limit and offset

Simple, and fine at this size. It degrades on deep pages (Postgres still
walks the skipped rows) and can skip or repeat rows if the data changes
between requests. Keyset pagination fixes both and is the planned change
if listings grow large.

### Integration tests against real Postgres

The upsert, resolution and locking logic is SQL. A mocked database would
test that the code calls the mock. The store tests therefore run against a
real Postgres and are skipped when none is configured. The HTTP layer is
tested separately against a fake store, so those tests need no database.

## 6. Threat model

**What is worth protecting.** The findings database is a map of an
organization's weaknesses. In later phases Drawbridge also decides what may
deploy, so its integrity matters as much as its confidentiality.

**Trust boundaries.** (1) Network to API. (2) Scanner report content to the
parser: reports describe attacker-influenced things (package names, file
paths, image labels), so their content is untrusted even when the uploader
is authenticated. (3) API to database. (4) Prioritizer to external feeds.

| Threat | Mitigation in phase 1 | Gap, and where it closes |
|---|---|---|
| Unauthenticated access | Bearer token on every `/v1` route; server refuses to start with a weak token; constant-time comparison | One shared secret gives no caller identity and no least privilege. Phase 4: mTLS with SPIFFE identities. |
| Token theft in transit | Server binds to loopback by default; CLI refuses to send the token over plain HTTP to a remote host and refuses redirects | No TLS on the server yet. Phase 4. |
| Token theft at rest | Token comes from the environment, never a flag (process lists, shell history); never logged | Still a long-lived secret. Phase 4 removes it. |
| Malicious report: resource exhaustion | Body size cap; streaming parsers; cap on findings per scan; field length limits; server timeouts | No per-client rate limit. Phase 5. |
| Malicious report: injection | All SQL is parameterized; XML parser does not resolve external entities; strings forced to valid UTF-8 without NUL | Report text is returned as JSON. A future web UI must escape it. |
| Malicious report: false resolution | Partial exports refused; resolution scoped to the assets the scan names and the kinds of finding it covers; Trivy uploads must declare their scanners, and a report holding an undeclared kind is refused; Trivy reports that name only a relative path (`.`) are refused unless the uploader names the asset; coverage recorded per scan | Any authenticated uploader can resolve any asset's findings by uploading a clean scan, or by over-declaring `?scanners=`. Phase 4: per-identity authorization. Phase 5: audit log. |
| Secret leakage through the tool itself | Trivy's matched secret text is never decoded or stored; request bodies and headers are never logged | |
| Information leak in errors | Internal errors are logged with a request ID and returned as a generic message | |
| Log forging | Caller-supplied request IDs are accepted only if short and plain | |
| Poisoned threat feed | Feeds fetched over HTTPS only; size capped; strict parsing; values range-checked again by the API | A compromised feed could still raise or lower scores within valid ranges. Offline snapshots allow pinning. |
| Compromised database credentials | Pool is bounded | Static password in an environment variable. Phase 5: short-lived credentials from a broker. |
| Tampering with history | None | Phase 5: hash-chained audit log. |

## 7. What breaks first at scale

1. **Ingest round trips.** Each finding costs two statements. A 50,000
   finding Nessus scan is 100,000 round trips inside one transaction. Fix:
   batch with `unnest()` arrays or `COPY` into a staging table.
2. **Long transactions holding asset locks.** Follows from the first; the
   same fix applies.
3. **Listing.** Offset pagination and a correlated subquery for sources.
   Fix: keyset pagination and a join.
4. **Enrichment.** Every open finding is re-scored each run. Fix: score
   per distinct CVE, then update findings in bulk.
5. **A single Postgres.** The API is stateless and scales horizontally;
   the database does not. Fix: read replicas for listings, then partition
   findings by asset.

Phase 5 adds metrics and a load test so these become measurements rather
than predictions.
