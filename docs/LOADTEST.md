# Load test

What one API replica does with a realistic amount of data, where it broke,
and what changed. The figures below are from two runs on 30 December 2026
with the harness as committed: **before** is `main` at 6da3ea6 (phase 5
metrics merged), **after** is the branch that adds this document, with the
three fixes below. The raw results are in [loadtest/](loadtest/)
(`2026-12-30-before.json`, `2026-12-30-after.json`), so these numbers
can be cited without rerunning. A later pair of runs measures TLS to the
database ("Database TLS and certificate sign-in" below). `make loadtest` reruns it (about 10
minutes); the data it uploads is the same every time.

## The machine

| | |
|---|---|
| Computer | Mac14,15, Apple M2, 8 cores, 16 GB, macOS 26.5.2 |
| API | built with go1.27.5 darwin/arm64, run natively, pool of 20 connections |
| Database | PostgreSQL 16.16 (Debian 16.16-1.pgdg13+1) in Docker 29.9.1 (linux/arm64) (Docker Desktop VM: 8 CPUs, 7.7 GiB), default settings, reached through Docker Desktop's port forward on 127.0.0.1:5432 |
| Load generator | vegeta 12.13.0, on the same machine |

Everything shares one laptop: the client competes with the server for
CPU, and the database sits behind a virtual machine's network. Treat the
figures as relative (before against after, small against large) more
than as absolute capacity. A production database on its own host would
do better on the database side.

## Method

`scripts/loadtest/run.sh` drops and recreates the `drawbridge_load`
database, builds the API, runs its migrations and starts it over mutual
TLS with the development identities (since phase 5 it signs in to the
database with them too, over TLS 1.3), then runs `scripts/loadtest/loadtest.py`, which
talks to the API only, like any other client, and writes to
`.loadtest/`:

1. **Seed**: 64 images with 300 vulnerabilities each (19,200 findings).
2. **Ingest 10k**: three new images of 10,000 findings, then the first of
   them again, unchanged, three times (every finding already known). About
   50,000 findings in all.
3. **At 49,200 findings**: four listings, then verdicts.
4. **Ingest 50k**: three new images of 50,000 findings, then the first one
   again.
5. **At 199,200 findings**: the same listings and verdicts.

Uploads go through the CLI (`drawbridge upload`, Trivy format, with a
digest and an idempotency key) and are timed end to end, parsing included.
Listings run at 5 requests a second for 15 s each. Verdicts run for 20 s at
each of 50, 100, 200 and 400 requests a second, open loop (vegeta keeps
the rate whether or not answers come back), with a 10 s client timeout.
Two request shapes: **one digest** (a typical pod) and **64 digests** (the
most `POST /v1/verdicts` accepts, 64 images of 300 findings, 19,200
findings to judge per request). 32 request bodies take turns, so requests
ask about different images.

The findings are synthetic: distinct CVE IDs, severities 40% low, 35%
medium, 20% high and 5% critical, and a CVSS score each, all derived from
SHA-256 of the image and the finding's number, so every run uploads the
same data. Nothing is enriched, so every finding is unscored and therefore
a violation. That is the verdict's worst case: every finding is reported.

## Results

### Ingest (seconds, end to end through the CLI)

| Phase | Findings | Runs | Before: median (range) | After: median (range) | Faster |
|---|---|---|---|---|---|
| seed | 300 | 64 | 0.35 (0.28 to 0.36) | 0.11 (0.10 to 0.12) | 3x |
| 10k new | 10,000 | 3 | 9.26 (8.90 to 9.34) | 0.48 (0.47 to 0.48) | 19x |
| 10k again, unchanged | 10,000 | 3 | 9.45 (9.38 to 9.51) | 0.54 (0.53 to 0.57) | 17x |
| 50k new | 50,000 | 3 | 38.07 (34.08 to 43.97) | 2.04 (2.00 to 2.81) | 19x |
| 50k again, unchanged | 50,000 | 1 | 45.88 (45.88 to 45.88) | 2.24 (2.24 to 2.24) | 21x |

The ingest objective is 99% of ingests of at most 10,000 findings within
5 s. **Before, every 10,000-finding ingest missed it** (9.3 s); after,
they take half a second.

### Listings (milliseconds, p50 / p99)

| At | Listing | Before | After |
|---|---|---|---|
| 49,200 findings | default (current images only) | 73.3 / 98 | 67.7 / 88 |
| 49,200 findings | every image (stale=include) | 46.9 / 57.9 | 47.8 / 61.1 |
| 49,200 findings | critical only | 55.5 / 65.1 | 43.1 / 53.6 |
| 49,200 findings | page at offset 40,000 | 110.3 / 143.5 | 102.3 / 135.7 |
| 199,200 findings | default (current images only) | 238.3 / 448.3 | 158.2 / 227 |
| 199,200 findings | every image (stale=include) | 83.1 / 113.7 | 79.8 / 104.4 |
| 199,200 findings | critical only | 152.7 / 192.8 | 79.3 / 106.5 |
| 199,200 findings | page at offset 40,000 | 271.6 / 357.5 | 260.6 / 331.5 |

### Verdicts, one digest (milliseconds, p50 / p99, and success rate)

| At | Requests/s | Before | Success | After | Success |
|---|---|---|---|---|---|
| 49,200 findings | 50 | 7.4 / 9.9 | 100% | 6.1 / 8.8 | 100% |
| 49,200 findings | 100 | 6 / 8.6 | 100% | 5.2 / 7.8 | 100% |
| 49,200 findings | 200 | 4.3 / 6.6 | 100% | 4.1 / 7 | 100% |
| 49,200 findings | 400 | 3.8 / 7.3 | 100% | 3.3 / 6.5 | 100% |
| 199,200 findings | 50 | 7.4 / 10.4 | 100% | 6 / 9.7 | 100% |
| 199,200 findings | 100 | 5.9 / 9.3 | 100% | 5 / 8.6 | 100% |
| 199,200 findings | 200 | 4.4 / 6.3 | 100% | 3.9 / 7 | 100% |
| 199,200 findings | 400 | 3.9 / 7.1 | 100% | 3.3 / 6.6 | 100% |

### Verdicts, 64 digests (milliseconds, p50 / p99, and success rate)

| At | Requests/s | Before | Success | After | Success |
|---|---|---|---|---|---|
| 49,200 findings | 50 | 5610 / 10001.8 | 84.3% | 1569.8 / 5790.7 | 100% |
| 49,200 findings | 100 | 10000.2 / 10003.6 | 31.4% | 10000.1 / 10002 | 39.0% |
| 49,200 findings | 200 | 10000.3 / 10005.2 | 9.6% | 10000.2 / 10001.5 | 11.5% |
| 49,200 findings | 400 | 0.8 / 10002.3 | 4.6% | 1.1 / 10000.8 | 3.9% |
| 199,200 findings | 50 | 4912.6 / 10002.3 | 86.8% | 1611.5 / 5706.9 | 100% |
| 199,200 findings | 100 | 10000.2 / 10003 | 31.1% | 10000.1 / 10001.9 | 41.1% |
| 199,200 findings | 200 | 10000.3 / 10004.5 | 9.4% | 10000.2 / 10001.5 | 11.9% |
| 199,200 findings | 400 | 10000.3 / 10005.1 | 3.0% | 10000.2 / 10001.9 | 2.9% |

Past capacity, some requests never connected: vegeta reports them as
refused connections (it names the first address it tried, `[::1]`, where
the API does not listen; it listens on 127.0.0.1) and they never reached
the API. That is why the 400/s step at 49,200 findings has a p50 of about
1 ms: most of its requests failed at once.

## What the load test found, and what changed

**1. Ingest made two round trips per finding.** `IngestScan` ran a
prepared upsert and a prepared sighting insert for every finding: 100,000
statements for a 50,000-finding scan, all inside the transaction that
holds the asset's lock. Now each statement carries 1,000 findings as one
JSON parameter, unpacked by `jsonb_to_recordset`, and records the
sightings from the upsert's `RETURNING` in the same statement. About 19
times faster, so the transaction holding the asset's lock lasts about 2 s
instead of about 40 (the API's ingest histogram says the same: 161.5 s
before and 8.6 s after for the four ingests over 10,000 findings).

**2. A verdict for a large pod had no size bound.** The API listed every
violation of every image. In this run 64 images of 300 findings made a
3.98 MB answer, 95% of the 4 MiB the webhook reads; an earlier
exploratory run with differently generated findings (same counts) made
4.7 MB. Past the limit the webhook cannot parse the answer and denies the
pod as "could not decide", without its reasons. Each image's verdict now
lists at most 10 violations and 10 waived findings and counts all of them
(`violation_count`, `waived_count`); the decision and the reasons
(already capped at 20) are unchanged. The answer in this test fell to
217 KB. A test builds the largest request the API accepts (64 images)
with 200 findings each and every field at its longest, and checks the
answer fits: 2.6 MB, whatever the number of findings. Without the cap the
same answer is 17 MB. Smaller answers also let 64-digest verdicts at 50 a
second go from 84% and 87% success to 100%.

**3. Postgres compiled the default listing's count on every request.** The
count behind the default listing (current images only) has an estimated
cost past `jit_above_cost`, so Postgres compiled it to machine code each
time: 150 ms of 280 at 200,000 findings went to compiling (EXPLAIN
ANALYZE on an earlier run's database of the same shape). The API now
turns JIT off in its own sessions (a startup parameter, `jit=off`, on
every connection the pool opens). The count fell from 149 to 64 ms; at
199,200 findings the default listing went from 238 / 448 ms (p50 / p99)
to 158 / 227 ms, and the critical-only listing's p50 from 153 to 79 ms.

## What it found and did not change

**64-digest verdicts top out at 40 to 50 a second here.** Where the time
goes, measured outside the harness on an earlier run's database of the
same shape (199,200 findings): the findings query takes 12 ms inside the
container and 31 to 45 ms from the host, through Docker Desktop's port
forward; eight in parallel from the host take twice as long as from
inside the container. Judging the findings takes 2.7 ms (a Go benchmark
of 64 images × 300 findings). So the ceiling is moving 19,200 rows (about
3 MB) per request from the database, and on this machine the port
forward is the narrow part. At 40 a second (a spot check) p50 was 330 ms;
at 50 a second requests queue for the 20 connections. Typical pods are
nowhere near this: one-digest verdicts ran at 400 a second with p99 under
10 ms at every size, and every one succeeded.

**Overload collapses throughput instead of shedding it.** Past capacity,
every request waits its turn until the client gives up, so almost none
succeed: about 3% at 400 a second, not "as many as fit". The rate and
concurrency limits (next in phase 5) refuse excess work early with 429 or
503, so the requests that are accepted finish, and the verdict cache
answers repeated digests without the database.

**A request the client abandoned is logged and counted as a 500.** When
vegeta gave up after 10 s, the handler's database call failed with
`context canceled` and the API logged an internal error and counted a
500: 20,723 times in the after run. That inflates the 5xx count on the
API's metrics and fills the error log during exactly the overload one
would want to read it in. It belongs with the limits change, which
decides how the API answers work it refuses or that is abandoned.

**Deep pages and the current-image filter still cost.** A page at offset
40,000 takes 261 ms at 199,200 findings, since Postgres walks the skipped
rows (keyset pagination is the fix, DESIGN.md "Pagination"). The default
listing is still twice the unfiltered one (158 against 80 ms), because
its count checks every open finding against the current image scans.

## Database TLS and certificate sign-in (phase 5)

Phase 5 put the API's database traffic on TLS 1.3 with certificate
sign-in (DESIGN.md, "Database credentials"). To see what that costs, the
same harness ran twice on the same machine on the same evening, one run
straight after the other: `main` before the change (plain TCP, a
password) and the branch (TLS 1.3, the API's certificate, the
`drawbridge_api` role). Raw results: `loadtest/2026-12-30-db-plain.json`
and `loadtest/2026-12-30-db-tls.json`.

| Measure | Plain | TLS |
|---|---|---|
| 10k new findings, median s | 0.64 | 0.49 |
| 50k new findings, median s | 2.71 | 2.15 |
| Default listing at 199,200, p50 / p99 ms | 160.9 / 241.4 | 159.5 / 891.8 |
| Every image at 199,200, p50 / p99 ms | 79.9 / 103.5 | 82.4 / 110.3 |
| Page at offset 40,000 at 199,200, p50 / p99 ms | 259.2 / 324.2 | 262.5 / 355.6 |
| One digest at 400/s at 199,200, p50 / p99 ms | 3.3 / 7.0 | 3.3 / 7.1 |
| 64 digests at 50/s at 49,200, p50 / p99 ms, success | 2623.8 / 9603.8, 99.20% | 1874.2 / 6935.5, 100.00% |
| 64 digests at 50/s at 199,200, p50 / p99 ms, success | 2737.4 / 9150.7, 99.40% | 3245.7 / 10000.3, 98.40% |
| 64 digests at 100/s at 49,200, success | 36.60% | 35.20% |

**No cost this harness can see.** Every difference is within what two
runs of the same code differ by: the 64-digest step at 50 a second came
out faster with TLS at one size and slower at the other, and ingest was
faster. The one large number, the default listing's p99 of 892 ms with
TLS, is a single request (its maximum was 893 ms and its p50 matched);
the 75 requests of that step give p99 from the slowest one or two. TLS
1.3's handshake happens once per pooled connection, and the pool retires
a connection only every 30 minutes here (the development certificates
live a day), so the handshake is not in the measured requests. In the
cluster, with two-minute certificates in the e2e test, the pool opens a
new connection every 40 s; that is a handshake per connection per 40 s,
not per request.

**What the figures do not say.** Both databases are reached through
Docker Desktop's port forward, which already dominates the 64-digest
step. On a real database host with its own network, encryption is a
larger share of the cost of moving 3 MB, though AES-GCM on current CPUs
runs at gigabytes a second.

## Audit log (phase 5)

Every append to the audit log takes one advisory lock, so where a
transaction takes it decides who waits. Before building it, a spike
measured that on this machine: a spike API and the laptop's Postgres,
denied-verdict requests at 50 a second, each writing an
`admission.denied` event, while a 50,000-finding ingest ran. Lock wait
is how long a write waited for the chain lock. These are the spike's
figures, from the same trigger and lock as the branch, not a run of
`make loadtest`. The raw results were not kept.

| Audit insert in IngestScan | Ingest | Verdict p50 / p99 during the ingest | Longest lock wait | Lost events |
|---|---|---|---|---|
| Last, just before `COMMIT` (what was built) | 29.6 s | 3.4 / 7.8 ms (5.9 / 8.7 ms with no ingest) | under 0.1 ms (7.3 ms over the whole run) | 0 |
| First, for contrast | 42.6 s | 10 s / 10 s: 1,624 of 2,131 requests timed out | 4.4 s | 494 |
| First, with a 100 ms `lock_timeout` on the verdict's write | 41.1 s | 104 / 106 ms, all answered | 91 ms | 2,031 |

With the event last, the ingest held the lock for 1.4 ms, its `COMMIT`.
Throughput, separately: 1,059 audited verdicts a second with eight
concurrent clients, p99 11.4 ms, every request answered. A Python
recomputation of all 15,872 hashes from that run found the chain intact,
and changing one row's `details` was reported at that row.

**What changed because of it.** The event is the last statement of every
transaction that changes state, through `commitWithAudit`, which inserts
and commits together; and a verdict's event has its own transaction and a
100 ms lock timeout, so the third row's 104 ms is the worst a verdict can
wait even when a writer misbehaves. The spike ran before the load test's
fixes, on the ingest that wrote one finding per statement, which is why
50,000 findings took 29.6 s there and about 2 s in the tables above; it
measured the lock, not the ingest.

**What `make loadtest` does not measure.** Its verdict requests come from
the development operator, not the gate, so they carry no admission and
write no event. Each ingest writes one event, a few hundred bytes. The
development PKI has no gate identity; adding one only for the load test
would put a second identity with the gate's role into
`policy/identities.json`.

## Limits and abandoned requests (phase 5)

Phase 5 added a request budget per identity, ingest slots, and a separate
count for requests the client abandons (DESIGN.md, "Limits"). The same
harness ran on `main` (before) and on the branch (after), one straight
after the other, on the same machine and database. One change to the
harness: on the branch, verdicts are sent as a load-test identity with
the `gate` role, because the operator is a reader and a reader's budget
is 20 a second. Raw results: `loadtest/2026-12-31-limits-before.json`
and `loadtest/2026-12-31-limits-after.json`.

| Measure | Before | After |
|---|---|---|
| 10k new findings, median s | 0.49 | 0.49 |
| 50k new findings, median s | 2.41 | 2.06 |
| Default listing at 199,200, p50 / p99 ms | 159.1 / 231.0 | 159.3 / 221.0 |
| Page at offset 40,000 at 199,200, p50 / p99 ms | 260.8 / 404.6 | 268.2 / 337.9 |
| One digest at 400/s at 199,200, p50 / p99 ms | 3.3 / 21.6 | 3.3 / 6.8 |
| 64 digests at 50/s at 199,200, p50 / p99 ms, success | 2046.7 / 6973.1, 100.00% | 2269.9 / 7605.2, 100.00% |
| 64 digests at 100/s at 199,200, success | 36.95% | 38.20% |
| 64 digests at 400/s at 199,200, success | 2.41% | 2.54% |
| Answers of 429 | none | none |
| Requests the API logged as 500 (`ERROR`) | 24,677 | 0 |
| Requests logged as 499 (abandoned, `INFO`) | 0 | 25,192 |

**The limits cost nothing this harness can see.** A token is taken under
one mutex per request; every difference above is within what two runs of
the same code differ by (the before run's 21.6 ms p99 at 400 a second is
a few slow requests out of 8,000). No request was refused for budget: the
gate's budget is 500 a second, above the 400 the harness sends.

**What the abandoned-request change found.** Every 64-digest verdict that
vegeta gave up on at its 10 s timeout had been logged by the API as an
internal error, `list waivers: context canceled`, and counted as a 500:
24,677 of them in one run, burying any real error in the log. On the
branch the same requests are 499s at info, counted in
`drawbridge_http_abandoned_total`, and still timed in the latency
histogram: all 25,192 are `POST /v1/verdicts`, each between 9.9 and
10.1 s, so every one counts as slow against the latency objective. The run also showed five
`write response: broken pipe` errors: clients that left while a 200
was being written. That was fixed after the run (an answer is encoded
before it is written, and a failed write is logged at info); the fix has
a unit test and was not re-measured.

**What the limits do not change.** The 64-digest steps saturate exactly
as before: a 64-image verdict moves 19,200 rows, and past 40 to 50 a
second most requests time out. The gate's budget is above that on
purpose, since a verdict refused for budget is a pod denied; shedding
verdict load would take a limit on verdict work in flight, which is not
built (DESIGN.md, section 7).

## Reading the API's own metrics

The run ends by scraping `/metrics` as the development Prometheus
identity. `drawbridge_db_waits_total` (48,045 waits before, 50,347 after)
and `drawbridge_db_wait_seconds_total` rose only during the 64-digest
overload steps: the queue the clients timed out in was the connection
pool, which is what the `DrawbridgeDatabasePoolSaturated` alert watches.
The ingest histogram's sums agree with the CLI's timings.
