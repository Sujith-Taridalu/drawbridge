# Load test

What one API replica does with a realistic amount of data, where it broke,
and what changed. The figures below are from two runs on 30 December 2026:
**before** is `main` at 6da3ea6 (phase 5 metrics merged), **after** is
the branch that adds this document, with the three fixes below. The raw
results are in [loadtest/](loadtest/) (`2026-12-30-before.json`,
`2026-12-30-after.json`), so these numbers can be cited without
rerunning. `make loadtest` reruns it (about 10 minutes).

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
database, builds the API and starts it over mutual TLS with the
development identities, then runs `scripts/loadtest/loadtest.py`, which
talks to the API only, like any other client:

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
findings to judge per request). 32 bodies rotate so requests ask about
different images.

The findings are synthetic: distinct CVE IDs, severities weighted 40% low,
35% medium, 20% high and 5% critical, a CVSS score each, and no
enrichment, so every finding is unscored and therefore a violation. That
is the verdict's worst case: every finding is reported.

## Results

### Ingest (seconds, end to end through the CLI)

| Phase | Findings | Runs | Before: median (range) | After: median (range) | Faster |
|---|---|---|---|---|---|
| seed | 300 | 64 | 0.35 (0.28 to 0.36) | 0.11 (0.10 to 0.13) | 3x |
| 10k new | 10,000 | 3 | 9.03 (8.75 to 9.03) | 0.47 (0.46 to 0.47) | 19x |
| 10k again, unchanged | 10,000 | 3 | 9.10 (8.83 to 9.21) | 0.55 (0.53 to 0.56) | 17x |
| 50k new | 50,000 | 3 | 32.67 (30.99 to 43.38) | 2.05 (2.03 to 2.77) | 16x |
| 50k again, unchanged | 50,000 | 1 | 38.39 (38.39 to 38.39) | 2.31 (2.31 to 2.31) | 17x |

The ingest objective is 99% of ingests of at most 10,000 findings within
5 s. **Before, every 10,000-finding ingest missed it** (9 s); after, they
take half a second.

### Listings (milliseconds, p50 / p99)

| At | Listing | Before | After |
|---|---|---|---|
| 49,200 findings | default (current images only) | 73.3 / 100.5 | 68.2 / 73.1 |
| 49,200 findings | every image (stale=include) | 43.6 / 54.5 | 46.9 / 57.2 |
| 49,200 findings | critical only | 56 / 66.3 | 43 / 52.6 |
| 49,200 findings | page at offset 40,000 | 106 / 148.7 | 104.3 / 123.9 |
| 199,200 findings | default (current images only) | 242.4 / 701 | 161.5 / 232.4 |
| 199,200 findings | every image (stale=include) | 78.3 / 170.8 | 80.7 / 99.1 |
| 199,200 findings | critical only | 152.5 / 193.8 | 79.4 / 104.3 |
| 199,200 findings | page at offset 40,000 | 272.1 / 532.5 | 266.8 / 333 |

### Verdicts, one digest (milliseconds, p50 / p99, and success rate)

| At | Requests/s | Before | Success | After | Success |
|---|---|---|---|---|---|
| 49,200 findings | 50 | 7.2 / 11.2 | 100% | 6.6 / 9.6 | 100% |
| 49,200 findings | 100 | 5.9 / 9.1 | 100% | 5.4 / 9 | 100% |
| 49,200 findings | 200 | 4.3 / 6.9 | 100% | 4.2 / 6.9 | 100% |
| 49,200 findings | 400 | 3.8 / 7.7 | 99.99% | 3.3 / 6.8 | 100% |
| 199,200 findings | 50 | 7.3 / 11.3 | 100% | 6.6 / 10.4 | 100% |
| 199,200 findings | 100 | 5.8 / 9.5 | 100% | 5.2 / 9.2 | 100% |
| 199,200 findings | 200 | 4.3 / 6.6 | 100% | 4 / 7.5 | 100% |
| 199,200 findings | 400 | 3.9 / 7.5 | 100% | 3.3 / 6.9 | 99.99% |

One request in 8,000 failed at the client (vegeta status 0) in one 400/s
step of each run. These two runs did not record why. The harness now keeps
vegeta's error strings, and a third run (`make loadtest`, same figures
within run-to-run variation) showed its one such failure as a refused TCP
connection to `[::1]:8443`: the connect failed, the API never saw the
request. Why it was refused was not investigated.

### Verdicts, 64 digests (milliseconds, p50 / p99, and success rate)

| At | Requests/s | Before | Success | After | Success |
|---|---|---|---|---|---|
| 49,200 findings | 50 | 5856.3 / 10002.1 | 82.40% | 2179.5 / 8746.4 | 99.70% |
| 49,200 findings | 100 | 10000.2 / 10004.2 | 31.95% | 10000.2 / 10002.1 | 34.35% |
| 49,200 findings | 200 | 10000.3 / 10005.4 | 9.85% | 10000.3 / 10001.5 | 9.80% |
| 49,200 findings | 400 | 10000.3 / 10005.6 | 2.70% | 10000.3 / 10001.9 | 2.79% |
| 199,200 findings | 50 | 5215.4 / 10002.1 | 84.20% | 2584.7 / 9624.1 | 99.30% |
| 199,200 findings | 100 | 10000.2 / 10003.1 | 29.50% | 10000.2 / 10002.1 | 34.50% |
| 199,200 findings | 200 | 10000.3 / 10004.9 | 9.90% | 10000.3 / 10001.7 | 9.78% |
| 199,200 findings | 400 | 10000.3 / 10004.7 | 2.72% | 10000.3 / 10001.9 | 2.60% |

## What the load test found, and what changed

**1. Ingest made two round trips per finding.** `IngestScan` ran a
prepared upsert and a prepared sighting insert for every finding: 100,000
statements for a 50,000-finding scan, all inside the transaction that
holds the asset's lock. Now each statement carries 1,000 findings as one
JSON parameter, unpacked by `jsonb_to_recordset`, and records the
sightings from the upsert's `RETURNING` in the same statement. 16 to 19
times faster, so the transaction holding the asset's lock lasts about 2 s
instead of 30 to 40 (the API's ingest histogram says the same).

**2. A verdict for a large pod was bigger than the webhook reads.** The
API listed every violation of every image. 64 images of 300 findings made
a 4.7 MB answer; the webhook reads at most 4 MiB, so it would have failed
to parse the answer and denied the pod as "could not decide", without its
reasons. Each image's verdict now lists at most 10 violations and 10
waived findings and counts all of them (`violation_count`,
`waived_count`); the decision and the reasons (already capped at 20) are
unchanged. The answer for this test fell to 217 KB. A test builds the
largest request the API accepts (64 images) with 200 findings each and
every field at its longest, and checks the answer fits: 2.6 MB, whatever
the number of findings. Without the cap the same answer is 17 MB.
Smaller answers also let 64-digest verdicts at 50 a second go from 82% to
99.7% success.

**3. Postgres compiled the default listing's count on every request.** The
count behind the default listing (current images only) has an estimated
cost past `jit_above_cost`, so Postgres compiled it to machine code each
time: 150 ms of 280 at 200,000 findings went to compiling. The API now
turns JIT off in its own sessions (a startup parameter, `jit=off`, on
every connection the pool opens). The count fell from 149 to 64 ms; the
default listing's p99 from 701 to 232 ms, and the critical-only listing's
p50 from 153 to 79 ms.

## What it found and did not change

**64-digest verdicts top out at 40 to 50 a second here.** Where the time
goes, measured outside the harness at 199,200 findings: the findings query
takes 12 ms inside the container and 31 to 45 ms from the host, through
Docker Desktop's port forward; eight in parallel from the host take twice
as long as from inside the container. Judging the findings takes 2.7 ms
(a Go benchmark of 64 images × 300 findings). So the ceiling is moving
19,200 rows (about 3 MB) per request from the database, and on this
machine the port forward is the narrow part. At 40 a second (a spot check)
p50 was 330 ms; at 50 a second requests queue for the 20 connections.
Typical pods are nowhere near this: one-digest verdicts run at 400 a second
with p99 under 11 ms at every size.

**Overload collapses throughput instead of shedding it.** Past capacity,
every request waits its turn until the client gives up, so almost none
succeed: 2.6% at 400 a second, not "as many as fit". The rate and
concurrency limits (next in phase 5) refuse excess work early with 429 or
503, so the requests that are accepted finish, and the verdict cache
answers repeated digests without the database.

**Deep pages and the current-image filter still cost.** A page at offset
40,000 takes 267 ms at 200,000 findings, since Postgres walks the skipped
rows (keyset pagination is the fix, DESIGN.md "Pagination"). The default
listing is still twice the unfiltered one (162 against 81 ms), because its
count checks every open finding against the current image scans.

## Reading the API's own metrics

The run ends by scraping `/metrics` as the development Prometheus
identity. `drawbridge_db_waits_total` (55,000 waits in each run) and
`drawbridge_db_wait_seconds_total` rose only during the 64-digest
overload steps: the queue the clients timed out in was the connection
pool, which is what the `DrawbridgeDatabasePoolSaturated` alert watches.
The ingest histogram's sums agree with the CLI's timings (after: 8.7 s for
the four ingests over 10,000 findings).
