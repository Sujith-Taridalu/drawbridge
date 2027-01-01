# Interview questions

Questions about the code, logged after each task, newest last. Answer them
out loud without looking; `docs/WALKTHROUGH.md` says where to read.

## Task: verify phase 1 against real scanner output

Fixed: CVSS v2 fallback in the Trivy parser, and Trivy reports that name
only a relative path (`.`) are refused unless the uploader names the asset.

1. Why didn't the hand-written samples catch either bug, and what does
   that say about testing parsers?
2. Without the v2 fallback, what would the risk formula do with
   CVE-2011-3389?
3. Why refuse an upload of `.` instead of naming the asset after the
   absolute path or the commit?
4. Why is a name given with `--asset` trusted as is, while Trivy's own name
   is checked?
5. Walk through how a `trivy config` upload ended up marking a leaked
   secret as fixed. Which tables and rows changed?

## Task: scan coverage, misconfiguration IDs, demo guard

Fixed: resolution is limited to the kinds of finding a scan covered, Trivy
uploads declare their scanners, misconfiguration IDs are the same across
Trivy versions, and the demo refuses a database already in use.

1. Trivy's report does not say which scanners ran. Why not infer it from
   the results, and why not default to `vuln,secret` when nothing is
   declared?
2. Trace `trivy fs` (a vulnerability and a secret), then `trivy config`,
   then `trivy fs` with the secret removed. What happens to `findings` and
   `sightings` at each step?
3. The API refuses a report holding a kind it did not declare, but cannot
   catch a scan that declares more than it ran. Why the asymmetry, and what
   in later phases limits the damage?
4. Why is coverage added in a new migration rather than in
   `001_init.sql`, and why do old scan rows get an empty list instead of a
   backfilled value?
5. Why does a changed misconfiguration ID matter to the lifecycle, and why
   drop the `AVD-` prefix rather than reformat `DS002` into `DS-0002`?

## Task: phase 2, the secure build pipeline

Added: a distroless image with a built-in health check; CI that tests,
analyses, builds, gates and then signs; manifest digests recorded and
checked across jobs; `drawbridge gate`, `sonar-export` and `image-digest`;
feed retries; errors exit 2.

1. The gate judges an image in one job and another job signs it. How do
   you prove the signed image is the one that was judged, and what would go
   wrong with `docker push` instead of `skopeo copy --preserve-digests`?
2. Why did storing Trivy's `ImageID` as the digest break phase 3 before it
   was written, and why is the digest declared by the uploader rather than
   worked out by the server?
3. EPSS is down during a release. What does the pipeline do, what does
   that cost, and why is failing open worse?
4. Keyless signing has no key to steal. What does an attacker need to
   steal or control instead, and what does `--certificate-identity` check?
5. Under the current scoring, a SonarQube critical finding can never fail
   `--max-risk 80`. Why, and is that a bug or a policy choice?

## Task: gate fails on any leaked secret

Added: `drawbridge gate --fail-on-secret`, used in CI. Any open secret
finding fails the gate, whatever its score; scoring and the comparison are
unchanged.

1. A high-severity secret scores exactly 80.0. Walk through the formula
   that gives that number, and explain why it passed `--max-risk 80`.
2. Why is a rule better than changing the comparison to `>=`? What else
   would `>=` have started blocking?
3. Why not raise the score of secrets instead? What else uses the score?
4. Trivy masks the secret in its report. How does the gate know a finding
   is a secret, and could a crafted report hide one from the rule?
5. A secret was committed and then removed in the next commit. Does the
   gate still fail on it, and what is the real fix?

## Task: first CI run, accepted SonarQube finding

The first run failed SonarQube's quality gate on one finding, go:S5332
(plain HTTP in the health check). The owner accepted it in SonarQube Cloud;
DESIGN.md records it under "Accepted risks" with a phase 4 revisit.

1. Why is plain HTTP acceptable in `healthcheck()` today, and what exactly
   changes in phase 4 that makes it unacceptable?
2. Why accept the finding in SonarQube instead of adding `// NOSONAR` or
   building the URL so the rule stops matching?
3. One minor finding turned the security rating from A to B and failed
   the gate. Is a gate that strict useful, or does it train people to
   click "Accept"?
4. Who can accept a finding in SonarQube Cloud, and how does that compare
   with the waiver design in DESIGN.md?
5. The acceptance was made on the pull request. What do you check after
   the merge to know it still applies on main?

## Task: name the image in the SBOM; GHCR visibility note

Added: `drawbridge sbom-label`, which CI runs before the SBOM is attested,
so the SBOM names the image by repository and manifest digest (with an
`oci` package URL) instead of the runner's temporary directory. The README
no longer claims how GHCR package visibility is set; it says how to check.

1. Trivy named the image `/home/runner/work/_temp/oci`. Why does that
   matter in an attested SBOM, given the attestation's subject has the
   right digest?
2. Why is the purl `pkg:oci/drawbridge@sha256%3A…?repository_url=…` and not
   `pkg:oci/sujith-taridalu/drawbridge`? Where did you check?
3. The SBOM is changed after Trivy wrote it and before it is signed. Is
   that tampering? What makes it acceptable, and what would not be?
4. Why does `sbom-label` refuse a reference with a tag?
5. GitHub's docs say a linked package inherits permissions but not
   visibility, yet the package was public. How did you find out, and why
   does the README tell people to check instead of stating a rule?

## Task: phase 3, the deploy gate

Added: a Kubernetes deploy gate on kind. One policy package in the API
judges both CI (`GET /v1/verdict`) and image digests (`POST /v1/verdicts`);
a thin admission webhook refuses tags and asks the API; sigstore
policy-controller checks signatures; waivers come from one reviewed file;
audit mode is the recorded break-glass; a 27-check kind e2e includes a
signature replay test.

1. Why are there two admission webhooks instead of one, and what does
   running them in parallel cost the person deploying?
2. policy-controller could not verify our signatures, so the policy
   requires attestations. Explain why that is equivalent, and how you
   proved a bundle cannot be replayed onto another image.
3. The gate fails closed. Drawbridge's database goes down at 3 a.m. during
   an incident: what stops working, what keeps working, and what does the
   on-call engineer do?
4. A KEV finding has no fix and the image must run. Walk through the
   break-glass: who can do it, what it changes, and every record it
   leaves. Why does CI have no equivalent?
5. Waivers live in a file in this repository, which has one maintainer
   and no required approvals. What actually protects that file today, and
   what would you change for a team?

## Task: phase 3 follow-ups (optional SQL filters, the hand-run demo)

Changed: DESIGN.md records the two forms of optional SQL filter with
measured plans; docs/DEMO.md is a ten-minute demo with real output;
rehearsing it found and fixed a mode-switch race (preStop pause, and
`gate-mode.sh` waits for old pods) and a gate-up race with
policy-controller's own webhook.

1. `ListFindings` assembles its `WHERE` clause and `Summary` uses
   `$2 IS NULL OR …`. Why can neither be injected, and when would the
   second form hurt performance?
2. The listing page uses `findings_open_risk_idx` but its total reads the
   whole table. Read the two plans and explain why; how would you fix the
   count?
3. What is the difference between a custom and a generic plan in
   Postgres, and which one does lib/pq's unnamed statement get?
4. Right after a mode switch, one request in audit mode was admitted with
   no warning and no record. Trace exactly why, and why the e2e test did
   not catch it.
5. `gate-up` failed to apply the ClusterImagePolicy because
   policy-controller's webhook was not ready, even though `helm --wait`
   had returned. What does "ready" mean for a pod, and why is a cluster
   with no signature policy worse than a failed install?

## Task: phase 4, Zero Trust (identities instead of a token)

Changed: the bearer token is gone. Every caller of the API presents a
SPIFFE X.509-SVID over mutual TLS 1.3 (from SPIRE in the cluster, minted
per run in CI, from dev-pki locally). The API allows each identity only
the routes its roles in `policy/identities.json` cover, checks the
certificate again on every request, and records who uploaded each scan,
who changed each waiver and which commit a waiver file came from. Clients
drop old connections on reload and retry once on a stale refusal, and the
health check moved to TLS.

1. The handshake verified the client certificate. Why does the API verify
   it again on every request, and what did that change force on the
   clients? Walk through what the webhook would do wrong without it.
2. Why is "deny by default" a property of the route table and not of each
   handler? How does `TestRouteAccess` keep a new endpoint from being
   open to everyone?
3. A pod copies the webhook's labels. What does it get past, and what
   stops it? Who could still get the webhook's identity?
4. CI has no SPIRE. How does the gate job get identities, why delete the
   CA key, and what would GitHub OIDC give you that this does not?
5. A refused upload killed a kubectl port-forward. Explain the chain from
   `Connection: close` to a TCP reset, and why the fix belongs in the
   client and not in a larger server-side read.

## Task: mtlstest as test code, and go:S5332 closed

Changed: SonarQube counts `internal/mtls/mtlstest` as test code, on the
condition that a test fails if any non-test Go file (under any build tag)
imports it; `go:S5332` leaves the accepted-risks table, since SonarQube
closed it as fixed on main.

1. Go tests in one package cannot import another package's `_test.go`
   files. Why does that force a test helper into a normal package, and
   what does that cost in coverage and in risk?
2. `TestOnlyTestsImportThisPackage` parses files instead of running
   `go list -deps` on the binaries. What does parsing catch that the
   dependency list would not, and what would neither catch?
3. Why was `-coverpkg=./...` rejected as the way to raise coverage?
4. How do you show that a check like this one works? (What did the
   mutation runs change, and what did each prove?)
5. A finding was accepted, then fixed. Why record both in DESIGN.md and
   in the scanner, and how did you confirm "fixed" rather than "still
   accepted"?

## Task: phase 5, metrics and service level objectives

Changed: the API and the webhook expose Prometheus metrics (standard
library only, behind the `metrics` role and a mutual-TLS allowlist), and
three service level objectives become tested burn-rate alerts.

1. You wrote the Prometheus exposition yourself instead of using
   `client_golang`. Defend that, and say when you would switch.
2. Why count requests by route pattern rather than by path, and what else
   bounds the number of series?
3. Walk through a multiwindow burn-rate alert for a 99.9% objective. Where
   does 14.4 come from, and what do the two windows each prevent?
4. Most teams leave `/metrics` open. Why did you put it behind mutual TLS
   and a role, and what does an attacker learn from Drawbridge's metrics?
5. Prometheus verifies DNS names, not SPIFFE IDs. What did you change so it
   can verify the webhook at all, and what risk remains?

## Task: phase 5, load test and fixes

Added a load test (`make loadtest`, docs/LOADTEST.md with the machine,
method and figures) and fixed what it found: ingest batched 1,000 findings
to a statement, image verdicts that list ten findings and count the rest,
and no JIT in the API's database sessions.

1. Before the fix a 10,000-finding ingest took 9 s against a 5 s
   objective. Why was it slow, how does `jsonb_to_recordset` fix it, and
   why is one JSON parameter still safe from injection?
2. A 64-image pod's verdict was 4.0 to 4.7 MB and the webhook reads 4 MiB.
   What would the pod have seen past the limit, why was that fail-closed
   but still wrong, and why cap the list instead of raising the limit?
3. What is Postgres JIT, why did it make the default listing slower, and
   why turn it off in a startup parameter rather than in a migration?
4. 64-digest verdicts topped out at 40 to 50 a second. How did you find
   that the time went to moving rows through Docker's port forward and
   not to the policy code, and what would change on a real database host?
5. Past capacity, success fell to 2.6%. Why does an overloaded server
   with no limits do worse than one that refuses the excess, and how do
   the next phase 5 changes address it?

## Task: phase 5, e2e port-forward fix

`make e2e-kind` failed on main at checks that use the test's port-forward
to the API. The certificate probe now presents an SVID, and the forward is
started again after each handshake the API refuses on purpose.

1. The verdict response changed shape in the previous pull request, and the
   kind test failed right after it. How did you show the failure was in
   the test harness and not in the webhook's use of the new response?
2. Why does a handshake that the server ends lead to a reset connection,
   and why does a reset take down a whole `kubectl port-forward` rather
   than one connection?
3. The probe could not be reproduced on macOS or on Linux loopback, only
   through the kubelet's relay. What does that tell you about testing
   through infrastructure you do not control?
4. The probe's SPIFFE ID has no roles. What can someone holding it do,
   and why is it still minted for 15 minutes rather than longer?
5. Restarting the forward after a refused handshake could hide a real
   problem. What would it hide, and which checks still catch it?

## Task: phase 5, database credentials

Postgres now signs callers in by SPIRE certificate over TLS 1.3, with no
password; the API runs as a role that owns nothing, a migrations Job with
its own identity owns the schema, and pooled connections retire at a third
of the certificate's lifetime.

1. You chose Postgres certificate sign-in with SPIRE over Vault's database
   secrets engine. What does each give you, what does each add to defend,
   and what is the one thing Postgres's certificate check cannot see?
2. A pooled connection kept working five minutes after its certificate
   expired. Why, and why is the fix a connection age of a third of the
   certificate's lifetime rather than a half?
3. Why did migrations move out of the API into a Job, what can each of
   the two roles do, and why can the runtime role read
   `schema_migrations` but not write it?
4. How does Postgres learn that its own certificate was renewed, and what
   went wrong in the spike when the PID file came from a wrapper script?
5. The API refuses a database beyond loopback without verify-full and a
   client certificate, but CI still uses a password on loopback. Why is
   that line drawn at loopback, and what does `hostaddr` have to do with
   it?

## Task: phase 5, audit log

Security events (scans, scores, waiver changes, deploy denials, refused
calls) now go into a hash-chained, append-only table chained by a database
trigger, and `drawbridge audit verify` recomputes the chain outside the
API against an anchor kept outside the cluster.

1. The log is "tamper-evident, not tamper-proof". Who can still rewrite
   it, what does a rewrite look like to `verify` with and without an
   anchor, and what can no check of the chain ever prove?
2. Every append takes one advisory lock. Why is a scan's event the last
   statement of its transaction, what did the spike measure with it first,
   and what does `commitWithAudit` make impossible?
3. A deploy denial is answered even when its event cannot be written. Why
   not fail the verdict instead, what does the failure counter alert on,
   and what does the Kubernetes audit log still record?
4. The hash is computed by a trigger, from length-prefixed fields, over
   `details` stored as text. Why each of those three choices?
5. The API's role can only insert five columns and read. Name every other
   way it might try to change the log, and what stops each one (the store
   test tries them all).

## Task: phase 5, limits and abandoned requests

Each identity now has a token bucket sized by its role, checked before the
role check; uploads take one of four slots or get 503; a request whose
client hung up is logged at info as 499 and counted apart, its time still
in the latency histogram; the CLI retries only reads and keyed uploads.

1. How does the API tell a client that hung up from a request the server
   failed, why did that need a server-side deadline, and why is a 500
   after the client left recorded as 499 while a 404 keeps its status?
2. An abandoned request is neither a success nor a failure for
   availability, but its time still counts for latency. Why each half,
   and what stops this from hiding a slow API or a wrongful denial?
3. Why is the rate limit checked after authentication but before
   authorization, and why do unlisted identities share a single bucket?
4. The gate's budget is set above what the load test measured. Why not
   protect the API from the gate, and what does that leave unsolved?
5. Why does the ingest semaphore answer 503 rather than 429, take its slot
   before reading the body, and count a shed upload against the ingest
   objective?

## Task: phase 5, verdict cache and two API replicas

The webhook now decides a pod from verdicts under a minute old, only when
the API cannot answer and only if every image has one; the API runs two
replicas with a disruption budget; DESIGN.md records two options for
verdict load and what Postgres as one instance costs.

1. Why is the cache "stale if error" rather than a cache consulted first,
   and what would each choice do to a waiver revoked while the API is up?
2. Which failures may the cache answer, which may it not, and why must a
   403 from the API never be overruled by it?
3. How long can a stale allow last, counted from what, and why does using
   a cached verdict not renew it? What is the off switch, and its cost?
4. A pod decided from the cache is missing from the API's hash-chained
   audit log. Where is it recorded instead, and how does the availability
   objective still see the outage?
5. With two API replicas and a disruption budget, what is still a single
   point of failure, what did a restart of it cost on kind, and what would
   you do about it in production?

## Task: phase 5, reproducing a missing would_deny event

Seven more end-to-end runs did not reproduce one run's missing audit
event; the test now looks for it while the pods that decided it still run,
and DESIGN.md records it as open, with what is known.

1. The failed run's audit log had no `admission.would_deny` event of any
   subject. What does that rule out, and what two causes are left?
2. Why can the verdict cache not explain it, given what `gate-mode.sh`
   does when the mode changes?
3. Why would the old diagnostics in `fail()` have shown nothing useful
   for this failure, and what did moving the check earlier change?
4. The API's readiness probe calls `/healthz`, not `/readyz`. Which
   replica failures does that leave in the Service, and why might a
   database-aware probe not help when both replicas share one Postgres?
5. After seven passing runs, what would you tell a reviewer about this
   failure, and what evidence would make you call it a flake of the test
   rather than a bug in the product?

## Task: phase 5, an inventory of running digests

A reporter in the cluster lists pods through the Kubernetes API every 30
seconds and sends their digests to the API, so a running image stays in
the default view whatever its scan age; the gate does not read it.

1. Why can the inventory decide what the listings show but not what the
   deploy gate admits, and what would change in the threat model if the
   gate read it?
2. Why a full list every 30 seconds rather than a watch, and at what
   cluster size would you change that?
3. Why are partial listings never sent, and how does that mirror the
   refusal of partial scan reports?
4. What does the reporter's RBAC allow, what does a pod list still expose,
   and how would you reduce that exposure further?
5. How do you know the inventory is stale, what does the API do then, and
   why is it a ticket rather than a page?

## Task: phase 5, closing out

The end-to-end test passed on main after the inventory merged; the
README, DESIGN.md, WALKTHROUGH.md and DEMO.md were checked against main,
and the demo was run again and gained a "What is running" step.

1. The demo's inventory lists only infrastructure, all of it never
   scanned. Why is none of the demo's own pods in it, and why are
   Drawbridge's own images not listed either?
2. Every image in that list is "unscanned", yet the gate admitted all of
   those pods. Explain why that is not a contradiction, and what you
   would change before calling it acceptable in production.
3. The first end-to-end run on main failed on a leftover container from
   an earlier run kept with `KEEP=1`. How did you decide it was the
   test run and not the product, and what would make the test immune?
4. The threat model row "Tampering with history" said "None" after the
   audit log was built. What does it say now, and what does the audit
   log still not protect?
5. Phase 5 is "hardening". Pick the one change from it you would defend
   first in a design review, and the one gap it left that worries you
   most.

## Task: the end-to-end test removes a leftover registry

The e2e script removes a registry container left by an earlier run
(`KEEP=1`, or a run killed before its cleanup) before starting its own.

1. Why does the script remove the leftover by name just before `docker run`,
   rather than only relying on the cleanup trap?
2. Why is `docker rm -f` on a fixed name safe here, and what would make it
   unsafe?
3. How did you show the test fails without the change, when the change is
   in the test itself?
4. A kept run also leaves its kind cluster. Why is that a different problem
   from the registry, and would you handle it the same way?
5. The old failure happened in the middle of the run. What did that cost,
   and how would you make such failures show up sooner?
