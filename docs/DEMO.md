# Drawbridge deploy gate: a ten-minute demo

Run by hand, one command at a time, on a Mac with Docker Desktop. Every
command and output below was run and captured on 2026-12-30 (kind v0.33.0,
Kubernetes v1.37.0, macOS, Apple silicon). Parts that change between runs
are marked *varies*.

What you show: a tag denied, an unsigned image denied, a never-scanned
release denied, a scanned release admitted, a policy violation denied and
then admitted by a waiver, break-glass into audit mode and back, and the
record of who uploaded what.

**Be clear with the audience about one thing.** The release images are
real: signed in CI on `main`, with signed SBOM attestations, and step 5
scans one with Trivy for real. The *vulnerability findings* in steps 6
and 8 are not. They come from fixture reports in `scripts/e2e/` (the
release images are distroless and have no such CVEs), uploaded for an
older release so there is something to deny. Everything the gate does
with them is real.

Every `kubectl run` uses `--dry-run=server`. The request goes through
admission exactly as a real one would, and nothing is scheduled. That
matters here: the release image is `linux/amd64` only, so on Apple
silicon an admitted pod would be admitted and then fail to start.

## Before the audience arrives

Needs Docker, kind, kubectl, helm, trivy, openssl and the venv:

```sh
cd drawbridge
. .venv/bin/activate
export REL=ghcr.io/sujith-taridalu/drawbridge@sha256:e86dd52e9a0433af335d1dcc9e31e4d0ed35593a3b7976fabc9d93d00f3dd6f0
export OLD=ghcr.io/sujith-taridalu/drawbridge@sha256:13d2c7d76d1221167033e79b2930ecadc5bee3217ee542959da9db7d07602326
export UNSIGNED=registry.k8s.io/pause@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a
export W=$(mktemp -d)/waivers.json
```

`REL` is the release built from the PR #3 merge; `OLD` is the one from
the PR #1 merge. Both were signed by `ci.yml` on `main`. `UNSIGNED` is
a public image nobody here signed.

Run `make gate-up` and `make gate-down` once beforehand. The first run
pulls the node image, SPIRE, Postgres and policy-controller and takes
several minutes; after that it takes about 150 seconds.

## 1. Bring up the cluster (about 150 s)

```console
$ make gate-up 2>&1 | grep -E "^(== |mode: |policy/waivers)"
== cluster drawbridge
== SPIRE
SVIDs for the API and the webhook live 1h
== image
== drawbridge-system
== webhook configuration
== policy-controller
== namespace label policy
== waivers
policy/waivers.json: 0 created, 0 unchanged, 0 revoked (no longer in the file)
new waivers recorded as from commit e8e44011184fe140f4aee4f1873c87e904a1be9d
== ready
mode: enforce. Next: scripts/import-image.sh IMAGE@sha256:... to scan an image into Drawbridge,
```

The commit *varies*. Drop the `grep` to show everything. Say while it
runs: one kind node with API server audit logging; SPIRE, which gives the
API and the webhook short-lived certificates naming who they are (there
is no shared token: every call to the API is mutual TLS, and each
identity may call only what `policy/identities.json` allows); Drawbridge's API and Postgres in
`drawbridge-system`; a webhook certificate made on the spot; the
Drawbridge webhook; sigstore policy-controller with a policy that trusts
only `ci.yml` on `main`; the waivers loaded from `policy/waivers.json`.

```console
$ kubectl create namespace demo
namespace/demo created
```

## 2. A tag is denied

```console
$ kubectl -n demo run tagged --image=busybox:1.37 --restart=Never --dry-run=server
Error from server: admission webhook "gate.drawbridge.dev" denied the request: drawbridge: spec.containers[0].image: busybox:1.37 is referenced by tag; use a digest (name@sha256:...)
```

The webhook refuses it without asking the API: a tag can point somewhere
else tomorrow, so a verdict about it would mean nothing.

## 3. An unsigned image is denied

First give Drawbridge a clean scan of the unsigned image, so the only
reason left to refuse it is the missing signature:

```console
$ scripts/gate-api.sh upload scripts/e2e/trivy-clean.json --source trivy --asset registry.k8s.io/pause --digest "${UNSIGNED#*@}" --scanners vuln,secret
scan 1: 0 findings on 1 asset(s), covering secret, vulnerability: 0 new, 0 reopened, 0 resolved

$ kubectl -n demo run unsigned --image="$UNSIGNED" --restart=Never --dry-run=server
Error from server (BadRequest): admission webhook "policy.sigstore.dev" denied the request: validation failed: failed policy: drawbridge-ci-main: spec.containers[0].image
registry.k8s.io/pause@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a attestation keyless validation failed for authority ci-main for registry.k8s.io/pause@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a: no valid bundles exist in registry
```

`gate-api.sh` has SPIRE mint you a 15-minute certificate named after your
kubectl user, uses it for one command, and deletes it.

A different webhook said no this time: policy-controller, which owns
signatures. The two run side by side, and either can refuse.

## 4. A signed release that was never scanned is denied

```console
$ kubectl -n demo run release --image="$REL" --restart=Never --dry-run=server
Error from server: admission webhook "gate.drawbridge.dev" denied the request: drawbridge: spec.containers[0].image (sha256:e86dd52e9a04): never scanned by Drawbridge
```

The signature is fine (policy-controller admitted it). Drawbridge has
no evidence for this digest, and "no evidence" is a denial, not a pass.

## 5. Scan it, and it is admitted

```console
$ scripts/import-image.sh "$REL"
scan 2: 0 findings on 1 asset(s), covering secret, vulnerability: 0 new, 0 reopened, 0 resolved
no open findings to enrich

$ kubectl -n demo run release --image="$REL" --restart=Never --dry-run=server
pod/release created (server dry run)
```

`import-image.sh` runs Trivy on the image here and uploads the report
under the image's digest. This is a real scan; the distroless image has
no findings.

## 6. A policy violation is denied

Load the fixture findings for the older release and score them:

```console
$ scripts/gate-api.sh upload scripts/e2e/trivy-high.json --source trivy --asset ghcr.io/sujith-taridalu/drawbridge --digest "${OLD#*@}" --scanners vuln,secret
scan 3: 1 findings on 1 asset(s), covering secret, vulnerability: 1 new, 0 reopened, 0 resolved

$ scripts/gate-api.sh enrich --epss-file scripts/e2e/epss.csv --kev-file samples/feeds/kev-sample.json
enriched 1 findings: 0 known exploited, 1 with an EPSS score

$ kubectl -n demo run older --image="$OLD" --restart=Never --dry-run=server
Error from server: admission webhook "gate.drawbridge.dev" denied the request: drawbridge: spec.containers[0].image (sha256:13d2c7d76d12): CVE-2023-38545 in libcurl4: risk 94.5 > 80
```

The reason names the finding and the number. CVSS 9.8 and EPSS 0.9 give
100 × 0.98 × (0.3 + 0.7 × √0.9) = 94.5, over the limit of 80.

## 7. A waiver admits it

A waiver is an entry in a reviewed file. For the demo, write a separate
one rather than editing `policy/waivers.json`:

```console
$ cat > "$W" <<EOF
{"waivers": [
  {"key": "W-DEMO-1", "repository": "ghcr.io/sujith-taridalu/drawbridge",
   "kind": "vulnerability", "vuln_id": "CVE-2023-38545", "component": "libcurl4",
   "owner": "appsec-team", "reason": "Demo: SOCKS5 proxies are not used; no fixed package yet",
   "granted": "$(date -u +%Y-%m-%d)", "expires": "$(date -u -v+14d +%Y-%m-%d)"}
]}
EOF

$ scripts/gate-api.sh waivers-load "$W"
/var/folders/.../waivers.json: 1 created, 0 unchanged, 0 revoked (no longer in the file)
no commit recorded (scripts/waiver-commit.sh names it when the file is committed and unchanged)

$ kubectl -n demo run older --image="$OLD" --restart=Never --dry-run=server
pod/older created (server dry run)

$ scripts/gate-api.sh verdict "${OLD#*@}"
sha256:13d2c7d76d1221167033e79b2930ecadc5bee3217ee542959da9db7d07602326: allowed
  waived: CVE-2023-38545 in libcurl4 by W-DEMO-1 until 2027-01-13
```

The path and the expiry date *vary*. No commit is recorded because this
file is not in git; `make gate-waivers` loads `policy/waivers.json` with
the commit it came from. `date -v+14d` is macOS; on Linux
use `date -u -d +14days +%Y-%m-%d`. Point out that the waiver names one
CVE in one component of one repository, has an owner and a reason, and
expires on its own; the verdict says which waiver let the image through.

## 8. Break-glass: audit mode and back

Add a finding no waiver can cover, a known-exploited one:

```console
$ scripts/gate-api.sh upload scripts/e2e/trivy-kev.json --source trivy --asset ghcr.io/sujith-taridalu/drawbridge --digest "${OLD#*@}" --scanners vuln,secret
scan 4: 2 findings on 1 asset(s), covering secret, vulnerability: 1 new, 0 reopened, 0 resolved

$ scripts/gate-api.sh enrich --epss-file scripts/e2e/epss.csv --kev-file samples/feeds/kev-sample.json
enriched 2 findings: 1 known exploited, 2 with an EPSS score

$ kubectl -n demo run older --image="$OLD" --restart=Never --dry-run=server
Error from server: admission webhook "gate.drawbridge.dev" denied the request: drawbridge: spec.containers[0].image (sha256:13d2c7d76d12): CVE-2021-44228 in org.apache.logging.log4j:log4j-core: risk 98.0 > 80, known exploited (KEV), which no waiver covers
```

The release must ship tonight anyway. Break the glass, with a reason:

```console
$ scripts/gate-mode.sh audit "DEMO-1: hotfix must ship tonight; log4j fix due Friday"
gate: audit (failurePolicy Ignore, signatures warn), by kubernetes-admin: DEMO-1: hotfix must ship tonight; log4j fix due Friday

$ kubectl -n demo run older --image="$OLD" --restart=Never --dry-run=server
Warning: drawbridge (audit mode, would deny): spec.containers[0].image (sha256:13d2c7d76d12): CVE-2021-44228 in org.apache.logging.log4j:log4j-core: risk 98.0 > 80, known exploited (KEV), which no waiver covers
pod/older created (server dry run)
```

`gate-mode.sh` takes about 7 seconds: it restarts the webhook in the new
mode and returns only when every old pod is gone. Admitted, but the
deployer saw why it would have been refused. Show the records it left:

```console
$ kubectl get validatingwebhookconfiguration drawbridge-gate -o go-template='{{range $k, $v := .metadata.annotations}}{{if ne $k "kubectl.kubernetes.io/last-applied-configuration"}}{{$k}}: {{$v}}{{"\n"}}{{end}}{{end}}'
drawbridge.dev/mode: audit
drawbridge.dev/mode-changed-at: 2026-12-30T07:28:45Z
drawbridge.dev/mode-changed-by: kubernetes-admin
drawbridge.dev/mode-reason: DEMO-1: hotfix must ship tonight; log4j fix due Friday

$ docker exec drawbridge-control-plane grep -o '"gate.drawbridge.dev/decision":"[^"]*"' /var/log/kubernetes/audit/audit.log | sort | uniq -c
   3 "gate.drawbridge.dev/decision":"allow"
   4 "gate.drawbridge.dev/decision":"deny"
   1 "gate.drawbridge.dev/decision":"would-deny"
```

The timestamp *varies*, and so do the counts if you ran extra commands.
Who switched the mode, when, and why is on the webhook configuration;
every decision, including the one that would have been a denial, is in
the API server's audit log, which the webhook cannot edit.

Close the incident:

```console
$ scripts/gate-mode.sh enforce "DEMO-1 closed: break-glass over"
gate: enforce (failurePolicy Fail, signatures enforce), by kubernetes-admin: DEMO-1 closed: break-glass over

$ kubectl -n demo run older --image="$OLD" --restart=Never --dry-run=server
Error from server: admission webhook "gate.drawbridge.dev" denied the request: drawbridge: spec.containers[0].image (sha256:13d2c7d76d12): CVE-2021-44228 in org.apache.logging.log4j:log4j-core: risk 98.0 > 80, known exploited (KEV), which no waiver covers
```

Say it plainly: going back to enforce does not evict what was admitted
during audit mode. Finding those pods is a separate job (see the roadmap:
Drawbridge knowing running digests).

## 9. Who did it

```console
$ scripts/gate-api.sh scan 1
scan 1: trivy, received 2026-12-30T07:28:34.469115Z
uploaded by: spiffe://drawbridge.internal/operator/kubernetes-admin
findings:    0 on 1 asset(s), covering secret, vulnerability
changes:     0 new, 0 reopened, 0 resolved
```

The time *varies*. Every scan records the identity that uploaded it, and
every waiver who created and who revoked it. The webhook's identity could
not have uploaded this: it may only ask for verdicts.

All of it, and every denial above, is also in the audit log, chained by
hash. Check it, and save its head outside the cluster:

```console
$ scripts/gate-api.sh audit events --kind admission.denied | tail -n 1 | python3 -m json.tool | head -n 6
{
    "seq": 19,
    "at": "2026-12-31T05:39:18.510000Z",
    "kind": "admission.denied",
    "actor": "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-webhook",
    "request_id": "0fd4309ac78a04ff",
$ scripts/gate-api.sh audit verify --anchor ~/drawbridge-anchor.json
ok: 26 events, head seq 26 db84521740561d690d757725685fbf71e47b1360d030c95b047eda5a51ba7986
no anchor yet: /Users/you/drawbridge-anchor.json now holds the head; keep it outside the cluster
$ scripts/gate-api.sh audit verify --anchor ~/drawbridge-anchor.json
ok: 26 events, head seq 26 db84521740561d690d757725685fbf71e47b1360d030c95b047eda5a51ba7986
the anchor at seq 26 is still in the chain
```

The numbers, times, IDs and hashes *vary* (this output is from the e2e
test's cluster). The `details` of a denial name the pod, the namespace,
who deployed it and why it was denied. The second `verify` finds the
anchor the first one saved still in the chain; if
anyone with access to the database had rewritten the events up to it,
the check would fail and name the event (docs/DESIGN.md, "Audit log").

## 10. Tear down

```console
$ make gate-down
kind delete cluster --name drawbridge
Deleting cluster "drawbridge" ...
Deleted nodes: ["drawbridge-control-plane"]
```

The waiver file is in a temporary directory; `rm -r "$(dirname "$W")"`
removes it.

## If something goes wrong

- *`make gate-up` stops part way.* It is safe to run again. If the
  cluster is in a bad state, `make gate-down` and start over.
- *`failed calling webhook "gate.drawbridge.dev" ... context deadline
  exceeded` straight after a mode switch.* That was a real bug, fixed
  while writing this demo (DESIGN.md, "The deploy gate", break-glass). If
  you see it, the fix has regressed.
