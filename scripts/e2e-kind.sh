#!/usr/bin/env bash
# End-to-end test of the deploy gate on a throwaway kind cluster. Every
# check runs against a real API server, policy-controller and Drawbridge.
#
# Needs: docker, kind, kubectl, helm, openssl, trivy, internet access
# (GHCR, Sigstore's public Fulcio, Rekor and TUF), and the CLI installed.
# Takes about five minutes. Deletes its cluster at the end; KEEP=1 keeps it.
#
#   scripts/e2e-kind.sh
set -euo pipefail
cd "$(dirname "$0")/.."

export CLUSTER=drawbridge-e2e GATE_API_PORT=18081
k() { kubectl --context "kind-$CLUSTER" "$@"; }
api() { scripts/gate-api.sh "$@"; }

REPO=ghcr.io/sujith-taridalu/drawbridge
SIGNED=sha256:93b4f29a83bd24e319bb44a1c4a1fd7819a9dd14e419cf27e6ed4ddf5f70da4f # main, PR #2 merge
OLDER=sha256:13d2c7d76d1221167033e79b2930ecadc5bee3217ee542959da9db7d07602326  # main, PR #1 merge
# Multi-platform, from registry.k8s.io: never signed by our workflow.
UNSIGNED=registry.k8s.io/pause@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a
BUSYBOX=busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
REGISTRY=drawbridge-e2e-registry
REGISTRY_IMAGE=registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
FEEDS=(--epss-file scripts/e2e/epss.csv --kev-file samples/feeds/kev-sample.json)
run=$(date +%s)

work=$(mktemp -d)
cleanup() {
  if [[ -z "${KEEP:-}" ]]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
    docker rm -f "$REGISTRY" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

passed=0
section() { printf '\n== %s\n' "$1"; }
ok() { passed=$((passed + 1)); printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n%s\n' "$1" "$2" >&2; exit 1; }

pod_yaml() { # NAME IMAGE [INIT_IMAGE]
  printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: e2e}\nspec:\n' "$1"
  [[ -n "${3:-}" ]] && printf '  initContainers: [{name: init, image: "%s"}]\n' "$3"
  printf '  containers: [{name: main, image: "%s"}]\n' "$2"
}
try_pod() { # server-side dry run: admission runs, nothing is created
  if out=$(pod_yaml "$@" | k apply --dry-run=server -f - 2>&1); then rc=0; else rc=$?; fi
}
admits() { try_pod "$@"; [[ "$rc" -eq 0 ]]; }
denies() { local want=$1; shift; try_pod "$@"; [[ "$rc" -ne 0 ]] && grep -qF -- "$want" <<<"$out"; }
# Mode changes and new scans reach every webhook replica within seconds,
# so each check is retried for up to a minute before it fails.
check() {
  local desc=$1; shift
  for _ in $(seq 20); do
    if "$@"; then ok "$desc"; return; fi
    sleep 3
  done
  fail "$desc" "$out"
}
upload() { # REPORT ASSET DIGEST
  api upload "$1" --source trivy --asset "$2" --digest "$3" --scanners vuln,secret \
    --idempotency-key "e2e-$run-$(basename "$1" .json)-${3:7:12}" >/dev/null
}
day() { python3 -c 'import datetime, sys; print(datetime.date.today() + datetime.timedelta(days=int(sys.argv[1])))' "$1"; }

section "setup"
# The replay registry's CA must exist before policy-controller is installed.
mkdir -p "$work/registry"
openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 -subj "/CN=e2e registry CA" \
  -keyout "$work/registry/ca.key" -out "$work/registry/ca.crt" 2>/dev/null
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj "/CN=$REGISTRY" \
  -keyout "$work/registry/tls.key" -out "$work/registry/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' "$REGISTRY" > "$work/registry/ext"
openssl x509 -req -in "$work/registry/tls.csr" -CA "$work/registry/ca.crt" -CAkey "$work/registry/ca.key" \
  -set_serial "0x$(openssl rand -hex 8)" -days 1 -extfile "$work/registry/ext" -out "$work/registry/tls.crt" 2>/dev/null
chmod a+r "$work/registry"/* # a throwaway key, read by the registry container

REGISTRY_CA="$work/registry/ca.crt" scripts/gate-up.sh >"$work/gate-up.log" 2>&1 || { cat "$work/gate-up.log"; exit 1; }
ok "gate up: Drawbridge, webhook, policy-controller, policies"
k create namespace e2e >/dev/null

section "digests, tags and namespaces"
check "a tag is denied" denies "digest" t-tag busybox:1.37
if out=$(k label namespace e2e webhooks.knative.dev/exclude=true 2>&1); then fail "the knative exclude label was accepted" "$out"; fi
grep -qF "drawbridge-no-webhook-exclude" <<<"$out" || fail "label refused, but not by our policy" "$out"
ok "the label that turns off signature checks is refused"

section "known to Drawbridge"
check "a signed image never scanned is denied" denies "never scanned by Drawbridge" t-new "$REPO@$SIGNED"
EPSS_FILE=scripts/e2e/epss.csv KEV_FILE=samples/feeds/kev-sample.json \
  scripts/import-image.sh "$REPO@$SIGNED" >"$work/import.log" 2>&1 || { cat "$work/import.log"; exit 1; }
check "after a real Trivy scan, the signed release is admitted" admits t-ok "$REPO@$SIGNED"
check "an init container is checked too" denies "spec.initContainers[0].image (${OLDER:0:19}): never scanned" \
  t-init "$REPO@$SIGNED" "$REPO@$OLDER"

# policy-controller checks a Deployment's pod template; Drawbridge checks
# the pods its ReplicaSet creates. A signed, never-scanned image passes
# the first and must be stopped at the second.
k -n e2e create deployment unscanned --image="$REPO@$OLDER" >/dev/null
check_rs() {
  out=$(k -n e2e get events --field-selector reason=FailedCreate -o jsonpath='{.items[*].message}')
  grep -qF "never scanned by Drawbridge" <<<"$out"
}
check "a Deployment's pods are checked when its ReplicaSet creates them" check_rs
k -n e2e delete deployment unscanned >/dev/null

pod_yaml running "$REPO@$SIGNED" | k apply -f - >/dev/null
check_debug() { # kubectl debug adds an ephemeral container: an UPDATE of pods/ephemeralcontainers
  if out=$(k -n e2e debug pod/running --image=busybox:1.37 --attach=false 2>&1); then return 1; fi
  grep -qF "denied the request" <<<"$out"
}
check "a kubectl debug container is checked" check_debug

section "signed by our CI on main"
upload scripts/e2e/trivy-clean.json registry.k8s.io/pause "${UNSIGNED##*@}"
check "an unsigned image is denied, even with a clean scan" denies '"policy.sigstore.dev" denied' t-unsigned "$UNSIGNED"

section "within policy, and waivers"
upload scripts/e2e/trivy-high.json "$REPO" "$OLDER"
api enrich "${FEEDS[@]}" >/dev/null
check "a finding above the limit is denied" denies "risk 94.5 > 80" t-high "$REPO@$OLDER"
cat >"$work/waivers.json" <<EOF
{"waivers": [
  {"key": "W-E2E-0001", "repository": "$REPO", "kind": "vulnerability", "vuln_id": "CVE-2023-38545",
   "component": "libcurl4", "owner": "e2e", "reason": "e2e: no fixed package yet",
   "granted": "$(day 0)", "expires": "$(day 14)"}
]}
EOF
api waivers-load "$work/waivers.json" >/dev/null
check "a reviewed waiver admits it" admits t-waived "$REPO@$OLDER"
out=$(api verdict "$OLDER")
grep -qF "waived: CVE-2023-38545 in libcurl4 by W-E2E-0001" <<<"$out" || fail "the verdict does not show the waiver" "$out"
ok "the verdict names the waiver it used"

section "signature replay"
docker run -d --name "$REGISTRY" --network kind -p 127.0.0.1:5443:5000 -v "$work/registry:/certs:ro" \
  -e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/tls.crt -e REGISTRY_HTTP_TLS_KEY=/certs/tls.key "$REGISTRY_IMAGE" >/dev/null
for _ in $(seq 50); do curl -fsS --cacert "$work/registry/ca.crt" -o /dev/null https://127.0.0.1:5443/v2/ 2>/dev/null && break; sleep 0.2; done
python3 -I scripts/e2e/replay.py --source sujith-taridalu/drawbridge --signed "$SIGNED" --victim "$OLDER" \
  --registry https://127.0.0.1:5443 --ca "$work/registry/ca.crt" --cluster-host "$REGISTRY:5000" >"$work/replay.json"
copy=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["signed"])' "$work/replay.json")
victim=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["victim"])' "$work/replay.json")
twin=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["twin"])' "$work/replay.json")
# Drawbridge must allow all three, so any denial comes from the signature check.
upload scripts/e2e/trivy-clean.json "$REGISTRY:5000/twin" "${twin##*@}"
check "the release copied with its own bundles is admitted" admits t-copy "$copy"
check "its bundles attached to another release are rejected" denies '"policy.sigstore.dev" denied' t-victim "$victim"
check "its bundles attached to a new manifest of the same layers are rejected" \
  denies "provided artifact digest does not match" t-twin "$twin"

section "known exploited: no waiver, then break-glass"
upload scripts/e2e/trivy-kev.json "$REPO" "$OLDER"
api enrich "${FEEDS[@]}" >/dev/null
check "a KEV finding is denied" denies "known exploited (KEV), which no waiver covers" t-kev "$REPO@$OLDER"
python3 - "$work/waivers.json" "$REPO" "$(day 0)" "$(day 14)" <<'EOF'
import json, sys
path, repo, granted, expires = sys.argv[1:]
doc = json.load(open(path))
doc["waivers"].append({"key": "W-E2E-0002", "repository": repo, "kind": "vulnerability",
    "vuln_id": "CVE-2021-44228", "component": "org.apache.logging.log4j:log4j-core", "owner": "e2e",
    "reason": "e2e: trying to waive a KEV", "granted": granted, "expires": expires})
json.dump(doc, open(path, "w"))
EOF
api waivers-load "$work/waivers.json" >/dev/null
check "a waiver for it changes nothing" denies "known exploited (KEV), which no waiver covers" t-kev "$REPO@$OLDER"

scripts/gate-mode.sh audit "e2e break-glass $run: KEV fix not released" >/dev/null
create_in_audit() {
  k -n e2e delete pod breakglass --ignore-not-found >/dev/null
  out=$(pod_yaml breakglass "$REPO@$OLDER" | k apply -f - 2>&1) && grep -qF "drawbridge (audit mode, would deny)" <<<"$out"
}
# No retries here: when gate-mode.sh returns, the very next pod must get
# the new mode.
once() { local desc=$1; shift; if "$@"; then ok "$desc"; else fail "$desc" "$out"; fi; }
once "audit mode admits it at once, with a warning to the deployer" create_in_audit
scripts/gate-mode.sh enforce "e2e break-glass $run over" >/dev/null
once "back in enforce mode it is denied again at once" denies "known exploited (KEV)" t-kev2 "$REPO@$OLDER"
k -n e2e get pod breakglass >/dev/null || fail "the pod admitted in audit mode is gone" ""
ok "the pod admitted during audit keeps running: admission is not re-evaluated"

audit=$(docker exec "$CLUSTER-control-plane" cat /var/log/kubernetes/audit/audit.log)
mode_events=$(grep -F "drawbridge-gate" <<<"$audit" || true)
grep -qF "e2e break-glass $run: KEV fix not released" <<<"$mode_events" \
  || fail "the audit log does not record the mode change and its reason" ""
ok "the API server audit log records who switched modes, and why"
pod_events=$(grep -F '"breakglass"' <<<"$audit" || true)
grep -qF '"gate.drawbridge.dev/decision":"would-deny"' <<<"$pod_events" \
  || fail "the audit log does not mark the pod admitted in audit mode" ""
ok "the audit log marks the pod admitted in audit mode as would-deny"

section "failure"
k -n drawbridge-system scale deployment/drawbridge-api --replicas=0 >/dev/null
check "with Drawbridge down, pods are denied (fail closed)" denies "could not decide" t-down "$REPO@$SIGNED"
k -n drawbridge-system scale deployment/drawbridge-api --replicas=1 >/dev/null
k -n drawbridge-system rollout status deployment/drawbridge-api --timeout=120s >/dev/null
check "and admitted again once it is back" admits t-up "$REPO@$SIGNED"

section "network"
cat <<EOF | k apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: netprobe, namespace: drawbridge-system, labels: {app: netprobe}}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: probe
      image: $BUSYBOX
      command: [sleep, "600"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
k -n drawbridge-system wait --for=condition=Ready pod/netprobe --timeout=120s >/dev/null
if out=$(k -n drawbridge-system exec netprobe -- wget -q -T 3 -O- http://drawbridge-api:8080/healthz 2>&1); then
  fail "a pod that is not the webhook reached the API" "$out"
fi
ok "a pod that is not the webhook cannot reach the API"
if out=$(k -n drawbridge-system exec netprobe -- nc -z -w 3 drawbridge-db 5432 2>&1); then
  fail "a pod that is not the API reached Postgres" "$out"
fi
ok "a pod that is not the API cannot reach Postgres"
# The control: the same pod, labelled as the webhook, gets through. The
# policies key on labels, so creating pods in drawbridge-system is as
# good as being the webhook (see the threat model).
k -n drawbridge-system label pod netprobe app=drawbridge-webhook --overwrite >/dev/null
reach() { out=$(k -n drawbridge-system exec netprobe -- wget -q -T 3 -O- http://drawbridge-api:8080/healthz 2>&1); }
check "the same pod labelled as the webhook can (the policies are label-based)" reach

printf '\nall %d checks passed\n' "$passed"
