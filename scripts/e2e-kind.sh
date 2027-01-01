#!/usr/bin/env bash
# End-to-end test of the deploy gate on a throwaway kind cluster. Every
# check runs against a real API server, policy-controller and Drawbridge.
#
# Needs: docker, kind, kubectl, helm, openssl, trivy, promtool, internet access
# (GHCR, Sigstore's public Fulcio, Rekor and TUF), and the CLI installed.
# Takes about thirteen minutes, four of them watching certificates rotate
# and one waiting for a cached verdict to expire.
# Deletes its cluster and registry at the end; KEEP=1 keeps both, and the
# next run replaces a registry left that way.
#
#   scripts/e2e-kind.sh
set -euo pipefail
cd "$(dirname "$0")/.."

# SVIDs live two minutes, so the test sees several rotations.
export CLUSTER=drawbridge-e2e GATE_API_PORT=18444 SVID_TTL=2m
k() { kubectl --context "kind-$CLUSTER" "$@"; }
api() { scripts/gate-api.sh "$@"; }

REPO=ghcr.io/sujith-taridalu/drawbridge
SIGNED=sha256:93b4f29a83bd24e319bb44a1c4a1fd7819a9dd14e419cf27e6ed4ddf5f70da4f # main, PR #2 merge
OLDER=sha256:13d2c7d76d1221167033e79b2930ecadc5bee3217ee542959da9db7d07602326  # main, PR #1 merge
# Multi-platform, from registry.k8s.io: never signed by our workflow.
UNSIGNED=registry.k8s.io/pause@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a
BUSYBOX=busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
CURL=curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40
TD=drawbridge.internal
API_ID=spiffe://$TD/ns/drawbridge-system/sa/drawbridge-api
WEBHOOK_ID=spiffe://$TD/ns/drawbridge-system/sa/drawbridge-webhook
REGISTRY=drawbridge-e2e-registry
REGISTRY_IMAGE=registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
FEEDS=(--epss-file scripts/e2e/epss.csv --kev-file samples/feeds/kev-sample.json)
run=$(date +%s)

work=$(mktemp -d)
forward=
cleanup() {
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
  fi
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
fail() {
  printf '  FAIL  %s\n%s\n' "$1" "$2" >&2
  # The last errors the API and the webhooks logged, to tell a flake from
  # a bug once the cluster is gone. Neither logs report content or keys.
  {
    k -n drawbridge-system logs -l app=drawbridge-api -c api --tail=-1 --prefix | grep -F '"level":"ERROR"' | tail -5
    k -n drawbridge-system logs -l app=drawbridge-webhook -c webhook --tail=-1 --prefix | grep -F 'could not decide' | tail -5
  } >&2 2>/dev/null || true
  exit 1
}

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
# find_event PYTHON-CONDITION: the first event in $events (e, with its
# details as d) that matches, as JSON; fails if none does.
find_event() {
  out=$(python3 -c '
import json, sys
for line in sys.stdin:
    e = json.loads(line)
    d = json.loads(e["details"])
    if eval(" ".join(sys.argv[1].split())):
        print(line, end="")
        sys.exit(0)
sys.exit(1)' "$1" <<<"$events")
}
# On failure, say which kinds there were, and how many of each.
kinds() { python3 -c 'import collections, json, sys; print(dict(collections.Counter(json.loads(l)["kind"] for l in sys.stdin)))' <<<"$events"; }
check_event() { if find_event "$2"; then ok "$1"; else fail "$1" "no such event among $(kinds)"; fi; }
upload() { # REPORT ASSET DIGEST
  api upload "$1" --source trivy --asset "$2" --digest "$3" --scanners vuln,secret \
    --idempotency-key "e2e-$run-$(basename "$1" .json)-${3:7:12}" >/dev/null
}
# as DIR CLI-ARGS...: the CLI with the SVID in DIR, through the test's own
# port-forward (started in "identities" below).
as() {
  local dir=$1; shift
  DRAWBRIDGE_API_URL="https://127.0.0.1:18445" DRAWBRIDGE_API_SERVER_NAME=drawbridge-api.drawbridge-system.svc \
  DRAWBRIDGE_API_ID="$API_ID" DRAWBRIDGE_SVID_CERT="$dir/svid.pem" DRAWBRIDGE_SVID_KEY="$dir/svid_key.pem" \
  DRAWBRIDGE_SVID_BUNDLE="$dir/bundle.pem" drawbridge "$@"
}
# refused WANT CMD...: the command fails and says WANT.
refused() {
  local want=$1; shift
  if out=$("$@" 2>&1); then return 1; fi
  grep -qF -- "$want" <<<"$out"
}
# The serial of the certificate the API presents now. s_client presents
# the probe's SVID (minted under "identities"; an ID with no roles) so
# that the handshake completes: see refused_at_handshake for what a
# handshake the API ends does to the forward. Without the SVID, on kind,
# the forward died after 8 to 10 probes.
api_serial() {
  { openssl s_client -connect 127.0.0.1:18445 -servername drawbridge-api.drawbridge-system.svc \
      -cert "$work/as-probe/svid.pem" -key "$work/as-probe/svid_key.pem" </dev/null 2>/dev/null || true; } |
    openssl x509 -noout -serial
}
# The serial of the certificate Postgres serves now, read inside its pod.
db_serial() {
  k -n drawbridge-system exec drawbridge-db-0 -c postgres -- sh -c \
    'openssl s_client -starttls postgres -connect 127.0.0.1:5432 </dev/null 2>/dev/null | openssl x509 -noout -serial'
}
# How many times each webhook replica has logged "identity reloaded".
reloads() {
  local logs pod
  logs=$(k -n drawbridge-system logs -l app=drawbridge-webhook -c webhook --prefix --tail=-1)
  for pod in $(k -n drawbridge-system get pods -l app=drawbridge-webhook -o name); do
    printf '%s=%s\n' "${pod#pod/}" "$(grep -F "[${pod}/webhook]" <<<"$logs" | grep -cF '"identity reloaded"' || true)"
  done
}
# A port-forward follows one pod, so it is started again whenever the API
# pod is replaced.
start_forward() {
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
  fi
  local attempt
  for attempt in 1 2 3; do
    # kubectl itself, not k: $! of a backgrounded function is a subshell,
    # and killing that would leave the port-forward holding the port.
    kubectl --context "kind-$CLUSTER" -n drawbridge-system port-forward --address 127.0.0.1 \
      svc/drawbridge-api 18445:8443 >"$work/forward.log" 2>&1 &
    forward=$!
    # Ready when the API's certificate comes back through it, not merely
    # when the local port is open.
    for _ in $(seq 50); do api_serial >/dev/null 2>&1 && return 0; sleep 0.2; done
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
    echo "port-forward attempt $attempt did not reach the API" >&2
  done
  fail "the port-forward to the API did not start" "$(cat "$work/forward.log")"
}
# refused_at_handshake DESC DIR: the API refuses the SVID in DIR at the
# handshake. A handshake the API ends can leave the connection reset, and
# kubectl port-forward exits on a reset ("lost connection to pod"), so the
# forward is started again for the checks after it.
refused_at_handshake() {
  once "$1" refused "cannot reach" as "$2" summary
  start_forward
}
# scrape DIR NAME PORT LOCAL: GET /metrics as the SVID in DIR, through a
# port-forward on LOCAL, checking the server's certificate for NAME the way
# Prometheus does (by DNS name: it cannot check a SPIFFE ID).
scrape() {
  curl -sS --fail-with-body --max-time 10 --cacert "$1/bundle.pem" --cert "$1/svid.pem" --key "$1/svid_key.pem" \
    --connect-to "$2:$3:127.0.0.1:$4" "https://$2:$3/metrics"
}
# webhook_metrics DIR: each webhook replica's metrics, one after the other,
# each checked by promtool. A port-forward reaches one pod at a time, and
# each pod gets its own local port, so a forward that outlived its turn
# could not answer for the next pod.
webhook_metrics() {
  local pod pf port=18446 rc=0
  for pod in $(k -n drawbridge-system get pods -l app=drawbridge-webhook -o name); do
    port=$((port + 1))
    kubectl --context "kind-$CLUSTER" -n drawbridge-system port-forward --address 127.0.0.1 \
      "$pod" "$port:9443" >"$work/wforward.log" 2>&1 &
    pf=$!
    for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
    scrape "$1" drawbridge-webhook-metrics.drawbridge-system.svc 9443 "$port" >"$work/one.txt" 2>&1 || rc=$?
    kill "$pf" 2>/dev/null || true
    wait "$pf" 2>/dev/null || true
    cat "$work/one.txt"
    [[ $rc -eq 0 ]] || return "$rc"
    promtool check metrics <"$work/one.txt" >&2 || return 1
  done
}
# wait_pods APP N: until exactly N pods of APP exist (terminating ones count).
wait_pods() {
  for _ in $(seq 120); do
    [[ $(k -n drawbridge-system get pods -l "app=$1" -o name | wc -l | tr -d ' ') -eq $2 ]] && return 0
    sleep 1
  done
  fail "$1 did not come down to $2 pods" "$(k -n drawbridge-system get pods -l "app=$1")"
}
# wait_ready APP N: until N pods of APP are ready.
wait_ready() {
  for _ in $(seq 120); do
    [[ $(k -n drawbridge-system get deployment "$1" -o jsonpath='{.status.readyReplicas}') == "$2" ]] && return 0
    sleep 1
  done
  fail "$1 did not get $2 ready pods" "$(k -n drawbridge-system get pods -l "app=$1")"
}
# evict POD: ask for an eviction, as kubectl drain does, which a disruption
# budget may refuse.
evict() {
  out=$(printf '{"apiVersion":"policy/v1","kind":"Eviction","metadata":{"name":"%s","namespace":"drawbridge-system"}}' "$1" |
    k create --raw "/api/v1/namespaces/drawbridge-system/pods/$1/eviction" -f - 2>&1)
}
# cache_uses_since TIME: admissions the webhook replicas decided from their
# caches since TIME (RFC 3339), from their decision logs.
cache_uses_since() {
  k -n drawbridge-system logs -l app=drawbridge-webhook -c webhook --since-time="$1" --tail=-1 |
    grep -c '"cached":[1-9]' || true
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
# A registry left by an earlier run (KEEP=1, or one killed before its
# cleanup) holds this name and port, and docker run would fail on it. The
# name is this script's own, so removing it touches nothing else.
docker rm -f "$REGISTRY" >/dev/null 2>&1 || true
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
  # The reason must be the real one: "could not decide" would also warn,
  # and leave no would_deny event in the API's audit log.
  out=$(pod_yaml breakglass "$REPO@$OLDER" | k apply -f - 2>&1) && grep -qF "drawbridge (audit mode, would deny)" <<<"$out" &&
    grep -qF "known exploited (KEV)" <<<"$out"
}
# No retries here: when gate-mode.sh returns, the very next pod must get
# the new mode.
once() { local desc=$1; shift; if "$@"; then ok "$desc"; else fail "$desc" "$out"; fi; }
once "audit mode admits it at once, with a warning to the deployer" create_in_audit
# Checked here as well as under "audit log": by then the API and webhook
# pods that decided this pod have been replaced, so only here can fail()
# show their errors. One run, never reproduced, had no such event
# (docs/DESIGN.md, "Open: a missing would_deny event").
would_deny_recorded() {
  events=$(api audit events)
  find_event "e['kind'] == 'admission.would_deny' and e['subject'] == 'pod e2e/breakglass'
    and d['mode'] == 'audit' and not d['dry_run']" || { out="no such event among $(kinds)"; return 1; }
}
check "the API records it as would_deny, while the pods that decided it still run" would_deny_recorded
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

section "identities"
# For api_serial; it must outlast the rotation section, about seven
# minutes from here.
scripts/mint-svid.sh "spiffe://$TD/operator/e2e-probe" "$work/as-probe" 15m
start_forward
out=$(api scan 1)
grep -qF "uploaded by: spiffe://$TD/operator/kubernetes-admin" <<<"$out" || fail "scan 1 does not name its uploader" "$out"
ok "each scan records the identity that uploaded it"
once "the operator cannot make an ad-hoc waiver (waiver-admin is held by nobody)" refused \
  "may not call POST /v1/waivers" api waive --repository "$REPO" --kind vulnerability --vuln-id CVE-2026-0001 \
  --owner e2e --reason e2e --expires "$(day 7)"
# A certificate with the webhook's identity, minted the way an attacker
# with exec on the SPIRE server could, shows what that identity may do.
scripts/mint-svid.sh "$WEBHOOK_ID" "$work/as-webhook" 10m
as "$work/as-webhook" verdict "$SIGNED" >/dev/null || fail "the webhook's identity cannot ask for verdicts" ""
ok "the webhook's identity may ask for verdicts"
once "and may not read findings" refused "may not call GET /v1/summary" as "$work/as-webhook" summary
once "or upload scans" refused "may not call POST /v1/scans" \
  as "$work/as-webhook" upload scripts/e2e/trivy-clean.json --source trivy --asset x --scanners vuln,secret
once "or load waivers" refused "may not call PUT /v1/waivers/file" as "$work/as-webhook" waivers-load "$work/waivers.json"
scripts/mint-svid.sh "spiffe://$TD/operator/intruder" "$work/as-intruder" 10m
once "an identity not in policy/identities.json may do nothing" refused "may not call GET /v1/summary" \
  as "$work/as-intruder" summary
# The same ID as the operator, from a CA SPIRE never heard of.
scripts/dev-pki.sh "$work/rogue" "$TD" operator=/operator/kubernetes-admin >/dev/null
cp "$work/as-webhook/bundle.pem" "$work/rogue/trust.pem"
mkdir -p "$work/as-rogue"
cp "$work/rogue/operator.pem" "$work/as-rogue/svid.pem"
cp "$work/rogue/operator-key.pem" "$work/as-rogue/svid_key.pem"
cp "$work/rogue/trust.pem" "$work/as-rogue/bundle.pem"
refused_at_handshake "the operator's ID from another CA is refused at the handshake" "$work/as-rogue"
# Used again after the rotations below, by which time it has expired.
scripts/mint-svid.sh "spiffe://$TD/operator/kubernetes-admin" "$work/as-short" 1m
as "$work/as-short" summary >/dev/null || fail "a fresh one-minute certificate was refused" ""
ok "a fresh one-minute certificate works"

section "database"
# Postgres's socket, as its superuser: only someone who may exec into the
# pod gets this far, which is how the test looks inside.
db() { k -n drawbridge-system exec drawbridge-db-0 -c postgres -- "$@"; }
dbsql() { db psql -qAtX -U postgres -d drawbridge -c "$1"; }
# tcp_as USER [DIR]: sign in over TCP from inside the pod, with the SVID in
# DIR if given, checking Postgres's certificate and name (verify-full).
tcp_as() {
  local conn="host=drawbridge-db.drawbridge-system.svc hostaddr=127.0.0.1 dbname=drawbridge user=$1 connect_timeout=5"
  if [[ -n "${2:-}" ]]; then
    k -n drawbridge-system exec -i drawbridge-db-0 -c postgres -- sh -c 'umask 077 && mkdir -p /tmp/probe && cat > /tmp/probe/svid.pem' <"$2/svid.pem"
    k -n drawbridge-system exec -i drawbridge-db-0 -c postgres -- sh -c 'umask 077 && cat > /tmp/probe/svid_key.pem' <"$2/svid_key.pem"
    conn="$conn sslmode=verify-full sslrootcert=/certs/svid_bundle.pem sslcert=/tmp/probe/svid.pem sslkey=/tmp/probe/svid_key.pem"
  else
    conn="$conn sslmode=require"
  fi
  db psql -w -qAtX "$conn" -c 'SELECT current_user'
}
# A request first: the pool closes connections after 40 s here.
api summary >/dev/null
api_sessions=$(dbsql "SELECT DISTINCT a.usename || ' ' || s.version || ' ' || s.client_dn FROM pg_stat_activity a
  JOIN pg_stat_ssl s USING (pid) WHERE a.backend_type = 'client backend' AND a.usename <> 'postgres'")
if [[ -z "$api_sessions" ]] || grep -Eqv "^drawbridge_api TLSv1\.3 .*CN=drawbridge-api\.drawbridge-system\.svc(/|$)" <<<"$api_sessions"; then
  fail "the API's sessions are not all drawbridge_api over TLS 1.3 with its certificate" "$api_sessions"
fi
ok "the API signs in as drawbridge_api, over TLS 1.3, with its SVID"
owners=$(dbsql "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'public'")
[[ "$owners" == drawbridge ]] || fail "the schema is not all drawbridge's" "$owners"
ok "the schema belongs to drawbridge, which only the migrations Job signs in as"
once "the API's role cannot change the schema" refused "permission denied" \
  dbsql "SET ROLE drawbridge_api; CREATE TABLE probe (x int)"
once "a plain TCP connection is refused" refused "no encryption" \
  db psql -w "host=127.0.0.1 dbname=drawbridge user=drawbridge_api sslmode=disable" -c 'SELECT 1'
once "TLS without a client certificate is refused" refused "requires a valid client certificate" tcp_as drawbridge_api
once "the superuser cannot sign in over the network" refused "no pg_hba.conf entry" tcp_as postgres
scripts/mint-svid.sh "spiffe://$TD/operator/db-probe" "$work/as-dbprobe" 10m
once "an SVID from SPIRE without the API's name is refused" refused "certificate authentication failed" \
  tcp_as drawbridge_api "$work/as-dbprobe"
# A known limit, kept here so the docs stay true: Postgres reads the CN,
# not the SPIFFE ID, so another ID registered with the API's DNS name gets
# the API's role. Only someone who may create SPIRE registrations can do
# this (docs/DESIGN.md, threat model).
scripts/mint-svid.sh "spiffe://$TD/operator/db-probe" "$work/as-dbprobe" 10m drawbridge-api.drawbridge-system.svc
out=$(tcp_as drawbridge_api "$work/as-dbprobe" 2>&1) || true
[[ "$out" == drawbridge_api ]] || fail "the CN-only binding no longer holds; update docs/DESIGN.md" "$out"
ok "(known limit) another ID with the API's DNS name gets the API's role"
db rm -rf /tmp/probe

section "failure"
# Each webhook replica has its own verdict cache, so this runs with one:
# the next admission must meet the cache that saw the last.
k -n drawbridge-system scale deployment/drawbridge-webhook --replicas=1 >/dev/null
wait_pods drawbridge-webhook 1
check "a pod is admitted while Drawbridge is up" admits t-warm "$REPO@$SIGNED"
answered=$SECONDS # the API's last answer about this image
k -n drawbridge-system scale deployment/drawbridge-api --replicas=0 >/dev/null
k -n drawbridge-system wait --for=delete pod -l app=drawbridge-api --timeout=120s >/dev/null
cached_admit() { admits t-cached "$REPO@$SIGNED" && grep -qF "decided from verdicts up to" <<<"$out"; }
once "with Drawbridge down, a pod judged within the minute is decided from the cache, and told so" cached_admit
audit=$(docker exec "$CLUSTER-control-plane" cat /var/log/kubernetes/audit/audit.log)
cached_events=$(grep -F '"t-cached"' <<<"$audit" || true)
grep -qF '"gate.drawbridge.dev/verdicts":"cache"' <<<"$cached_events" \
  || fail "the API server audit log does not mark the admission decided from the cache" ""
ok "the API server audit log marks it as decided from the cache"
((SECONDS - answered < 61)) && sleep $((61 - (SECONDS - answered)))
once "a minute after the API's last answer, the same pod is denied (fail closed)" \
  denies "could not decide" t-down "$REPO@$SIGNED"
k -n drawbridge-system scale deployment/drawbridge-api --replicas=2 >/dev/null
k -n drawbridge-system rollout status deployment/drawbridge-api --timeout=120s >/dev/null
k -n drawbridge-system scale deployment/drawbridge-webhook --replicas=2 >/dev/null
k -n drawbridge-system rollout status deployment/drawbridge-webhook --timeout=120s >/dev/null
check "and admitted again once it is back" admits t-up "$REPO@$SIGNED"
start_forward # the API pods are new ones

section "replicas"
ready=$(k -n drawbridge-system get deployment drawbridge-api -o jsonpath='{.status.readyReplicas}')
[[ "$ready" == 2 ]] || fail "want two ready API replicas, have ${ready:-0}" ""
ok "two API replicas are ready"
# Admissions run all through this, while one API pod is evicted, as
# kubectl drain would. Every one must get a verdict from the API itself:
# one decided from the cache would mean the API failed it.
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
rm -f "$work/stop"
(
  while [[ ! -e "$work/stop" ]]; do
    if try_pod t-replica "$REPO@$SIGNED" && [[ "$rc" -eq 0 ]]; then echo admitted
    elif grep -qF "could not decide" <<<"$out"; then echo undecided
    else echo "other: $out"; fi
  done >"$work/replica-admissions"
) &
admissions=$!
sleep 3
read -r first second <<<"$(k -n drawbridge-system get pods -l app=drawbridge-api -o jsonpath='{.items[*].metadata.name}')"
evict "$first" || fail "the first API pod could not be evicted" "$out"
ok "one API pod may be evicted"
if evict "$second"; then fail "the disruption budget let the second API pod be evicted too" "$out"; fi
grep -qF "disruption budget" <<<"$out" || fail "the second eviction was refused, but not by the disruption budget" "$out"
ok "the disruption budget refuses to evict the other while the first is replaced"
k -n drawbridge-system wait --for=delete "pod/$first" --timeout=120s >/dev/null
wait_ready drawbridge-api 2
sleep 5
touch "$work/stop"
wait "$admissions"
admitted=$(grep -c '^admitted$' "$work/replica-admissions" || true)
undecided=$(grep -c '^undecided$' "$work/replica-admissions" || true)
other=$(grep -c '^other' "$work/replica-admissions" || true)
from_cache=$(cache_uses_since "$since")
echo "  ($admitted admitted, $undecided could not decide, $other otherwise denied, $from_cache from the cache)"
[[ $undecided -eq 0 && $other -eq 0 && $from_cache -eq 0 && $admitted -gt 0 ]] \
  || fail "admissions failed while an API pod was replaced" "$(grep -v '^admitted$' "$work/replica-admissions" | head -3)"
ok "every admission got a verdict from the API while one of its pods was replaced"

# Postgres is one instance: how long the gate is without it, and that the
# API reconnects by itself. Pods judged in the last minute are decided
# from the webhooks' caches meanwhile; the rest are denied.
old_db=$(k -n drawbridge-system get pod drawbridge-db-0 -o jsonpath='{.metadata.uid}')
down_at=$SECONDS
k -n drawbridge-system delete pod drawbridge-db-0 --wait=false >/dev/null
# Only an answer after the old Postgres is gone counts.
until uid=$(k -n drawbridge-system get pod drawbridge-db-0 -o jsonpath='{.metadata.uid}' 2>/dev/null) &&
  [[ -n "$uid" && "$uid" != "$old_db" ]]; do
  ((SECONDS - down_at < 120)) || fail "Postgres was not replaced" ""
  sleep 0.5
done
until api verdict "$SIGNED" >/dev/null 2>&1; do
  ((SECONDS - down_at < 240)) || fail "verdicts did not come back within 4 minutes of Postgres restarting" ""
  sleep 1
done
ok "with Postgres restarted, verdicts came back after $((SECONDS - down_at)) s, with no API restart"
restarts=$(k -n drawbridge-system get pods -l app=drawbridge-api \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.restartCount}{" "}{end}{end}')
[[ "$restarts" =~ ^(0 )+$ ]] || fail "an API container restarted while Postgres was down" "$restarts"
start_forward

section "rotation"
# The API's and the webhook's SVIDs live two minutes and are renewed at
# half that. For four minutes, admissions keep coming; every one must get
# a verdict. A wrongful "could not decide" here would be a pooled
# connection still using a certificate that has since expired.
serial_before=$(api_serial) || fail "cannot read the API's certificate" "$(cat "$work/forward.log")"
db_serial_before=$(db_serial) || fail "cannot read Postgres's certificate" ""
reloads_before=$(reloads)
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
end=$((SECONDS + 240))
admitted=0 undecided=0 other=0
while ((SECONDS < end)); do
  if try_pod t-rotate "$REPO@$SIGNED" && [[ "$rc" -eq 0 ]]; then
    admitted=$((admitted + 1))
  elif grep -qF "could not decide" <<<"$out"; then
    undecided=$((undecided + 1))
  else
    other=$((other + 1))
  fi
  sleep 2
done
from_cache=$(cache_uses_since "$since")
echo "  ($admitted admitted, $undecided could not decide, $other otherwise denied, $from_cache from the cache)"
[[ $undecided -eq 0 && $other -eq 0 && $from_cache -eq 0 && $admitted -gt 0 ]] \
  || fail "admissions failed while certificates rotated" "$undecided could not decide, $other other, $from_cache from the cache, last: $out"
ok "every admission got a verdict from the API while certificates rotated"
while IFS='=' read -r pod after; do
  before=$(grep "^$pod=" <<<"$reloads_before" | cut -d= -f2)
  [[ $((after - ${before:-0})) -ge 3 ]] \
    || fail "$pod reloaded its identity $((after - ${before:-0})) times while admissions ran, want at least 3" ""
done <<<"$(reloads)"
ok "each webhook replica reloaded its identity at least three times meanwhile"
serial_after=$(api_serial) || fail "cannot read the API's certificate" "$(cat "$work/forward.log")"
[[ -n "$serial_before" && "$serial_before" != "$serial_after" ]] \
  || fail "the API presents the same certificate as four minutes ago" "$serial_before"
db_serial_after=$(db_serial) || fail "cannot read Postgres's certificate" ""
[[ -n "$db_serial_before" && "$db_serial_before" != "$db_serial_after" ]] \
  || fail "Postgres presents the same certificate as four minutes ago" "$db_serial_before"
restarts=$(k -n drawbridge-system get pods -l 'app in (drawbridge-api,drawbridge-webhook,drawbridge-db)' \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.restartCount}{" "}{end}{end}')
[[ "$restarts" =~ ^(0 )+$ ]] || fail "a container restarted to pick up a certificate" "$restarts"
ok "the API's and Postgres's certificates rotated with no restart"
# Postgres checks a client certificate only when a connection opens, so
# the API retires its connections at a third of the SVID's lifetime. Every
# one open now must carry a certificate the API was issued while this ran
# ("identity reloaded" in its log) and that has not expired.
api summary >/dev/null # so at least one connection is open
conn_serials=$(dbsql "SELECT s.client_serial FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid)
  WHERE a.usename = 'drawbridge_api'")
stale=$(k -n drawbridge-system logs -l app=drawbridge-api -c api --tail=-1 | python3 -I -c '
import datetime, json, sys
issued = {}
for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get("msg") == "identity reloaded":
        issued[int(e["serial"], 16)] = datetime.datetime.fromisoformat(e["not_after"].replace("Z", "+00:00"))
now = datetime.datetime.now(datetime.timezone.utc)
for s in sys.argv[1].split():
    if int(s) not in issued or issued[int(s)] <= now:
        print(s)
' "$conn_serials")
[[ -n "$conn_serials" && -z "$stale" ]] \
  || fail "API connections whose certificate is expired or not from this run" "connections: $conn_serials; stale: $stale"
ok "every API connection to Postgres carries a current certificate ($(wc -w <<<"$conn_serials" | tr -d ' ') open)"
refused_at_handshake "the one-minute certificate, now expired, is refused" "$work/as-short"

section "metrics"
PROM_ID=spiffe://$TD/ns/monitoring/sa/prometheus
scripts/mint-svid.sh "$PROM_ID" "$work/as-prom" 10m
# Fresh ones: those minted under "identities" may have expired by now.
scripts/mint-svid.sh "$WEBHOOK_ID" "$work/as-webhook" 10m
scripts/mint-svid.sh "spiffe://$TD/operator/intruder" "$work/as-intruder" 10m
out=$(scrape "$work/as-prom" drawbridge-api.drawbridge-system.svc 8443 18445 2>&1) ||
  fail "the scraper cannot read the API's metrics" "$out"
grep -qF 'drawbridge_http_requests_total{route="POST /v1/verdicts",code="200"}' <<<"$out" ||
  fail "the API's metrics do not count verdict requests" "$out"
promtool check metrics <<<"$out" || fail "the API's metrics do not pass promtool check metrics" "$out"
ok "the scraper reads the API's metrics, and they pass promtool"
once "the scraper may not read findings" refused "may not call GET /v1/summary" as "$work/as-prom" summary
once "the webhook's identity may not read the API's metrics" refused "may not call GET /metrics" \
  scrape "$work/as-webhook" drawbridge-api.drawbridge-system.svc 8443 18445
out=$(webhook_metrics "$work/as-prom" 2>&1) || fail "the scraper cannot read the webhook's metrics" "$out"
grep -qF 'drawbridge_webhook_admissions_total{decision="deny",mode="enforce"}' <<<"$out" ||
  fail "the webhooks' metrics do not count denials" "$out"
# The API was down in "failure" above: those were verdicts not given.
grep -qE '^drawbridge_webhook_verdict_requests_total\{result="error"\} [1-9]' <<<"$out" ||
  fail "the webhooks' metrics do not count the verdicts they could not get" "$out"
ok "the scraper reads every webhook replica's metrics, which count denials and failed verdict requests"
once "an identity not on the webhook's metrics allowlist is refused" refused "forbidden" webhook_metrics "$work/as-intruder"

section "network"
# A pod with no SPIFFE identity, in Drawbridge's own namespace.
cat <<EOF | k apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: netprobe, namespace: drawbridge-system, labels: {app: netprobe}}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: probe
      image: $CURL
      command: [sleep, "600"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    - name: nc
      image: $BUSYBOX
      command: [sleep, "600"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
k -n drawbridge-system wait --for=condition=Ready pod/netprobe --timeout=120s >/dev/null
# curl's exit code tells the two refusals apart: 28 is a timeout (the
# network policy dropped it), 35 or 56 a TLS handshake the server refused.
probe() {
  if out=$(k -n drawbridge-system exec netprobe -c probe -- \
    curl -sS -k --connect-timeout 3 -m 5 https://drawbridge-api:8443/healthz 2>&1); then rc=0; else rc=$?; fi
}
probe
[[ $rc -eq 28 ]] || fail "a pod that is not the webhook reached the API (curl exit $rc)" "$out"
ok "a pod that is not the webhook cannot reach the API"
if out=$(k -n drawbridge-system exec netprobe -c nc -- nc -z -w 3 drawbridge-db 5432 2>&1); then
  fail "a pod that is not the API reached Postgres" "$out"
fi
ok "a pod that is not the API cannot reach Postgres"
if out=$(k -n drawbridge-system exec netprobe -c probe -- \
  curl -sS -k --connect-timeout 3 -m 5 -o /dev/null https://kubernetes.default.svc/version 2>&1); then rc=0; else rc=$?; fi
[[ $rc -eq 28 ]] || fail "a pod that is not the inventory reporter reached the Kubernetes API (curl exit $rc)" "$out"
ok "a pod that is not the inventory reporter cannot reach the Kubernetes API"
if out=$(k -n drawbridge-system exec netprobe -c probe -- \
  curl -sS -k --connect-timeout 3 -m 5 https://drawbridge-webhook-metrics:9443/metrics 2>&1); then rc=0; else rc=$?; fi
[[ $rc -eq 28 ]] || fail "a pod outside the monitoring namespace reached the webhook's metrics port (curl exit $rc)" "$out"
ok "a pod outside the monitoring namespace cannot reach the webhook's metrics port"
# The network policies key on labels, so the same pod labelled as the
# webhook gets through them. It still has no certificate, so the API
# refuses it at the handshake: the label buys a TCP connection, nothing more.
k -n drawbridge-system label pod netprobe app=drawbridge-webhook --overwrite >/dev/null
reach_but_refused() { probe; [[ $rc -eq 35 || $rc -eq 56 ]]; }
check "labelled as the webhook it gets through the network policy, and the API refuses its handshake" \
  reach_but_refused
# And copying the label does not get it an identity: SPIRE issues the
# webhook's only to pods running as the webhook's service account.
cat <<EOF | k apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: impostor, namespace: drawbridge-system, labels: {app: drawbridge-webhook}}
spec:
  serviceAccountName: default
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  initContainers:
    - name: spiffe-helper
      image: $(k -n drawbridge-system get deployment drawbridge-webhook -o jsonpath='{.spec.template.spec.initContainers[0].image}')
      restartPolicy: Always
      args: [-config, /etc/helper/helper.conf]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: workload-api, mountPath: /spiffe-workload-api, readOnly: true}
        - {name: certs, mountPath: /certs}
        - {name: helper-conf, mountPath: /etc/helper, readOnly: true}
  containers:
    - name: main
      image: $BUSYBOX
      command: [sleep, "600"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
  volumes:
    - {name: workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}
    - {name: certs, emptyDir: {medium: Memory}}
    - {name: helper-conf, configMap: {name: spiffe-helper}}
EOF
no_identity() { out=$(k -n drawbridge-system logs impostor -c spiffe-helper 2>&1); grep -qi "no identity issued" <<<"$out"; }
check "a pod with the webhook's label but another service account gets no identity from SPIRE" no_identity
# The reporter's policy lets it reach the Kubernetes API and nothing else
# outside the namespace. The same probe, labelled as the reporter:
k -n drawbridge-system label pod netprobe app=drawbridge-inventory --overwrite >/dev/null
reach() { # URL: rc is curl's exit code; 28 means the policy dropped it
  if out=$(k -n drawbridge-system exec netprobe -c probe -- curl -sS -k --connect-timeout 3 -m 5 -o /dev/null "$1" 2>&1); then rc=0; else rc=$?; fi
}
kube_api() { reach https://kubernetes.default.svc/version; [[ $rc -eq 0 ]]; }
check "labelled as the inventory reporter it reaches the Kubernetes API" kube_api
reach https://1.1.1.1/
[[ $rc -eq 28 ]] || fail "labelled as the inventory reporter it reached the internet (curl exit $rc)" "$out"
if out=$(k -n drawbridge-system exec netprobe -c nc -- nc -z -w 3 drawbridge-db 5432 2>&1); then
  fail "labelled as the inventory reporter it reached Postgres" "$out"
fi
ok "but not the internet, or Postgres"
# Both probes carry the webhook's label, so they are in its Service: the
# kube-apiserver would send them admissions, which they refuse.
k -n drawbridge-system delete pod netprobe impostor --wait=true >/dev/null

section "limits"
# Identities not in policy/identities.json share one small budget, checked
# before the role check, so a flood from them is cut off before it becomes
# a flood of authz.denied events in the audit log.
scripts/mint-svid.sh "spiffe://$TD/operator/flooder" "$work/as-flooder" 5m
start_forward
flood() {
  local i
  for i in $(seq 40); do
    curl -sS -o /dev/null -D "$work/flood-$i.headers" -w '%{http_code}\n' \
      --cert "$work/as-flooder/svid.pem" --key "$work/as-flooder/svid_key.pem" \
      --cacert "$work/as-flooder/bundle.pem" \
      --resolve drawbridge-api.drawbridge-system.svc:18445:127.0.0.1 \
      https://drawbridge-api.drawbridge-system.svc:18445/v1/summary
  done
}
codes=$(flood | sort | uniq -c)
by_role=$(awk '$2 == 403 {print $1}' <<<"$codes")
by_budget=$(awk '$2 == 429 {print $1}' <<<"$codes")
[[ -n "$by_budget" && $((${by_role:-0} + by_budget)) -eq 40 ]] ||
  fail "40 quick requests from an unlisted identity were not cut off" "$codes"
ok "a flood from an unlisted identity is cut off with 429 ($by_budget of 40)"
grep -qi '^retry-after: [1-9]' "$work"/flood-*.headers || fail "no 429 said when to retry" "$codes"
ok "and a 429 says when to retry"
flooder_events=$(api audit events --kind authz.denied | grep -c "operator/flooder" || true)
[[ "$flooder_events" -eq "${by_role:-0}" ]] ||
  fail "the audit log has $flooder_events refusals of the flooder, want ${by_role:-0}" "$codes"
ok "only the requests within the budget reached the role check and the audit log ($flooder_events)"

section "inventory"
INVENTORY_ID=spiffe://$TD/ns/drawbridge-system/sa/drawbridge-inventory
# The reporter's service account may list pods, in every namespace, and
# do nothing else.
inventory_sa=system:serviceaccount:drawbridge-system:drawbridge-inventory
[[ "$(k auth can-i list pods -A --as "$inventory_sa" || true)" == yes ]] || fail "the reporter cannot list pods" ""
for action in "get pods" "watch pods" "list secrets" "get secrets" "create pods" "delete pods" "create pods/exec" "list configmaps"; do
  # shellcheck disable=SC2086 # a verb and a resource, two words
  [[ "$(k auth can-i $action -A --as "$inventory_sa" 2>/dev/null || true)" == no ]] || fail "the reporter may $action" ""
done
ok "the reporter's service account may list pods, and none of the other actions checked"
scripts/mint-svid.sh "$INVENTORY_ID" "$work/as-inventory" 10m
once "the reporter's identity can read nothing from the API" refused "403" as "$work/as-inventory" summary

# in_inventory DIGEST NAMESPACE: the API lists DIGEST as running in
# NAMESPACE, as the reporter said. not_in_inventory DIGEST: it does not.
in_inventory() {
  out=$(api inventory --limit 500 --json) && python3 -c '
import json, sys
digest, namespace, reporter = sys.argv[1:]
sys.exit(0 if any(i["digest"] == digest and namespace in i["namespaces"] and i["reporter"] == reporter
                  for i in json.load(sys.stdin)["images"]) else 1)' "$1" "$2" "$INVENTORY_ID" <<<"$out"
}
not_in_inventory() { out=$(api inventory --limit 500 --json) && ! grep -qF "$1" <<<"$out"; }
check "the inventory lists the digest the break-glass pod runs, in its namespace, from the reporter" \
  in_inventory "$OLDER" e2e

# The blind spot it closes. Every scan of that digest is made eight days
# old, past the seven-day scan age, as if nobody had rescanned it.
dbsql "UPDATE scans SET received_at = received_at - interval '8 days'
  WHERE id IN (SELECT scan_id FROM scan_assets WHERE digest = '$OLDER')" >/dev/null
# findings_total N [ARGS]: the default listing of that release has N findings (or more than 0 for +).
findings_total() {
  local want=$1; shift
  out=$(api findings --asset "$REPO@$OLDER" --json "$@") && python3 -c '
import json, sys
total, want = json.load(sys.stdin)["total"], sys.argv[1]
sys.exit(0 if (total > 0 if want == "+" else total == int(want)) else 1)' "$want" <<<"$out"
}
once "while it runs, a release not scanned within the scan age keeps its findings in view" findings_total +
stale_running() { out=$(api inventory --state stale --json) && grep -qF "$OLDER" <<<"$out"; }
once "and the inventory lists it as stale: one to rescan" stale_running
summary_counts() {
  out=$(api summary --json) && python3 -c '
import json, sys
s = json.load(sys.stdin)
sys.exit(0 if s["running_stale"] >= 1 and s["inventory_reported_at"] else 1)' <<<"$out"
}
once "the summary counts it among running images not scanned within the scan age" summary_counts
k -n e2e delete pod breakglass --wait=true >/dev/null
check "once the pod is gone, the next report drops the digest" not_in_inventory "$OLDER"
once "and the old release's findings leave the default view" findings_total 0
once "they are still there with --include-stale" findings_total + --include-stale

section "audit log"
# Last, because it ends by tampering with the log. Everything above was
# recorded as it happened; these checks find a few of those events.
events=$(api audit events)
check_event "a deploy denial is recorded with the webhook as actor and the pod, deployer and admission UID" \
  "e['kind'] == 'admission.denied' and e['subject'] == 'pod e2e/t-kev' and e['actor'] == '$WEBHOOK_ID'
   and d['user'] == 'kubernetes-admin' and len(d['uid']) == 36 and d['dry_run']
   and d['denied'][0]['digest'] == '$OLDER' and 'known exploited' in d['denied'][0]['reasons'][0]"
check_event "a pod admitted in audit mode is recorded as would_deny" \
  "e['kind'] == 'admission.would_deny' and e['subject'] == 'pod e2e/breakglass' and d['mode'] == 'audit'
   and not d['dry_run']"
check_event "a refused call is recorded with the caller and the route" \
  "e['kind'] == 'authz.denied' and e['actor'] == '$WEBHOOK_ID' and e['subject'] == 'GET /v1/summary'"
check_event "a scan upload is recorded with its uploader" \
  "e['kind'] == 'scan.ingested' and e['actor'] == 'spiffe://$TD/operator/kubernetes-admin' and d['findings'] > 0"
check_event "loading the waiver file is recorded" "e['kind'] == 'waivers.file_synced' and d['entries'] > 0"
check_event "a digest that stopped running is recorded, with the reporter as actor" \
  "e['kind'] == 'inventory.changed' and e['actor'] == '$INVENTORY_ID' and '$OLDER' in d['removed_digests']"

anchor="$work/audit-anchor.json"
out=$(api audit verify --anchor "$anchor" 2>&1) || fail "the audit log does not verify" "$out"
ok "every hash in the audit log verifies, and the head is saved as the anchor"
once "the API's role cannot change an event" refused "permission denied" \
  dbsql "SET ROLE drawbridge_api; UPDATE audit_events SET subject = 'x' WHERE seq = 1"
once "or delete one" refused "permission denied" dbsql "SET ROLE drawbridge_api; DELETE FROM audit_events WHERE seq = 1"
once "the schema's owner is stopped by the append-only trigger" refused "append-only" \
  dbsql "SET ROLE drawbridge; DELETE FROM audit_events WHERE seq = 1"

# The superuser can switch the triggers off. Tamper-evident, not
# tamper-proof: what it can do to the table, verification shows.
find_event "e['kind'] == 'admission.denied' and e['subject'] == 'pod e2e/t-kev'"
target=$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["seq"])' "$out")
dbsql "SET session_replication_role = replica;
  UPDATE audit_events SET details = '{\"edited\":true}' WHERE seq = $target" >/dev/null
once "one event edited by the superuser fails verification, at that event" \
  refused "BROKEN at seq $target: its hash does not match" api audit verify
# A careful rewrite recomputes every hash from there on, under the chain's
# lock so nothing is appended meanwhile. Without an anchor it passes.
dbsql "SET session_replication_role = replica;
DO \$\$ DECLARE r record; prev bytea; BEGIN
  PERFORM pg_advisory_xact_lock(727003);
  SELECT hash INTO prev FROM audit_events WHERE seq = $target - 1;
  FOR r IN SELECT * FROM audit_events WHERE seq >= $target ORDER BY seq LOOP
    UPDATE audit_events SET prev_hash = prev,
      hash = audit_hash(r.seq, audit_time(r.at), r.kind, r.actor, r.request_id, r.subject, r.details, prev)
      WHERE seq = r.seq RETURNING hash INTO prev;
  END LOOP;
END \$\$" >/dev/null
out=$(api audit verify 2>&1) || fail "a consistent rewrite should pass without an anchor" "$out"
grep -qF "a log rewritten as a whole would also pass" <<<"$out" || fail "verify without an anchor does not warn" "$out"
ok "(known limit) a consistent rewrite passes without an anchor, and verify says so"
anchor_seq=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["seq"])' "$anchor")
once "with the anchor saved before it, the rewrite fails" \
  refused "BROKEN at seq $anchor_seq: it differs from the anchor" api audit verify --anchor "$anchor"

printf '\nall %d checks passed\n' "$passed"
