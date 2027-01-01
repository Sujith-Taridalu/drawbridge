#!/usr/bin/env bash
# Starts the deploy gate on a local kind cluster: SPIRE in spire-mgmt,
# Drawbridge (Postgres, API, webhook, inventory reporter) in drawbridge-system, sigstore
# policy-controller in cosign-system, the webhook configuration, the
# signature policy, the namespace-label policy, and the reviewed waivers
# from policy/waivers.json.
#
# Safe to run again: it keeps the database, rebuilds the image from this
# checkout, migrates the schema, renews the webhook's serving certificate
# when it has less than a week left, and restarts the API when
# policy/identities.json changed.
#
# Needs: docker, kind, kubectl, helm, openssl, and the CLI (pip install -e ./python).
#
#   scripts/gate-up.sh
#   CLUSTER=name scripts/gate-up.sh              another cluster
#   REGISTRY_CA=ca.crt scripts/gate-up.sh        also trust this CA for registries (the e2e test)
#   SVID_TTL=2m scripts/gate-up.sh               SVID lifetime for the API and webhook (default 1h)
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=${CLUSTER:-drawbridge}
svid_ttl=${SVID_TTL:-1h}
if ! [[ $svid_ttl =~ ^[0-9]+[mh]$ ]]; then
  echo "gate-up: SVID_TTL must be minutes or hours, such as 2m or 1h" >&2
  exit 2
fi
k() { kubectl --context "kind-$cluster" "$@"; }
step() { printf '\n== %s\n' "$1"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

step "cluster $cluster"
if ! grep -qx "$cluster" <<<"$(kind get clusters 2>/dev/null)"; then
  kind create cluster --name "$cluster" --config deploy/kind/kind.yaml --wait 120s
fi

step "SPIRE"
# Installed first: the API and the webhook cannot start without an SVID.
# spire-mgmt is exempt from both admission webhooks, like cosign-system:
# the gate's identities come from SPIRE, so SPIRE must be able to restart
# without the gate.
helm --kube-context "kind-$cluster" upgrade --install spire-crds spire-crds \
  --repo https://spiffe.github.io/helm-charts-hardened --version 0.6.1 \
  -n spire-mgmt --create-namespace --wait >/dev/null
helm --kube-context "kind-$cluster" upgrade --install spire spire \
  --repo https://spiffe.github.io/helm-charts-hardened --version 0.31.2 \
  -n spire-mgmt -f deploy/kind/spire-values.yaml --wait --timeout 5m >/dev/null
sed "s|SVID_TTL|$svid_ttl|" deploy/kind/spire-identities.yaml | k apply -f - >/dev/null
echo "SVIDs for the API and the webhook live $svid_ttl"

step "image"
# Built from this checkout and loaded into the node; drawbridge-system is
# exempt from the signature check, so an unsigned local build can run the
# gate. The signed release images predate the webhook binary.
image="drawbridge-local:$(git rev-parse --short HEAD)"
[[ -z "$(git status --porcelain)" ]] || image="drawbridge-local:dirty-$(date +%s)"
docker build -q -t "$image" . >/dev/null
kind load docker-image "$image" --name "$cluster"

step "drawbridge-system"
# A database made before certificate sign-in has a password superuser and
# neither of the two roles, and initdb's scripts never run on it again.
if k -n drawbridge-system get secret drawbridge-db >/dev/null 2>&1; then
  echo "gate-up: this cluster's database predates certificate sign-in (it has the drawbridge-db password Secret);" >&2
  echo "gate-up: delete the cluster (make gate-down) and run this again" >&2
  exit 1
fi
k create namespace drawbridge-system --dry-run=client -o yaml | k apply -f - >/dev/null
# The two roles, made by initdb when the data directory is new.
k -n drawbridge-system create configmap drawbridge-db-init --from-file=roles.sql=internal/store/roles.sql \
  --dry-run=client -o yaml | k apply -f - >/dev/null
# The inventory reporter's NetworkPolicy names the Kubernetes API by the
# address behind the kubernetes Service, checked before it goes into YAML.
# Run this again if it changes (a recreated control-plane container).
read -r kube_endpoint_ip kube_endpoint_port <<<"$(k -n default get endpointslices -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[0].endpoints[0].addresses[0]} {.items[0].ports[0].port}')"
ipv4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
if ! [[ $kube_endpoint_ip =~ $ipv4 && $kube_endpoint_port =~ ^[0-9]{1,5}$ ]]; then
  echo "gate-up: cannot tell the Kubernetes API's address ($kube_endpoint_ip:$kube_endpoint_port)" >&2
  exit 1
fi
sed -e "s|DRAWBRIDGE_IMAGE|$image|g" -e "s|KUBE_API_ENDPOINT_IP|$kube_endpoint_ip|" -e "s|KUBE_API_ENDPOINT_PORT|$kube_endpoint_port|" \
  deploy/kind/drawbridge.yaml | k apply -f - >/dev/null

umask 077
# The API token of earlier versions: nothing reads it any more.
k -n drawbridge-system delete secret drawbridge-api --ignore-not-found >/dev/null

# Who may do what. The API reads it once, at start, so a change restarts it.
identities=$(k -n drawbridge-system create configmap drawbridge-identities \
  --from-file=identities.json=policy/identities.json --dry-run=client -o yaml | k apply -f -)
if [[ "$identities" == *configured* ]]; then
  echo "policy/identities.json changed: restarting the API"
  k -n drawbridge-system rollout restart deployment/drawbridge-api >/dev/null
fi

renew=true
if k -n drawbridge-system get secret drawbridge-webhook-tls -o jsonpath='{.data.tls\.crt}' 2>/dev/null | base64 -d > "$work/current.crt" \
  && [[ -s "$work/current.crt" ]] && openssl x509 -in "$work/current.crt" -noout -checkend 604800 >/dev/null; then
  renew=false
fi
if [[ "$renew" = true ]]; then
  echo "issuing a new webhook certificate"
  scripts/webhook-certs.sh "$work"
  k -n drawbridge-system create secret generic drawbridge-webhook-tls --type=kubernetes.io/tls \
    --from-file=tls.crt="$work/tls.crt" --from-file=tls.key="$work/tls.key" --from-file=ca.crt="$work/ca.crt" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n drawbridge-system rollout restart deployment/drawbridge-webhook >/dev/null
fi
ca_bundle=$(k -n drawbridge-system get secret drawbridge-webhook-tls -o jsonpath='{.data.ca\.crt}')

k -n drawbridge-system rollout status statefulset/drawbridge-db --timeout=180s

step "migrations"
# A Job runs once, so the last run is deleted and this one waited for. The
# API waits for the schema meanwhile, and is ready only after it.
k -n drawbridge-system delete job drawbridge-migrate --ignore-not-found --wait >/dev/null
sed "s|DRAWBRIDGE_IMAGE|$image|g" deploy/kind/migrate.yaml | k apply -f - >/dev/null
if ! k -n drawbridge-system wait --for=condition=complete job/drawbridge-migrate --timeout=180s >/dev/null; then
  k -n drawbridge-system logs job/drawbridge-migrate -c migrate >&2 || true
  echo "gate-up: the migrations did not complete" >&2
  exit 1
fi
k -n drawbridge-system logs job/drawbridge-migrate -c migrate | tail -1

k -n drawbridge-system rollout status deployment/drawbridge-api --timeout=180s
k -n drawbridge-system rollout status deployment/drawbridge-webhook --timeout=180s
k -n drawbridge-system rollout status deployment/drawbridge-inventory --timeout=180s

step "webhook configuration"
# Applied only once the webhook answers: with failurePolicy Fail, an
# unready webhook would block every pod it covers.
if k get validatingwebhookconfiguration drawbridge-gate >/dev/null 2>&1; then
  # Re-running must not undo a break-glass: keep the mode that is set.
  echo "kept: $(k get validatingwebhookconfiguration drawbridge-gate -o jsonpath='{.metadata.annotations.drawbridge\.dev/mode}') mode"
  k patch validatingwebhookconfiguration drawbridge-gate --type=json \
    -p "[{\"op\":\"replace\",\"path\":\"/webhooks/0/clientConfig/caBundle\",\"value\":\"$ca_bundle\"}]" >/dev/null
else
  sed "s|CA_BUNDLE|$ca_bundle|" deploy/kind/webhook.yaml | k apply -f - >/dev/null
fi

step "policy-controller"
# ${extra[@]+...} below: macOS ships bash 3.2, where an empty array is
# "unbound" under set -u.
extra=()
if [[ -n "${REGISTRY_CA:-}" ]]; then
  k create namespace cosign-system --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n cosign-system create configmap registry-ca --from-file=ca.crt="$REGISTRY_CA" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  extra=(--set webhook.registryCaBundle.name=registry-ca --set webhook.registryCaBundle.key=ca.crt)
fi
# Uninstall and install rather than upgrade: an upgrade fails on a field
# that policy-controller's own webhook manages (its namespaceSelector).
# Delete the policy while its controller still runs to clear the policy's
# finalizer; otherwise the uninstall hangs on the policy CRD.
if helm --kube-context "kind-$cluster" -n cosign-system status policy-controller >/dev/null 2>&1; then
  k delete clusterimagepolicies --all --wait --timeout=60s >/dev/null
  helm --kube-context "kind-$cluster" -n cosign-system uninstall policy-controller --wait >/dev/null
fi
helm --kube-context "kind-$cluster" install policy-controller policy-controller \
  --repo https://sigstore.github.io/helm-charts --version 0.10.8 \
  -n cosign-system --create-namespace -f deploy/kind/policy-controller-values.yaml ${extra[@]+"${extra[@]}"} --wait >/dev/null
# The chart's mutating webhook rewrites tags to digests on the way in. A
# tag would then pass the digest rule while naming whatever the tag pointed
# to at that moment; the gate asks deployers to pin digests themselves.
k delete mutatingwebhookconfiguration policy.sigstore.dev --ignore-not-found >/dev/null
mode=$(k get validatingwebhookconfiguration drawbridge-gate -o jsonpath='{.metadata.annotations.drawbridge\.dev/mode}')
cip_mode=enforce
[[ "$mode" = audit ]] && cip_mode=warn
# helm --wait returns when the pods are ready, which can be a moment
# before policy-controller's own admission webhook (it defaults and
# validates the policy) accepts connections. Retry, then give up loudly:
# without this policy no signature is checked.
applied=false
for _ in $(seq 30); do
  if sed "s|mode: enforce|mode: $cip_mode|" deploy/kind/cluster-image-policy.yaml | k apply -f - >/dev/null 2>"$work/cip.err"; then
    applied=true
    break
  fi
  sleep 2
done
if [[ "$applied" != true ]]; then
  cat "$work/cip.err" >&2
  echo "gate-up: could not apply the ClusterImagePolicy; signatures are NOT being checked" >&2
  exit 1
fi

step "namespace label policy"
labelled=$(k get namespaces -l webhooks.knative.dev/exclude -o name)
if [[ -n "$labelled" ]]; then
  echo "gate-up: these namespaces carry webhooks.knative.dev/exclude, which turns off signature checks:" >&2
  echo "$labelled" >&2
  echo "gate-up: remove the label (kubectl label namespace NAME webhooks.knative.dev/exclude-) and run again" >&2
  exit 1
fi
k apply -f deploy/kind/exclude-label-policy.yaml >/dev/null
# The API server enforces a new policy a few seconds after accepting it.
# Ready means the label is refused, so try it (a dry run changes nothing).
enforced=false
for _ in $(seq 30); do
  if ! k label namespace default webhooks.knative.dev/exclude=true --dry-run=server >/dev/null 2>&1; then
    enforced=true
    break
  fi
  sleep 1
done
if [[ "$enforced" != true ]]; then
  echo "gate-up: the label policy is not refusing the label; signature checks can be turned off per namespace" >&2
  exit 1
fi

step "waivers"
scripts/gate-api.sh waivers-load --commit "$(scripts/waiver-commit.sh policy/waivers.json)" policy/waivers.json

step "ready"
echo "mode: $mode. Next: scripts/import-image.sh IMAGE@sha256:... to scan an image into Drawbridge,"
echo "scripts/gate-api.sh summary to query it, scripts/gate-mode.sh to change mode."
