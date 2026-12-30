#!/usr/bin/env bash
# Starts the deploy gate on a local kind cluster: Drawbridge (Postgres, API,
# webhook) in drawbridge-system, sigstore policy-controller in cosign-system,
# the webhook configuration, the signature policy, the namespace-label
# policy, and the reviewed waivers from policy/waivers.json.
#
# Safe to run again: it keeps the database, the token and the password,
# rebuilds the image from this checkout, and renews the webhook's
# certificate when it has less than a week left.
#
# Needs: docker, kind, kubectl, helm, openssl, and the CLI (pip install -e ./python).
#
#   scripts/gate-up.sh
#   CLUSTER=name scripts/gate-up.sh              another cluster
#   REGISTRY_CA=ca.crt scripts/gate-up.sh        also trust this CA for registries (the e2e test)
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=${CLUSTER:-drawbridge}
k() { kubectl --context "kind-$cluster" "$@"; }
step() { printf '\n== %s\n' "$1"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

step "cluster $cluster"
if ! grep -qx "$cluster" <<<"$(kind get clusters 2>/dev/null)"; then
  kind create cluster --name "$cluster" --config deploy/kind/kind.yaml --wait 120s
fi

step "image"
# Built from this checkout and loaded into the node; drawbridge-system is
# exempt from the signature check, so an unsigned local build can run the
# gate. The signed release images predate the webhook binary.
image="drawbridge-local:$(git rev-parse --short HEAD)"
[[ -z "$(git status --porcelain)" ]] || image="drawbridge-local:dirty-$(date +%s)"
docker build -q -t "$image" . >/dev/null
kind load docker-image "$image" --name "$cluster"

step "drawbridge-system"
sed "s|DRAWBRIDGE_IMAGE|$image|g" deploy/kind/drawbridge.yaml | k apply -f - >/dev/null

# Secrets are made once, from openssl rand, and never printed. Files rather
# than --from-literal keep them out of the process list.
umask 077
if ! k -n drawbridge-system get secret drawbridge-db >/dev/null 2>&1; then
  password=$(openssl rand -hex 24)
  printf '%s' "$password" > "$work/password"
  printf 'postgres://drawbridge:%s@drawbridge-db.drawbridge-system.svc:5432/drawbridge?sslmode=disable' "$password" > "$work/url"
  k -n drawbridge-system create secret generic drawbridge-db \
    --from-file=password="$work/password" --from-file=url="$work/url" >/dev/null
fi
if ! k -n drawbridge-system get secret drawbridge-api >/dev/null 2>&1; then
  openssl rand -hex 32 | tr -d '\n' > "$work/token"
  k -n drawbridge-system create secret generic drawbridge-api --from-file=token="$work/token" >/dev/null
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
k -n drawbridge-system rollout status deployment/drawbridge-api --timeout=180s
k -n drawbridge-system rollout status deployment/drawbridge-webhook --timeout=180s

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

step "waivers"
scripts/gate-api.sh waivers-load policy/waivers.json

step "ready"
echo "mode: $mode. Next: scripts/import-image.sh IMAGE@sha256:... to scan an image into Drawbridge,"
echo "scripts/gate-api.sh summary to query it, scripts/gate-mode.sh to change mode."
