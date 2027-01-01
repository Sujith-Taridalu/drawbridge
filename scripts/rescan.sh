#!/usr/bin/env bash
# Rescans every image that pods in the cluster are running, so running
# images stay inside the scan age and their findings stay in the default
# view. Run it daily (the scan age is 7 days). Drawbridge also keeps
# running digests in view from its inventory, but only while the reporter
# reports; a rescan is what gives them fresh evidence for the gate.
#
#   scripts/rescan.sh
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=${CLUSTER:-drawbridge}
exempt=" kube-system kube-public kube-node-lease local-path-storage cosign-system spire-mgmt drawbridge-system "

images=$(kubectl --context "kind-$cluster" get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{range .spec.initContainers[*]}{.image}{" "}{end}{range .spec.containers[*]}{.image}{" "}{end}{range .spec.ephemeralContainers[*]}{.image}{" "}{end}{"\n"}{end}' |
  while read -r ns refs; do
    [[ "$exempt" == *" $ns "* ]] && continue
    for ref in $refs; do echo "$ref"; done
  done | grep '@sha256:' | sort -u || true)

if [[ -z "$images" ]]; then
  echo "rescan: no digest-pinned images running outside the exempt namespaces"
  exit 0
fi
for ref in $images; do
  echo "rescan: $ref"
  SKIP_ENRICH=1 scripts/import-image.sh "$ref"
done
args=()
[[ -n "${EPSS_FILE:-}" ]] && args+=(--epss-file "$EPSS_FILE")
[[ -n "${KEV_FILE:-}" ]] && args+=(--kev-file "$KEV_FILE")
scripts/gate-api.sh enrich ${args[@]+"${args[@]}"}
