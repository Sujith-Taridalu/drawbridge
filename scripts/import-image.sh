#!/usr/bin/env bash
# Scans an image with Trivy and records the scan in the cluster's
# Drawbridge, keyed by the image's digest, then rescores open findings. A
# pod can use the image once the scan is in and within policy.
#
# Needs: trivy, and the cluster from scripts/gate-up.sh.
#
#   scripts/import-image.sh ghcr.io/sujith-taridalu/drawbridge@sha256:...
#   EPSS_FILE=... KEV_FILE=... scripts/import-image.sh REF    offline feeds
#   SKIP_ENRICH=1 scripts/import-image.sh REF                  score later
set -euo pipefail
cd "$(dirname "$0")/.."

ref=${1:?usage: $0 IMAGE@sha256:...}
if ! [[ "$ref" =~ ^[^@[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "import-image: $ref is not pinned by digest; the gate judges digests, so scan one" >&2
  exit 2
fi
digest=${ref##*@}
repo=${ref%@*}
# Drop a tag, which follows the last colon after the last slash.
last=${repo##*/}
[[ "$last" == *:* ]] && repo=${repo%:*}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The scanners must match what --scanners claims, or a missing scan would
# look like a clean one.
trivy image --quiet --scanners vuln,secret --format json --output "$work/trivy.json" "$ref"
scripts/gate-api.sh upload "$work/trivy.json" --source trivy --asset "$repo" --digest "$digest" \
  --scanners vuln,secret --idempotency-key "import-${digest:7:16}-$(date +%s)"

if [[ -z "${SKIP_ENRICH:-}" ]]; then
  args=()
  [[ -n "${EPSS_FILE:-}" ]] && args+=(--epss-file "$EPSS_FILE")
  [[ -n "${KEV_FILE:-}" ]] && args+=(--kev-file "$KEV_FILE")
  scripts/gate-api.sh enrich ${args[@]+"${args[@]}"}
fi
