#!/usr/bin/env bash
# Walks through the finding lifecycle using the sample reports.
#
# Needs: the API running against an empty database (make run), the CLI's
# identity in the environment (. scripts/dev-env.sh), and the CLI installed
# (pip install -e ./python). Uses the offline feed snapshots in
# samples/feeds so it works without internet access.
#
#   ./scripts/demo.sh            refuses a database that already has findings
#   ./scripts/demo.sh --force    runs anyway
set -euo pipefail
cd "$(dirname "$0")/.."

force=false
case "${1:-}" in
  "") ;;
  --force) force=true ;;
  *) echo "usage: $0 [--force]" >&2; exit 2 ;;
esac

# Step 5 scores every open finding with the sample feeds, which would
# overwrite live EPSS and KEV data on a database that is in real use. This
# is a guard against an easy mistake, not a security control: any identity
# with the uploader and prioritizer roles can call the API directly.
existing=$(drawbridge summary --json | python3 -c 'import json, sys; s = json.load(sys.stdin); print(s["open"] + s["resolved"])')
if [ "$existing" -gt 0 ] && [ "$force" != true ]; then
  echo "demo: the API already holds $existing findings; step 5 would rescore all of them" >&2
  echo "demo: with the offline sample feeds. Use an empty database, or pass --force." >&2
  exit 1
fi

# A fresh key per run, so the demo can be repeated.
run_id="demo-$(date +%s)"

step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

step "1. Upload a Trivy scan of a container image"
# Trivy's report does not say which scanners ran, so the upload says it.
first=$(drawbridge upload --source trivy samples/trivy-nginx.json --scanners vuln,misconfig,secret \
  --idempotency-key "$run_id-trivy")
echo "$first"
first_scan=$(sed -n 's/^scan \([0-9]*\):.*/\1/p' <<<"$first")

step "2. Upload it again with the same idempotency key: nothing changes"
drawbridge upload --source trivy samples/trivy-nginx.json --scanners vuln,misconfig,secret \
  --idempotency-key "$run_id-trivy"

step "3. Upload a SonarQube export and a Nessus host scan"
drawbridge upload --source sonarqube samples/sonarqube-issues.json
drawbridge upload --source nessus samples/lab-scan.nessus

step "4. Before scoring: every finding is waiting for a risk score"
drawbridge summary

step "5. Score every open finding with EPSS and CISA KEV data"
drawbridge enrich --kev-file samples/feeds/kev-sample.json --epss-file samples/feeds/epss-sample.csv

step "6. The work queue, riskiest first"
drawbridge findings

step "7. The image is rebuilt with patches: a new digest, so a new release"
drawbridge upload --source trivy samples/trivy-nginx-rebuilt.json --scanners vuln,misconfig,secret \
  --idempotency-key "$run_id-rebuilt"
drawbridge findings --asset "registry.example.com/web/nginx@sha256:$(printf 'b%.0s' $(seq 64))"
# Images are tracked by digest. Scanning the new release does not resolve
# the old one's findings: nothing in the old image was fixed, and it may
# still be running. They leave the default view once the old digest has
# not been scanned for 7 days (drawbridge findings --include-stale).

step "8. The hard-coded password is fixed: resolved without anyone closing a ticket"
drawbridge upload --source sonarqube samples/sonarqube-issues-fixed.json
drawbridge summary

step "9. Every scan records the identity that uploaded it"
drawbridge scan "$first_scan"

step "10. Every change above is in a hash-chained audit log: check it"
# The first check saves the head to the anchor file, the second confirms
# the chain still passes through it. Outside a demo, keep the anchor
# somewhere the API, its database and the cluster cannot write.
anchor="$(mktemp -d)/audit-anchor.json"
drawbridge audit verify --anchor "$anchor"
drawbridge audit verify --anchor "$anchor"
drawbridge audit events --kind scan.ingested | tail -n 1
