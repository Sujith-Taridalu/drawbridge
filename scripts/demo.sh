#!/usr/bin/env bash
# Walks through the finding lifecycle using the sample reports.
#
# Needs: the API running, DRAWBRIDGE_API_TOKEN exported, and the CLI
# installed (pip install -e ./python). Uses the offline feed snapshots in
# samples/feeds so it works without internet access.
set -euo pipefail
cd "$(dirname "$0")/.."

# A fresh key per run, so the demo can be repeated.
run_id="demo-$(date +%s)"

step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

step "1. Upload a Trivy scan of a container image"
drawbridge upload --source trivy samples/trivy-nginx.json --idempotency-key "$run_id-trivy"

step "2. Upload it again with the same idempotency key: nothing changes"
drawbridge upload --source trivy samples/trivy-nginx.json --idempotency-key "$run_id-trivy"

step "3. Upload a SonarQube export and a Nessus host scan"
drawbridge upload --source sonarqube samples/sonarqube-issues.json
drawbridge upload --source nessus samples/lab-scan.nessus

step "4. Before scoring: every finding is waiting for a risk score"
drawbridge summary

step "5. Score every open finding with EPSS and CISA KEV data"
drawbridge enrich --kev-file samples/feeds/kev-sample.json --epss-file samples/feeds/epss-sample.csv

step "6. The work queue, riskiest first"
drawbridge findings

step "7. The image is rebuilt with patches and scanned again"
drawbridge upload --source trivy samples/trivy-nginx-rebuilt.json --idempotency-key "$run_id-rebuilt"

step "8. Four findings are resolved without anyone closing a ticket"
drawbridge summary
