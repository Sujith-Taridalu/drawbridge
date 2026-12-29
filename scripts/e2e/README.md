# End-to-end fixtures

Used by `scripts/e2e-kind.sh`. None of this is real scan or feed data.

- `trivy-*.json` are hand-written Trivy reports that the script uploads
  for real image digests, to put Drawbridge in a known state: no findings,
  a critical finding scored above the limit, and that plus a known
  exploited one. They describe packages the images do not contain.
  Anyone with the API token can do the same, which is why the threat
  model lists forged scans.
- `epss.csv` gives the two CVEs EPSS scores chosen to land on either side
  of the policy (CVE-2023-38545 at 0.9 scores 94.5 with CVSS 9.8). KEV
  comes from `samples/feeds/kev-sample.json`, which lists CVE-2021-44228.
- `replay.py` sets up the signature replay test in a local registry.
