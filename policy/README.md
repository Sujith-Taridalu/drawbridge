# Waivers

`waivers.json` is the one list of accepted risks. CI loads it into each
run's database before the gate (`drawbridge waivers-load`), and the
cluster's Drawbridge loads the same file (`make gate-waivers`), so the two
gates cannot disagree about what is waived.

An entry:

```json
{
  "key": "W-0001",
  "repository": "ghcr.io/sujith-taridalu/drawbridge",
  "kind": "vulnerability",
  "vuln_id": "CVE-2026-12345",
  "component": "libssl3",
  "owner": "Sujith",
  "reason": "No fixed package in Debian 13 yet; not reachable: the API makes no outbound TLS calls.",
  "granted": "2026-12-29",
  "expires": "2027-01-28"
}
```

Rules the API enforces when the file is loaded:

- `kind` is `vulnerability`, `misconfiguration` or `code`. Secrets cannot
  be waived: rotate them.
- `expires` is at most 90 days after `granted`, and `granted` is not in the
  future. Dates are midnight UTC. A waiver covers a critical finding only
  if it runs 30 days or less.
- A waiver only excuses a score above the limit. A known exploited (KEV)
  finding, a secret or an unscored finding fails whatever the file says.
- `key` is permanent. To change a waiver, give the new one a new key and
  remove the old entry. Removing an entry revokes it; a revoked key cannot
  be reused.

How the file is protected today: a change reaches `main` only through a
pull request whose required checks pass, and git history records who
changed it. This repository has one maintainer and requires no approvals,
so nobody else reviews the change. A team would add a `CODEOWNERS` entry
for this directory and require code-owner approval; without required
approvals, `CODEOWNERS` enforces nothing.
