"""The ``drawbridge`` command.

    drawbridge upload --source trivy --scanners vuln,secret report.json
    drawbridge scan ID
    drawbridge enrich
    drawbridge findings --min-risk 80
    drawbridge summary
    drawbridge inventory [--state unscanned|stale|current]
    drawbridge gate
    drawbridge verdict sha256:...
    drawbridge waivers-load [--commit SHA] policy/waivers.json
    drawbridge waive --repository ghcr.io/acme/web --kind vulnerability --vuln-id CVE-... \
        --component openssl --owner NAME --reason "..." --expires 2027-01-31
    drawbridge waivers [--all]
    drawbridge revoke ID
    drawbridge audit verify --anchor ~/drawbridge-anchor.json
    drawbridge audit head
    drawbridge audit events [--after SEQ] [--kind admission.denied]
    drawbridge sonar-export --organization ORG --project KEY --output sonar.json
    drawbridge image-digest image.tar
    drawbridge sbom-label sbom.cdx.json --image ghcr.io/acme/web --digest sha256:...

Exit codes: 0 success, 1 the gate, a digest check or the audit log's
verification failed, 2 something went wrong (bad input, an API or feed
error). CI can then tell "blocked by
policy" from "could not decide", and both stop the pipeline.

The CLI talks to the API over mutual TLS only. It proves who it is with an
X.509-SVID named by DRAWBRIDGE_SVID_CERT, DRAWBRIDGE_SVID_KEY and
DRAWBRIDGE_SVID_BUNDLE (scripts/dev-pki.sh makes one for development,
scripts/gate-api.sh mints one for the kind cluster), and checks that the
server is DRAWBRIDGE_API_ID. DRAWBRIDGE_API_SERVER_NAME names the
certificate to expect when the URL's host is not the API's own name, as
through a port-forward. What the CLI may do is decided by the API, from
policy/identities.json.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .audit import ChainBroken, load_anchor, save_anchor, verify
from .client import APIError, Client, Identity
from .enrich import build_enrichment, collect_cves
from .feeds import FeedError, load_epss, load_kev
from .oci import OCIError, label_sbom, manifest_digest
from .sonar import SONARCLOUD_URL, SonarError, export_issues

ENRICH_BATCH_SIZE = 1000


def _client(args: argparse.Namespace) -> Client:
    return Client(args.url, Identity.from_env(), args.api_id, server_name=args.server_name)


def cmd_upload(args: argparse.Namespace) -> int:
    report = Path(args.file).read_bytes()
    result = _client(args).upload_scan(
        args.source,
        report,
        idempotency_key=args.idempotency_key,
        asset=args.asset,
        scanners=args.scanners,
        digest=args.digest,
    )
    if result["duplicate"]:
        print(f"scan {result['scan_id']} was already ingested with this idempotency key; nothing changed")
    else:
        print(
            f"scan {result['scan_id']}: {result['findings']} findings on {result['assets']} asset(s), "
            f"covering {', '.join(result['covered']) or 'nothing recorded'}: "
            f"{result['new']} new, {result['reopened']} reopened, {result['resolved']} resolved"
        )
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    s = _client(args).scan(args.id)
    print(f"scan {s['scan_id']}: {s['source']}, received {s['received_at']}")
    print(f"uploaded by: {s.get('uploaded_by') or 'unknown (before identities were recorded)'}")
    print(f"findings:    {s['findings']} on {s['assets']} asset(s), covering {', '.join(s['covered']) or 'nothing recorded'}")
    print(f"changes:     {s['new']} new, {s['reopened']} reopened, {s['resolved']} resolved")
    return 0


def cmd_enrich(args: argparse.Namespace) -> int:
    client = _client(args)
    # EPSS scores change daily, so every open finding is re-scored each run.
    findings = list(client.iter_findings(status="open"))
    if not findings:
        print("no open findings to enrich")
        return 0

    kev = load_kev(args.kev_file)
    epss = load_epss(collect_cves(findings), args.epss_file)
    enrichments = [build_enrichment(f, kev, epss) for f in findings]

    if args.dry_run:
        json.dump(enrichments, sys.stdout, indent=2)
        print()
        return 0

    updated = 0
    for start in range(0, len(enrichments), ENRICH_BATCH_SIZE):
        updated += client.enrich(enrichments[start : start + ENRICH_BATCH_SIZE])
    on_kev = sum(1 for e in enrichments if e["kev"])
    with_epss = sum(1 for e in enrichments if e["epss"] is not None)
    print(f"enriched {updated} findings: {on_kev} known exploited, {with_epss} with an EPSS score")
    return 0


def _truncate(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def _days_left(sla_due: str | None, now: datetime) -> str:
    if not sla_due:
        return "-"
    seconds = (datetime.fromisoformat(sla_due) - now).total_seconds()
    if seconds < 0:
        return f"{math.ceil(-seconds / 86400)}d late"
    return f"{math.ceil(seconds / 86400)}d"


def cmd_findings(args: argparse.Namespace) -> int:
    page = _client(args).findings_page(
        limit=args.limit,
        status=args.status,
        severity=args.severity,
        asset=args.asset,
        source=args.source,
        cve=args.cve,
        min_risk=args.min_risk,
        kev="true" if args.kev else None,
        stale="include" if args.include_stale else None,
    )
    if args.json:
        json.dump(page, sys.stdout, indent=2)
        print()
        return 0

    now = datetime.now(timezone.utc)
    rows = [("ID", "RISK", "SEV", "KEV", "EPSS", "DUE", "VULNERABILITY", "COMPONENT", "ASSET")]
    for f in page["findings"]:
        rows.append((
            str(f["id"]),
            "-" if f.get("risk_score") is None else f"{f['risk_score']:.1f}",
            f["severity"],
            "yes" if f["kev"] else "",
            "-" if f.get("epss") is None else f"{f['epss']:.3f}",
            _days_left(f.get("sla_due"), now) if f["status"] == "open" else "fixed",
            _truncate(f["vuln_id"], 26),
            _truncate(f["component"], 24),
            _truncate(f["asset"], 40),
        ))
    _print_table(rows)
    print(f"\n{len(page['findings'])} of {page['total']} findings")
    return 0


def _print_table(rows: list[tuple[str, ...]]) -> None:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())


def _risk(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f}"


def _print_verdict_findings(verdict: dict) -> None:
    if verdict["violations"]:
        rows = [("ID", "RISK", "SEV", "VULNERABILITY", "COMPONENT", "ASSET", "WHY")]
        for v in verdict["violations"]:
            rows.append((
                str(v["finding_id"]),
                _risk(v.get("risk_score")),
                v["severity"],
                _truncate(v["vuln_id"], 26),
                _truncate(v["component"], 24),
                _truncate(v["asset"], 40),
                ", ".join(v["reasons"]),
            ))
        _print_table(rows)
        print()
    # Waived findings are shown, not hidden: a waiver is a decision someone
    # should be able to see being used.
    if verdict["waived"]:
        rows = [("WAIVED", "RISK", "VULNERABILITY", "COMPONENT", "ASSET", "BY", "EXPIRES")]
        for w in verdict["waived"]:
            rows.append((
                str(w["finding_id"]),
                _risk(w.get("risk_score")),
                _truncate(w["vuln_id"], 26),
                _truncate(w["component"], 24),
                _truncate(w["asset"], 40),
                w["waiver"],
                w["expires"][:10],
            ))
        _print_table(rows)
        print()


def cmd_gate(args: argparse.Namespace) -> int:
    # The policy lives in the API (internal/policy), shared with the deploy
    # gate. This command only asks for the verdict and prints it.
    result = _client(args).verdict()
    verdict, policy = result["verdict"], result["policy"]
    _print_verdict_findings(verdict)
    print(
        f"gate: {verdict['checked']} open findings checked against max risk {policy['max_risk']:g} "
        f"(KEV, secrets and unscored findings always fail): "
        f"{len(verdict['violations'])} break it, {len(verdict['waived'])} waived"
    )
    return 0 if verdict["allowed"] else 1


def cmd_verdict(args: argparse.Namespace) -> int:
    result = _client(args).verdicts(args.digests)
    denied = 0
    for v in result["verdicts"]:
        print(f"{v['digest']}: {'allowed' if v['allowed'] else 'denied'}")
        for reason in v["reasons"]:
            print(f"  - {reason}")
        for w in v["waived"]:
            print(f"  waived: {w['vuln_id']} in {w['component'] or '-'} by {w['waiver']} until {w['expires'][:10]}")
        # Image verdicts list a few waived findings and count them all.
        if (more := v.get("waived_count", len(v["waived"])) - len(v["waived"])) > 0:
            print(f"  waived: and {more} more")
        denied += not v["allowed"]
    return 1 if denied else 0


_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _instant(value: Any) -> Any:
    """Turn a YYYY-MM-DD date into midnight UTC; leave anything else for the API to judge."""
    if isinstance(value, str) and _DATE_ONLY.match(value):
        return value + "T00:00:00Z"
    return value


_MAX_WAIVER_FILE_BYTES = 1024 * 1024
_COMMIT = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})?$")


def cmd_waivers_load(args: argparse.Namespace) -> int:
    path = Path(args.file)
    commit = args.commit or ""
    if not _COMMIT.match(commit):
        raise ValueError(f"--commit must be a full git commit hash, got {commit!r}")
    if path.stat().st_size > _MAX_WAIVER_FILE_BYTES:
        raise ValueError(f"{path} is larger than {_MAX_WAIVER_FILE_BYTES} bytes")
    doc = json.loads(path.read_text())
    if not isinstance(doc, dict) or not isinstance(doc.get("waivers"), list):
        raise ValueError(f'{path}: expected {{"waivers": [...]}}')
    entries = []
    for i, entry in enumerate(doc["waivers"]):
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: waivers[{i}] is not an object")
        # Every other field goes to the API as written, so a misspelled
        # field is refused there rather than silently dropped here.
        entries.append({**entry, "granted": _instant(entry.get("granted")), "expires": _instant(entry.get("expires"))})
    result = _client(args).load_waiver_file(entries, commit=commit)
    print(f"{path}: {result['created']} created, {result['unchanged']} unchanged, "
          f"{result['revoked']} revoked (no longer in the file)")
    # Waivers keep the commit they first arrived in; "" means unknown.
    print(f"new waivers recorded as from commit {commit}" if commit else
          "no commit recorded (scripts/waiver-commit.sh names it when the file is committed and unchanged)")
    return 0


def cmd_waive(args: argparse.Namespace) -> int:
    waiver = _client(args).create_waiver({
        "repository": args.repository,
        "kind": args.kind,
        "vuln_id": args.vuln_id,
        "component": args.component,
        "owner": args.owner,
        "reason": args.reason,
        "expires": _instant(args.expires),
    })
    print(f"waiver {waiver['id']}: {waiver['vuln_id']} in {waiver['component'] or '-'} on {waiver['repository']} "
          f"until {waiver['expires'][:10]}")
    print("ad-hoc waivers bypass review; record lasting ones in policy/waivers.json")
    return 0


def cmd_waivers(args: argparse.Namespace) -> int:
    ws = _client(args).waivers(include_inactive=args.all)
    rows = [("ID", "KEY", "REPOSITORY", "VULNERABILITY", "COMPONENT", "OWNER", "EXPIRES", "STATE")]
    for w in ws:
        state = "active" if w["active"] else ("revoked" if w.get("revoked_at") else "expired")
        rows.append((
            str(w["id"]),
            w.get("key") or "-",
            _truncate(w["repository"], 40),
            _truncate(w["vuln_id"], 26),
            _truncate(w["component"], 24) or "-",
            _truncate(w["owner"], 20),
            w["expires"][:10],
            state,
        ))
    _print_table(rows)
    print(f"\n{len(ws)} waivers")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    w = _client(args).revoke_waiver(args.id)
    print(f"waiver {w['id']} revoked")
    if w.get("key"):
        print(f"remove {w['key']} from policy/waivers.json too, or the next load will refuse the file")
    return 0


def cmd_sonar_export(args: argparse.Namespace) -> int:
    export = export_issues(
        args.sonar_url,
        os.environ.get("SONAR_TOKEN", ""),
        args.organization,
        args.project,
        branch=args.branch,
        pull_request=args.pull_request,
    )
    # Written whole or not at all: a half-written file is a partial export.
    out = Path(args.output)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(export))
    os.replace(tmp, out)
    print(f"wrote {export['total']} issues to {out}")
    return 0


def cmd_image_digest(args: argparse.Namespace) -> int:
    digest = manifest_digest(args.file)
    if args.expect and digest != args.expect:
        print(f"drawbridge: {args.file} has manifest digest {digest}, "
              f"which does not match the expected {args.expect}", file=sys.stderr)
        return 1
    print(digest)
    return 0


_MAX_SBOM_BYTES = 64 * 1024 * 1024


def cmd_sbom_label(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if path.stat().st_size > _MAX_SBOM_BYTES:
        raise ValueError(f"{path} is larger than {_MAX_SBOM_BYTES} bytes")
    sbom = label_sbom(json.loads(path.read_text()), args.image, args.digest)
    # Rewritten whole or not at all, like sonar-export.
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(sbom))
    os.replace(tmp, path)
    print(f"{path}: describes {args.image}@{args.digest}")
    return 0


def cmd_audit_verify(args: argparse.Namespace) -> int:
    """Recompute every hash in the audit log, and check it still passes through the anchor.

    The anchor is the head this command saw last time, kept in a file
    outside the cluster: without one, a log rewritten from the start with
    consistent hashes would pass. On success the anchor moves to the new head.
    """
    client = _client(args)
    path = Path(args.anchor).expanduser() if args.anchor else None
    anchor = load_anchor(path) if path else None
    head = client.audit_head()
    try:
        result = verify(client.iter_audit(), anchor)
    except ChainBroken as exc:
        print(f"audit log BROKEN at {exc}")
        return 1
    if not isinstance(head.get("seq"), int) or result.head.seq < head["seq"]:
        print(f"audit log BROKEN: the listing ends at seq {result.head.seq}, but the head is {head.get('seq')}")
        return 1
    print(f"ok: {result.events} events, head seq {result.head.seq} {result.head.hash}")
    if path is None:
        print("drawbridge: no --anchor, so a log rewritten as a whole would also pass", file=sys.stderr)
        return 0
    if anchor is None:
        print(f"no anchor yet: {path} now holds the head; keep it outside the cluster")
    else:
        print(f"the anchor at seq {anchor.seq} is still in the chain")
    save_anchor(path, result.head)
    return 0


def cmd_audit_head(args: argparse.Namespace) -> int:
    print(json.dumps(_client(args).audit_head()))
    return 0


def cmd_audit_events(args: argparse.Namespace) -> int:
    for event in _client(args).iter_audit(after=args.after):
        if args.kind is None or event.get("kind") == args.kind:
            print(json.dumps(event))
    return 0


def _age(when: str | None, now: datetime) -> str:
    if not when:
        return "never"
    days = (now - datetime.fromisoformat(when)).total_seconds() / 86400
    return "today" if days < 1 else f"{math.floor(days)}d ago"


def cmd_inventory(args: argparse.Namespace) -> int:
    page = _client(args).inventory_page(limit=args.limit, state=args.state)
    if args.json:
        json.dump(page, sys.stdout, indent=2)
        print()
    else:
        _print_inventory(page)
    return 0


def _print_inventory(page: dict) -> None:
    now = datetime.now(timezone.utc)
    rows = [("STATE", "SCANNED", "PODS", "NAMESPACES", "DIGEST", "REPOSITORY")]
    for img in page["images"]:
        namespaces = ",".join(img["namespaces"])
        if img["namespace_count"] > len(img["namespaces"]):
            namespaces += f" +{img['namespace_count'] - len(img['namespaces'])}"
        rows.append((
            img["state"],
            _age(img.get("scanned_at"), now),
            str(img["pods"]),
            _truncate(namespaces, 30),
            img["digest"][:19],
            _truncate(img["repositories"][0] if img["repositories"] else "-", 48),
        ))
    _print_table(rows)
    print(f"\n{len(page['images'])} of {page['total']} running digests; unscanned and stale ones need a scan "
          f"(scripts/import-image.sh REPOSITORY@DIGEST)")


def cmd_summary(args: argparse.Namespace) -> int:
    s = _client(args).summary(stale="include" if args.include_stale else None)
    if args.json:
        json.dump(s, sys.stdout, indent=2)
        print()
        return 0
    by_severity = ", ".join(f"{n} {sev}" for sev, n in s["open_by_severity"].items() if n)
    print(f"open:            {s['open']} ({by_severity or 'none'})")
    print(f"known exploited: {s['open_kev']}")
    print(f"past deadline:   {s['overdue']}")
    print(f"not yet scored:  {s['unenriched']}")
    print(f"affected assets: {s['affected_assets']}")
    print(f"resolved:        {s['resolved']}")
    if s.get("stale_image_assets"):
        print(f"stale images:    {s['stale_image_assets']} not scanned within the scan age and not running, left out above "
              f"(drawbridge findings --include-stale)")
    if "running_images" in s and not args.include_stale:
        if s.get("inventory_reported_at") is None:
            print("running images:  unknown: no inventory of running digests has been reported")
        else:
            print(f"running images:  {s['running_images']}, of which {s['running_unscanned']} never scanned and "
                  f"{s['running_stale']} not within the scan age (drawbridge inventory)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="drawbridge", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"drawbridge {__version__}")
    parser.add_argument(
        "--url",
        default=os.environ.get("DRAWBRIDGE_API_URL", "https://localhost:8443"),
        help="API base URL, https only (default: $DRAWBRIDGE_API_URL or https://localhost:8443)",
    )
    parser.add_argument(
        "--api-id",
        default=os.environ.get("DRAWBRIDGE_API_ID", ""),
        help="the SPIFFE ID the API must present (default: $DRAWBRIDGE_API_ID)",
    )
    parser.add_argument(
        "--server-name",
        default=os.environ.get("DRAWBRIDGE_API_SERVER_NAME") or None,
        help="DNS name the API's certificate must have, if not the URL's host (default: $DRAWBRIDGE_API_SERVER_NAME)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    upload = sub.add_parser("upload", help="send a scanner report to the API")
    upload.add_argument("file", help="report file as the scanner wrote it")
    upload.add_argument("--source", required=True, choices=["trivy", "sonarqube", "nessus"])
    upload.add_argument("--idempotency-key", help="unique ID for this upload, such as a CI run ID; makes retries safe")
    upload.add_argument(
        "--asset",
        help="name of the scanned asset, for reports that do not name it usefully "
        "(a clean SonarQube export, or trivy fs/config of a relative path such as .)",
    )
    upload.add_argument(
        "--scanners",
        help="for trivy, required: the value of trivy's --scanners flag for this report, "
        "such as vuln,secret (trivy image and fs) or misconfig (trivy config)",
    )
    upload.add_argument(
        "--digest",
        help="for a trivy image report: the image's registry manifest digest (sha256:...); needed when "
        "trivy scanned a local image or OCI layout, whose report holds only the config digest",
    )
    upload.set_defaults(func=cmd_upload)

    scan = sub.add_parser("scan", help="show one scan and who uploaded it")
    scan.add_argument("id", type=int)
    scan.set_defaults(func=cmd_scan)

    enrich = sub.add_parser("enrich", help="score open findings with EPSS and CISA KEV data")
    enrich.add_argument("--kev-file", help="read the KEV catalog from this JSON file instead of cisa.gov")
    enrich.add_argument("--epss-file", help="read EPSS scores from this CSV (or .csv.gz) instead of the FIRST API")
    enrich.add_argument("--dry-run", action="store_true", help="print the scores without saving them")
    enrich.set_defaults(func=cmd_enrich)

    findings = sub.add_parser("findings", help="list findings, riskiest first")
    findings.add_argument("--status", choices=["open", "resolved", "all"], default="open")
    findings.add_argument("--severity", help="comma-separated: critical,high,medium,low,info")
    findings.add_argument("--asset")
    findings.add_argument("--source", choices=["trivy", "sonarqube", "nessus"])
    findings.add_argument("--cve")
    findings.add_argument("--min-risk", type=float)
    findings.add_argument("--kev", action="store_true", help="only known exploited vulnerabilities")
    findings.add_argument("--include-stale", action="store_true",
                          help="include image digests not scanned within the scan age (old releases)")
    findings.add_argument("--limit", type=int, default=25)
    findings.add_argument("--json", action="store_true")
    findings.set_defaults(func=cmd_findings)

    inventory = sub.add_parser("inventory", help="list the image digests the cluster runs, the ones to rescan first")
    inventory.add_argument("--state", choices=["unscanned", "stale", "current"])
    inventory.add_argument("--limit", type=int, default=50)
    inventory.add_argument("--json", action="store_true")
    inventory.set_defaults(func=cmd_inventory)

    summary = sub.add_parser("summary", help="show headline counts")
    summary.add_argument("--include-stale", action="store_true",
                         help="count image digests not scanned within the scan age too")
    summary.add_argument("--json", action="store_true")
    summary.set_defaults(func=cmd_summary)

    gate = sub.add_parser("gate", help="fail when an open finding breaks the API's policy")
    gate.set_defaults(func=cmd_gate)

    verdict = sub.add_parser("verdict", help="ask the deploy gate about image digests")
    verdict.add_argument("digests", nargs="+", metavar="DIGEST", help="sha256:...")
    verdict.set_defaults(func=cmd_verdict)

    load = sub.add_parser("waivers-load", help="make the API's file waivers match a reviewed waiver file")
    load.add_argument("file", help="policy/waivers.json")
    load.add_argument("--commit", help="the git commit the file is in, recorded on the waivers it creates "
                      "(scripts/waiver-commit.sh FILE prints it, or nothing if the file is edited or untracked)")
    load.set_defaults(func=cmd_waivers_load)

    waive = sub.add_parser("waive", help="record an ad-hoc waiver (needs the waiver-admin role; prefer policy/waivers.json)")
    waive.add_argument("--repository", required=True, help="image repository without tag or digest")
    waive.add_argument("--kind", required=True, choices=["vulnerability", "misconfiguration", "code"])
    waive.add_argument("--vuln-id", required=True)
    waive.add_argument("--component", default="")
    waive.add_argument("--owner", required=True, help="who accepts the risk (the API also records the caller)")
    waive.add_argument("--reason", required=True)
    waive.add_argument("--expires", required=True, help="YYYY-MM-DD (midnight UTC), at most 90 days away")
    waive.set_defaults(func=cmd_waive)

    waivers = sub.add_parser("waivers", help="list waivers")
    waivers.add_argument("--all", action="store_true", help="include expired and revoked waivers")
    waivers.set_defaults(func=cmd_waivers)

    revoke = sub.add_parser("revoke", help="revoke a waiver now")
    revoke.add_argument("id", type=int)
    revoke.set_defaults(func=cmd_revoke)

    audit = sub.add_parser("audit", help="read and verify the audit log (needs the auditor role)")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    audit_verify = audit_sub.add_parser("verify", help="recompute every hash; exit 1 if the log was changed")
    audit_verify.add_argument("--anchor", help="file holding the head from the last check; created if missing, "
                              "moved to the new head on success. Keep it outside the cluster.")
    audit_verify.set_defaults(func=cmd_audit_verify)
    audit_head = audit_sub.add_parser("head", help="print the latest event's seq and hash, to keep elsewhere")
    audit_head.set_defaults(func=cmd_audit_head)
    audit_events = audit_sub.add_parser("events", help="print events, one JSON object per line")
    audit_events.add_argument("--after", type=int, default=0, help="start after this sequence number")
    audit_events.add_argument("--kind", help="only events of this kind, such as admission.denied")
    audit_events.set_defaults(func=cmd_audit_events)

    export = sub.add_parser("sonar-export", help="write every SonarQube issue of a project to one file")
    export.add_argument("--sonar-url", default=SONARCLOUD_URL, help=f"SonarQube base URL (default {SONARCLOUD_URL})")
    export.add_argument("--organization", required=True)
    export.add_argument("--project", required=True, help="project key")
    which = export.add_mutually_exclusive_group()
    which.add_argument("--branch")
    which.add_argument("--pull-request")
    export.add_argument("--output", required=True)
    export.set_defaults(func=cmd_sonar_export)

    digest = sub.add_parser("image-digest", help="print the manifest digest of an OCI image tarball")
    digest.add_argument("file")
    digest.add_argument("--expect", help="exit 1 unless the digest is exactly this")
    digest.set_defaults(func=cmd_image_digest)

    sbom = sub.add_parser("sbom-label", help="name the image a CycloneDX SBOM describes (rewrites the file)")
    sbom.add_argument("file")
    sbom.add_argument("--image", required=True, help="repository without tag or digest, e.g. ghcr.io/acme/web")
    sbom.add_argument("--digest", required=True, help="the image's manifest digest (sha256:...)")
    sbom.set_defaults(func=cmd_sbom_label)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (APIError, FeedError, SonarError, OCIError, ValueError, OSError) as exc:
        print(f"drawbridge: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
