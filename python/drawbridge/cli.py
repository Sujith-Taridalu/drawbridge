"""The ``drawbridge`` command.

    drawbridge upload --source trivy --scanners vuln,secret report.json
    drawbridge enrich
    drawbridge findings --min-risk 80
    drawbridge summary

The API token is read from the DRAWBRIDGE_API_TOKEN environment variable and
is deliberately not a command-line flag: flags are visible to every user on
the machine through the process list and are saved in shell history.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .client import APIError, Client
from .enrich import build_enrichment, collect_cves
from .feeds import FeedError, load_epss, load_kev

ENRICH_BATCH_SIZE = 1000


def _client(args: argparse.Namespace) -> Client:
    return Client(args.url, os.environ.get("DRAWBRIDGE_API_TOKEN", ""))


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
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    print(f"\n{len(page['findings'])} of {page['total']} findings")
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    s = _client(args).summary()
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
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="drawbridge", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"drawbridge {__version__}")
    parser.add_argument(
        "--url",
        default=os.environ.get("DRAWBRIDGE_URL", "http://127.0.0.1:8080"),
        help="API base URL (default: $DRAWBRIDGE_URL or http://127.0.0.1:8080)",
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
    findings.add_argument("--limit", type=int, default=25)
    findings.add_argument("--json", action="store_true")
    findings.set_defaults(func=cmd_findings)

    summary = sub.add_parser("summary", help="show headline counts")
    summary.add_argument("--json", action="store_true")
    summary.set_defaults(func=cmd_summary)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (APIError, FeedError, ValueError, OSError) as exc:
        print(f"drawbridge: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
