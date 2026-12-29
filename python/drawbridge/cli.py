"""The ``drawbridge`` command.

    drawbridge upload --source trivy --scanners vuln,secret report.json
    drawbridge enrich
    drawbridge findings --min-risk 80
    drawbridge summary
    drawbridge gate --max-risk 80 --fail-on-kev --fail-on-secret
    drawbridge sonar-export --organization ORG --project KEY --output sonar.json
    drawbridge image-digest image.tar
    drawbridge sbom-label sbom.cdx.json --image ghcr.io/acme/web --digest sha256:...

Exit codes: 0 success, 1 the gate or a digest check failed, 2 something
went wrong (bad input, an API or feed error). CI can then tell "blocked by
policy" from "could not decide", and both stop the pipeline.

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
from .oci import OCIError, label_sbom, manifest_digest
from .sonar import SONARCLOUD_URL, SonarError, export_issues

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
    _print_table(rows)
    print(f"\n{len(page['findings'])} of {page['total']} findings")
    return 0


def _print_table(rows: list[tuple[str, ...]]) -> None:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())


def _gate_reasons(finding: dict, max_risk: float, fail_on_kev: bool, fail_on_secret: bool) -> list[str]:
    """Why one open finding breaks the policy; empty if it does not."""
    reasons = []
    risk = finding.get("risk_score")
    # Fail closed: a gate that passed unscored findings would pass whenever
    # the prioritizer had not run.
    if risk is None:
        reasons.append("not scored")
    elif risk > max_risk:
        reasons.append(f"risk {risk:.1f} > {max_risk:g}")
    if fail_on_kev and finding.get("kev"):
        reasons.append("known exploited")
    # A leaked credential needs no exploit, so its score is beside the point:
    # a high-severity secret scores exactly 80 and would pass --max-risk 80.
    if fail_on_secret and finding.get("kind") == "secret":
        reasons.append("leaked secret")
    return reasons


def cmd_gate(args: argparse.Namespace) -> int:
    findings = list(_client(args).iter_findings(status="open"))
    broken = [
        (f, r) for f in findings if (r := _gate_reasons(f, args.max_risk, args.fail_on_kev, args.fail_on_secret))
    ]
    policy = f"max risk {args.max_risk:g}"
    if args.fail_on_kev:
        policy += ", fail on KEV"
    if args.fail_on_secret:
        policy += ", fail on secrets"
    if broken:
        rows = [("ID", "RISK", "SEV", "VULNERABILITY", "COMPONENT", "ASSET", "WHY")]
        for f, reasons in broken:
            rows.append((
                str(f["id"]),
                "-" if f.get("risk_score") is None else f"{f['risk_score']:.1f}",
                f["severity"],
                _truncate(f["vuln_id"], 26),
                _truncate(f["component"], 24),
                _truncate(f["asset"], 40),
                ", ".join(reasons),
            ))
        _print_table(rows)
        print()
    print(f"gate: {len(findings)} open findings checked against {policy}: {len(broken)} break it")
    return 1 if broken else 0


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


def _score(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not 0 <= value <= 100:
        raise argparse.ArgumentTypeError("a risk score is between 0 and 100")
    return value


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

    gate = sub.add_parser("gate", help="fail when an open finding breaks policy")
    gate.add_argument("--max-risk", type=_score, required=True, help="fail on any open finding scored above this")
    gate.add_argument("--fail-on-kev", action="store_true", help="also fail on any known exploited vulnerability")
    gate.add_argument("--fail-on-secret", action="store_true", help="also fail on any leaked secret, whatever its score")
    gate.set_defaults(func=cmd_gate)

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
