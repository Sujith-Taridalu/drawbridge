"""Join findings with threat intelligence and produce enrichment records."""

from __future__ import annotations

from datetime import date, datetime, timezone

from .feeds import Epss
from .scoring import DEFAULT_POLICY, Policy, risk_score, sla_due


def _parse_time(value: str) -> datetime:
    """Parse an RFC 3339 timestamp as the API writes it."""
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def build_enrichment(
    finding: dict,
    kev: dict[str, date | None],
    epss: dict[str, Epss],
    policy: Policy = DEFAULT_POLICY,
) -> dict:
    """Score one finding and return the record to send to POST /v1/enrichments."""
    cves = finding.get("cves") or []

    # A finding can map to several CVEs (one Nessus plugin often does).
    # Take the worst case: the most exploitable CVE decides the likelihood,
    # and one known-exploited CVE makes the whole finding known-exploited.
    scored = [epss[c] for c in cves if c in epss]
    worst = max(scored, key=lambda e: e.score, default=None)
    on_kev = [c for c in cves if c in kev]
    due_dates = [kev[c] for c in on_kev if kev[c] is not None]

    score = risk_score(
        kind=finding["kind"],
        severity=finding["severity"],
        cvss=finding.get("cvss"),
        epss=worst.score if worst else None,
        kev=bool(on_kev),
        policy=policy,
    )
    return {
        "id": finding["id"],
        "epss": worst.score if worst else None,
        "epss_percentile": worst.percentile if worst else None,
        "kev": bool(on_kev),
        "kev_due_date": min(due_dates).isoformat() if due_dates else None,
        "risk_score": score,
        "sla_due": _format_time(sla_due(_parse_time(finding["first_seen"]), score, policy)),
    }


def collect_cves(findings: list[dict]) -> set[str]:
    """Every distinct CVE across a list of findings."""
    return {cve for f in findings for cve in (f.get("cves") or [])}
