"""Risk scoring: turn severity plus threat intelligence into one number.

The score answers "what should we fix first?". Severity alone is a poor
answer: most critical CVEs are never exploited, and some medium ones are
exploited constantly. So the score combines two things:

    impact      how bad it is if exploited   (CVSS, 0-10)
    likelihood  how likely it is to be       (EPSS, 0-1: the modelled probability
                exploited                     of exploitation in the next 30 days)

and one override: a CVE on CISA's Known Exploited Vulnerabilities (KEV) list
is being exploited right now, which beats any prediction.

Everything here is a pure function of its inputs, with no I/O, so the policy
is easy to test and easy to argue about.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta


@dataclass(frozen=True)
class Policy:
    """The tunable numbers. Change the policy, not the code."""

    # CVSS to assume when a scanner gives a severity but no score.
    severity_cvss: dict[str, float] = field(
        default_factory=lambda: {
            "critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 0.0,
        }
    )
    # EPSS scores are heavily skewed toward zero: a score of 0.1 is already
    # far into the top tail. Raising the score to this
    # power (0.5 is a square root) stretches the low end, so 0.25 counts as a
    # serious likelihood (0.5) instead of a mild one. Use 1.0 for raw EPSS.
    epss_exponent: float = 0.5
    # Even at EPSS 0 a finding keeps this share of its impact, so a critical
    # flaw nobody exploits yet still outranks a trivial one.
    likelihood_floor: float = 0.3
    # Likelihood to assume when there is no EPSS score at all
    # (misconfigurations, code findings, CVEs too new to be scored).
    unknown_likelihood: float = 0.5
    # A leaked credential needs no exploit: anyone who can read it can use it.
    secret_likelihood: float = 1.0
    # Minimum score for anything on the KEV list.
    kev_floor: float = 90.0
    # (minimum score, days allowed to fix), checked from the top down.
    sla_days: tuple[tuple[float, int], ...] = ((80, 7), (60, 30), (30, 90), (0, 180))


DEFAULT_POLICY = Policy()


def risk_score(
    *,
    kind: str,
    severity: str,
    cvss: float | None,
    epss: float | None,
    kev: bool,
    policy: Policy = DEFAULT_POLICY,
) -> float:
    """Return a risk score from 0 to 100, rounded to one decimal place."""
    base = cvss if cvss is not None else policy.severity_cvss.get(severity, 5.5)
    impact = min(max(base, 0.0), 10.0) / 10.0

    if kind == "secret":
        likelihood = policy.secret_likelihood
    elif epss is not None:
        likelihood = min(max(epss, 0.0), 1.0) ** policy.epss_exponent
    else:
        likelihood = policy.unknown_likelihood

    floor = policy.likelihood_floor
    score = 100.0 * impact * (floor + (1.0 - floor) * likelihood)
    if kev:
        score = max(score, policy.kev_floor)
    return round(min(score, 100.0), 1)


def sla_due(first_seen: datetime, score: float, policy: Policy = DEFAULT_POLICY) -> datetime:
    """Return the fix deadline for a finding first seen at ``first_seen``.

    The clock starts when the finding was first seen, not when it was last
    scored, so re-running the prioritizer never pushes a deadline back.
    """
    for minimum, days in policy.sla_days:
        if score >= minimum:
            return first_seen + timedelta(days=days)
    return first_seen + timedelta(days=policy.sla_days[-1][1])
