from datetime import datetime, timedelta, timezone

import pytest

from drawbridge.scoring import DEFAULT_POLICY, Policy, risk_score, sla_due


def score(**overrides):
    args = dict(kind="vulnerability", severity="high", cvss=8.0, epss=None, kev=False)
    args.update(overrides)
    return risk_score(**args)


def test_likelihood_moves_the_score_more_than_severity_alone():
    # A critical flaw almost nobody exploits ranks below a high one that is
    # being exploited widely. Sorting by CVSS alone would get this backwards.
    quiet_critical = score(severity="critical", cvss=9.8, epss=0.001)
    noisy_high = score(severity="high", cvss=7.5, epss=0.94)
    assert noisy_high > quiet_critical


def test_score_rises_with_epss():
    scores = [score(cvss=9.0, epss=e) for e in (0.0, 0.1, 0.5, 0.9, 1.0)]
    assert scores == sorted(scores)
    assert scores[0] == pytest.approx(27.0)   # 100 * 0.9 * 0.3: the floor
    assert scores[-1] == pytest.approx(90.0)  # 100 * 0.9 * 1.0


def test_epss_is_stretched_at_the_low_end():
    # 0.25 is a very high EPSS score in practice. The square root turns it
    # into a likelihood of 0.5: 100 * 1.0 * (0.3 + 0.7 * 0.5).
    assert score(cvss=10.0, epss=0.25) == pytest.approx(65.0)
    # With the exponent set to 1 the raw probability is used instead.
    raw = Policy(epss_exponent=1.0)
    assert risk_score(kind="vulnerability", severity="critical", cvss=10.0, epss=0.25, kev=False, policy=raw) == pytest.approx(47.5)


def test_kev_sets_a_floor_but_never_lowers_a_score():
    assert score(cvss=5.0, epss=0.01, kev=True) == DEFAULT_POLICY.kev_floor
    assert score(cvss=10.0, epss=1.0, kev=True) == 100.0


def test_severity_stands_in_for_a_missing_cvss():
    assert score(severity="critical", cvss=None, epss=1.0) == pytest.approx(95.0)
    assert score(severity="low", cvss=None, epss=1.0) == pytest.approx(25.0)
    assert score(severity="info", cvss=None, epss=1.0) == 0.0


def test_no_epss_uses_the_neutral_likelihood():
    # 100 * 0.8 * (0.3 + 0.7 * 0.5)
    assert score(kind="misconfiguration", cvss=None, severity="high") == pytest.approx(52.0)


def test_secrets_are_scored_as_certain_to_be_used():
    assert score(kind="secret", severity="critical", cvss=None) == pytest.approx(95.0)


def test_out_of_range_inputs_are_clamped():
    assert 0.0 <= score(cvss=42.0, epss=7.0) <= 100.0
    assert score(cvss=-3.0, epss=-1.0) == 0.0


def test_policy_is_tunable():
    strict = Policy(kev_floor=99.0)
    assert risk_score(kind="vulnerability", severity="low", cvss=2.0, epss=0.0, kev=True, policy=strict) == 99.0


@pytest.mark.parametrize(
    ("risk", "days"),
    [(100, 7), (80, 7), (79.9, 30), (60, 30), (59.9, 90), (30, 90), (29.9, 180), (0, 180)],
)
def test_sla_bands(risk, days):
    first_seen = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    assert sla_due(first_seen, risk) == first_seen + timedelta(days=days)
