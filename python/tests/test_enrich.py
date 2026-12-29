from datetime import date

from drawbridge.enrich import build_enrichment, collect_cves
from drawbridge.feeds import Epss

KEV = {"CVE-2021-44228": date(2021, 12, 24), "CVE-2023-4911": date(2023, 12, 12), "CVE-2024-9999": None}
EPSS = {
    "CVE-2021-44228": Epss(0.944, 0.9999),
    "CVE-2016-2183": Epss(0.37, 0.971),
    "CVE-2011-3374": Epss(0.0019, 0.412),
}


def finding(**overrides):
    base = {
        "id": 7, "kind": "vulnerability", "severity": "high", "cvss": 7.5,
        "cves": ["CVE-2016-2183"], "first_seen": "2026-12-01T09:00:00Z",
    }
    base.update(overrides)
    return base


def test_plain_cve_gets_epss_and_a_deadline():
    e = build_enrichment(finding(), KEV, EPSS)
    assert e["id"] == 7
    assert e["epss"] == 0.37 and e["epss_percentile"] == 0.971
    assert e["kev"] is False and e["kev_due_date"] is None
    assert e["risk_score"] == 54.4          # 100 * 0.75 * (0.3 + 0.7 * sqrt(0.37))
    assert e["sla_due"] == "2027-03-01T09:00:00Z"  # 30-59.9 band: 90 days


def test_known_exploited_cve_is_urgent():
    e = build_enrichment(finding(cvss=10.0, severity="critical", cves=["CVE-2021-44228"]), KEV, EPSS)
    assert e["kev"] is True and e["kev_due_date"] == "2021-12-24"
    assert e["risk_score"] >= 90
    assert e["sla_due"] == "2026-12-08T09:00:00Z"  # 7 days


def test_several_cves_take_the_worst_case():
    e = build_enrichment(finding(cves=["CVE-2011-3374", "CVE-2016-2183", "CVE-2023-4911"]), KEV, EPSS)
    assert e["epss"] == 0.37                  # the highest score of the three
    assert e["kev"] is True                   # one of them is on the list
    assert e["kev_due_date"] == "2023-12-12"


def test_kev_entry_without_a_date_still_counts():
    e = build_enrichment(finding(cves=["CVE-2024-9999"]), KEV, EPSS)
    assert e["kev"] is True and e["kev_due_date"] is None and e["epss"] is None


def test_finding_without_cves():
    e = build_enrichment(finding(kind="misconfiguration", cves=[], cvss=None), KEV, EPSS)
    assert e["epss"] is None and e["kev"] is False
    assert e["risk_score"] == 52.0


def test_fractional_and_offset_timestamps_are_understood():
    e = build_enrichment(finding(first_seen="2026-12-01T10:00:00.123456+01:00"), KEV, EPSS)
    assert e["sla_due"] == "2027-03-01T09:00:00.123456Z"


def test_collect_cves():
    findings = [finding(), finding(cves=None), finding(cves=["CVE-2011-3374", "CVE-2016-2183"])]
    assert collect_cves(findings) == {"CVE-2016-2183", "CVE-2011-3374"}
