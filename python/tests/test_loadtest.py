"""The load-test harness (scripts/loadtest/loadtest.py), with every outside
tool faked: the CLI, vegeta and the API's /metrics.

The load test itself is run by hand (make loadtest). These tests prove the
harness sends what it claims and reports what it was told.
"""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "loadtest", Path(__file__).resolve().parents[2] / "scripts" / "loadtest" / "loadtest.py")
loadtest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(loadtest)

METRICS = """# HELP drawbridge_db_waits_total Waits for a connection.
# TYPE drawbridge_db_waits_total counter
drawbridge_db_waits_total 7
drawbridge_db_connections_max 20
drawbridge_ingest_duration_seconds_sum{size="le_10k",result="ok"} 1.5
drawbridge_ingest_duration_seconds_count{size="le_10k",result="ok"} 3
drawbridge_ingest_duration_seconds_bucket{size="le_10k",result="ok",le="5"} 3
drawbridge_http_requests_total{route="GET /metrics",code="200"} 1
"""


def test_fraction_is_the_same_every_time_and_in_range():
    values = [loadtest.fraction("img", i, "cvss") for i in range(1000)]
    assert values == [loadtest.fraction("img", i, "cvss") for i in range(1000)]
    assert all(0 <= v < 1 for v in values)
    assert loadtest.fraction("img", 1) != loadtest.fraction("img", 2)


def test_severity_thresholds_and_mix():
    assert [loadtest.severity(x) for x in (0, 0.399, 0.4, 0.749, 0.75, 0.949, 0.95, 0.999)] == [
        "LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]
    mix = [loadtest.severity(loadtest.fraction("mix", i)) for i in range(10_000)]
    assert abs(mix.count("LOW") / 10_000 - 0.40) < 0.02
    assert abs(mix.count("CRITICAL") / 10_000 - 0.05) < 0.01


def test_a_report_has_n_distinct_vulnerabilities_and_is_repeatable():
    report = loadtest.trivy_report(500, "web")
    vulns = report["Results"][0]["Vulnerabilities"]
    assert report["ArtifactName"] == "registry.example/load/web"
    assert len({v["VulnerabilityID"] for v in vulns}) == 500
    assert all(2 <= v["CVSS"]["nvd"]["V3Score"] <= 10 for v in vulns)
    assert report == loadtest.trivy_report(500, "web")
    assert report != loadtest.trivy_report(500, "api")


def test_digests_are_valid_and_stable():
    d = loadtest.digest_for("seed-00")
    assert d == loadtest.digest_for("seed-00") and d != loadtest.digest_for("seed-01")
    assert d.startswith("sha256:") and len(d) == 71 and d[7:] == d[7:].lower()


def test_verdict_bodies_rotate_through_the_images():
    digests = [f"d{i}" for i in range(64)]
    ones = loadtest.verdict_bodies(digests, 1)
    assert len(ones) == 32 and len({b["digests"][0] for b in ones}) == 32
    for body in loadtest.verdict_bodies(digests, 64):
        assert sorted(body["digests"]) == sorted(digests)
    assert loadtest.verdict_bodies(digests, 64)[1]["digests"][0] == "d0"  # 64 later wraps round
    assert loadtest.verdict_bodies(digests, 2, count=3)[2]["digests"] == ["d4", "d5"]


def test_parse_metrics_keeps_the_pool_and_the_ingest_sums():
    assert loadtest.parse_metrics(METRICS) == {
        "drawbridge_db_waits_total": 7.0,
        "drawbridge_db_connections_max": 20.0,
        'drawbridge_ingest_duration_seconds_sum{size="le_10k",result="ok"}': 1.5,
        'drawbridge_ingest_duration_seconds_count{size="le_10k",result="ok"}': 3.0,
    }


def test_env_names_the_missing_variable(monkeypatch):
    monkeypatch.delenv("DRAWBRIDGE_API_URL", raising=False)
    with pytest.raises(SystemExit, match="DRAWBRIDGE_API_URL"):
        loadtest.env("DRAWBRIDGE_API_URL")


class FakeTools:
    """Stands in for subprocess.run: the CLI, vegeta and the machine probes."""

    def __init__(self):
        self.calls = []
        self.fail_upload = False
        self.summary = "open:            12 (3 critical)\nknown exploited: 0\n"

    def __call__(self, cmd, **kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        out = ""
        if cmd[:2] == ["drawbridge", "upload"]:
            out = "scan 1: 3 findings on 1 asset(s): 3 new, 0 reopened, 0 resolved\n"
            if self.fail_upload:
                return subprocess.CompletedProcess(cmd, 1, stdout="error: refused", stderr="")
        elif cmd[:2] == ["drawbridge", "summary"]:
            out = self.summary
        elif cmd[:2] == ["vegeta", "attack"]:
            out = b"results"
        elif cmd[:2] == ["vegeta", "report"]:
            assert kw["input"] == b"results"
            out = json.dumps({
                "requests": 100, "throughput": 49.9, "success": 0.99, "status_codes": {"200": 99, "0": 1},
                "latencies": {"50th": 4_000_000, "95th": 8_000_000, "99th": 9_500_000, "max": 20_000_000},
                "bytes_in": {"mean": 1234.4}, "errors": ["dial tcp: connection refused"],
            }).encode()
        elif cmd[0] == "sw_vers":
            raise FileNotFoundError(cmd[0])  # not a Mac: the field is left empty
        elif cmd[:3] == ["sysctl", "-n", "hw.memsize"]:
            out = str(16 * 2**30)
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")


class FakeContext:
    minimum_version = None

    def load_cert_chain(self, cert, key):
        assert cert == ".dev-pki/prometheus.pem" and key == ".dev-pki/prometheus-key.pem"


class FakeResponse:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return METRICS.encode()


@pytest.fixture
def fake(monkeypatch, tmp_path):
    tools = FakeTools()
    monkeypatch.setattr(loadtest.subprocess, "run", tools)
    monkeypatch.setattr(loadtest.ssl, "create_default_context", lambda cafile: FakeContext())
    monkeypatch.setattr(loadtest.urllib.request, "urlopen",
                        lambda url, context, timeout: FakeResponse() if url.endswith("/metrics") else None)
    # A small run: five images of three findings, two ingest steps, one rate.
    monkeypatch.setattr(loadtest, "IMAGES", 5)
    monkeypatch.setattr(loadtest, "PER_IMAGE", 3)
    monkeypatch.setattr(loadtest, "INGESTS", ((2, 5, "10k", 2), (4, 7, "50k", 1)))
    monkeypatch.setattr(loadtest, "RATES", [50])
    monkeypatch.setattr(loadtest, "LISTINGS", {"default": "", "critical only": "severity=critical"})
    monkeypatch.setattr("sys.argv", ["loadtest.py"])
    for name, value in (("DRAWBRIDGE_API_URL", "https://localhost:8443"), ("DRAWBRIDGE_SVID_CERT", "op.pem"),
                        ("DRAWBRIDGE_SVID_KEY", "op-key.pem"), ("DRAWBRIDGE_SVID_BUNDLE", "bundle.pem")):
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(tmp_path)
    return tools


def test_a_whole_run(fake, tmp_path):
    assert loadtest.main() == 0
    out = tmp_path / ".loadtest"
    results = json.loads((out / "results.json").read_text())

    uploads = [c for c in fake.calls if c[:2] == ["drawbridge", "upload"]]
    # Five seeds, then per step three new images and the unchanged ones again.
    assert len(uploads) == 5 + (3 + 2) + (3 + 1)
    assert [r["phase"] for r in results["ingests"]].count("10k again, unchanged") == 2
    first = uploads[0]
    assert first[first.index("--digest") + 1] == loadtest.digest_for("seed-00")
    assert len({u[u.index("--idempotency-key") + 1] for u in uploads}) == len(uploads)
    assert json.loads((out / "reports" / "big50k-0-7.json").read_text())["Results"][0]["Vulnerabilities"]

    attacks = [c for c in fake.calls if c[:2] == ["vegeta", "attack"]]
    assert len(attacks) == 2 * (2 + 2)  # two sizes; two listings and two digest counts at one rate
    assert all(a[a.index("-root-certs") + 1] == "bundle.pem" for a in attacks)
    # Listings as the operator; verdicts as the gate, whose budget fits the rates.
    cert = {a[a.index("-targets") + 1].rsplit("/", 1)[1]: a[a.index("-cert") + 1] for a in attacks}
    assert cert["listing.txt"] == "op.pem"
    assert cert["verdicts-1.txt"] == cert["verdicts-64.txt"] == ".dev-pki/loadgate.pem"
    targets = (out / "verdicts-1.txt").read_text()
    assert targets.startswith("POST https://localhost:8443/v1/verdicts\nContent-Type: application/json\n@")
    assert json.loads((out / "verdicts-1-1.json").read_text()) == {"digests": [loadtest.digest_for("seed-01")]}
    assert (out / "listing.txt").read_text() == "GET https://localhost:8443/v1/findings?severity=critical\n\n"

    v = results["verdicts"][0]
    assert v["at"] == "12 findings" and v["p99_ms"] == 9.5 and v["bytes_in_mean"] == 1234
    assert v["errors"] == ["dial tcp: connection refused"]
    assert results["metrics"]["drawbridge_db_waits_total"] == 7.0
    assert results["machine"]["memory_gb"] == 16 and results["machine"]["macos"] == ""

    md = (out / "results.md").read_text()
    assert "| seed | 3 | 5 runs, " in md and "| 10k again, unchanged | 5 | " in md and "| 12 findings | 64 | 50 | 49.9 | 4.0 | 9.5 |" in md
    assert "200: 99" in md and "1,234" in md and "drawbridge_db_waits_total 7" in md


def test_a_failed_upload_stops_the_run(fake):
    fake.fail_upload = True
    with pytest.raises(SystemExit, match="upload of seed-00 failed: error: refused"):
        loadtest.main()


def test_a_summary_without_an_open_count_stops_the_run(fake):
    fake.summary = "nothing here\n"
    with pytest.raises(SystemExit, match="no open count"):
        loadtest.main()


def test_main_refuses_to_start_without_the_cli_environment(fake, monkeypatch):
    monkeypatch.delenv("DRAWBRIDGE_SVID_KEY")
    with pytest.raises(SystemExit, match="DRAWBRIDGE_SVID_KEY"):
        loadtest.main()
    assert fake.calls == []
