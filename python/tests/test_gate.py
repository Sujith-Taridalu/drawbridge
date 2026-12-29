import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from drawbridge import cli

TOKEN = "t" * 40


def finding(id, risk, kev=False, **extra):
    return {"id": id, "risk_score": risk, "kev": kev, "severity": "high", "status": "open", "kind": "vulnerability",
            "vuln_id": f"CVE-2026-{id:04d}", "component": "pkg", "asset": "ghcr.io/acme/web", **extra}


class _Findings(BaseHTTPRequestHandler):
    findings = []
    paths = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).paths.append(self.path)
        payload = json.dumps({"findings": self.findings, "total": len(self.findings)}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def api(monkeypatch):
    _Findings.paths = []
    server = HTTPServer(("127.0.0.1", 0), _Findings)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("DRAWBRIDGE_API_TOKEN", TOKEN)
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def gate(url, *args):
    return cli.main(["--url", url, "gate", *args])


def test_passes_when_nothing_breaks_policy(api, capsys):
    _Findings.findings = [finding(1, 79.9), finding(2, 80.0)]
    assert gate(api, "--max-risk", "80", "--fail-on-kev") == 0
    assert "2 open findings" in capsys.readouterr().out
    assert all("status=open" in p for p in _Findings.paths)


def test_fails_on_risk_above_the_limit_and_names_the_finding(api, capsys):
    _Findings.findings = [finding(1, 12.0), finding(2, 80.1)]
    assert gate(api, "--max-risk", "80") == 1
    out = capsys.readouterr().out
    assert "CVE-2026-0002" in out and "CVE-2026-0001" not in out
    assert "risk 80.1 > 80" in out


def test_known_exploited_fails_only_when_asked(api):
    _Findings.findings = [finding(1, 50.0, kev=True)]
    assert gate(api, "--max-risk", "80") == 0
    assert gate(api, "--max-risk", "80", "--fail-on-kev") == 1


def test_a_secret_fails_only_when_asked_whatever_its_score(api, capsys):
    # A high-severity secret scores exactly 80.0, which passes --max-risk 80.
    # A leaked credential needs no exploit, so CI fails on any secret.
    _Findings.findings = [finding(1, 80.0, kind="secret"), finding(2, 12.0, kind="secret"), finding(3, 80.0)]
    assert gate(api, "--max-risk", "80") == 0
    capsys.readouterr()
    assert gate(api, "--max-risk", "80", "--fail-on-secret") == 1
    out = capsys.readouterr().out
    assert "CVE-2026-0001" in out and "CVE-2026-0002" in out and "CVE-2026-0003" not in out
    assert "leaked secret" in out
    assert "fail on secrets" in out


def test_an_unscored_finding_fails_closed(api, capsys):
    # A gate that passed unscored findings would pass whenever enrich did
    # not run.
    _Findings.findings = [finding(1, None)]
    assert gate(api, "--max-risk", "100") == 1
    assert "not scored" in capsys.readouterr().out


def test_an_unreachable_api_is_exit_2(monkeypatch):
    monkeypatch.setenv("DRAWBRIDGE_API_TOKEN", TOKEN)
    assert gate("http://127.0.0.1:1", "--max-risk", "80") == 2


@pytest.mark.parametrize("bad", ["-1", "101", "x"])
def test_max_risk_must_be_a_score(api, bad):
    with pytest.raises(SystemExit) as caught:
        gate(api, "--max-risk", bad)
    assert caught.value.code == 2
