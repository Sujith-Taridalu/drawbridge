import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from drawbridge import cli, sonar
from drawbridge.sonar import SonarError


def issue(n):
    return {"key": f"I{n}", "rule": "python:S2068", "project": "acme_web", "type": "VULNERABILITY",
            "severity": "BLOCKER", "component": "acme_web:app.py", "status": "OPEN", "message": "m"}


class _Sonar(BaseHTTPRequestHandler):
    """Pages issues the way /api/issues/search does."""

    issues = []
    total_override = None   # a total to report instead of the real one
    change_after = None     # page after which the total grows
    requests = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(url.query))
        type(self).requests.append((url.path, q, self.headers.get("Authorization")))
        page, size = int(q["p"]), int(q["ps"])
        total = self.total_override if self.total_override is not None else len(self.issues)
        if self.change_after is not None and page > self.change_after:
            total += 1
        body = {"total": total, "paging": {"pageIndex": page, "pageSize": size, "total": total},
                "issues": self.issues[(page - 1) * size : page * size],
                "components": [{"key": "acme_web", "qualifier": "TRK"}]}
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def server(monkeypatch):
    _Sonar.requests, _Sonar.total_override, _Sonar.change_after = [], None, None
    _Sonar.issues = [issue(n) for n in range(5)]
    monkeypatch.setattr(sonar, "PAGE_SIZE", 2)  # five issues over three pages
    srv = HTTPServer(("127.0.0.1", 0), _Sonar)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_fetches_every_page_into_one_complete_export(server):
    export = sonar.export_issues(server, "tok", "acme", "acme_web", branch="main")
    assert [i["key"] for i in export["issues"]] == [f"I{n}" for n in range(5)]
    assert export["total"] == export["paging"]["total"] == 5
    assert export["components"] == [{"key": "acme_web", "qualifier": "TRK"}]
    assert len(_Sonar.requests) == 3
    path, query, auth = _Sonar.requests[0]
    assert path == "/api/issues/search" and auth == "Bearer tok"
    assert query["organization"] == "acme" and query["componentKeys"] == "acme_web" and query["branch"] == "main"


def test_selects_a_pull_request(server):
    sonar.export_issues(server, "tok", "acme", "acme_web", pull_request="42")
    assert _Sonar.requests[0][1]["pullRequest"] == "42"
    assert "branch" not in _Sonar.requests[0][1]


def test_refuses_when_the_api_cannot_return_everything(server):
    _Sonar.total_override = 10_000
    with pytest.raises(SonarError, match="10,000"):
        sonar.export_issues(server, "tok", "acme", "acme_web")


def test_refuses_when_the_total_changes_mid_export(server):
    _Sonar.change_after = 1
    with pytest.raises(SonarError, match="changed"):
        sonar.export_issues(server, "tok", "acme", "acme_web")


def test_refuses_plain_http_to_a_remote_host():
    with pytest.raises(SonarError):
        sonar.export_issues("http://sonar.example.com", "tok", "acme", "acme_web")


def test_branch_and_pull_request_are_exclusive(server):
    with pytest.raises(SonarError):
        sonar.export_issues(server, "tok", "acme", "acme_web", branch="main", pull_request="1")


def test_cli_writes_the_file_and_reads_the_token_from_the_environment(server, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SONAR_TOKEN", "from-env")
    out = tmp_path / "sonar.json"
    code = cli.main(["sonar-export", "--sonar-url", server, "--organization", "acme",
                     "--project", "acme_web", "--output", str(out)])
    assert code == 0
    assert json.loads(out.read_text())["total"] == 5
    assert _Sonar.requests[0][2] == "Bearer from-env"
    assert "5 issues" in capsys.readouterr().out


def test_cli_failure_is_exit_2_and_writes_nothing(server, tmp_path):
    _Sonar.change_after = 1
    out = tmp_path / "sonar.json"
    code = cli.main(["sonar-export", "--sonar-url", server, "--organization", "acme",
                     "--project", "acme_web", "--output", str(out)])
    assert code == 2 and not out.exists()
