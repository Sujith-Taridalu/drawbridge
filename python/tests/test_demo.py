"""The demo script must not rescore a database that is already in use.

Its enrich step scores every open finding with the offline sample feeds,
which would replace live EPSS and KEV data. These tests run the real script
against a stand-in API.
"""

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from conftest import API_ID

DEMO = Path(__file__).resolve().parents[2] / "scripts" / "demo.sh"


class _SummaryOnly(BaseHTTPRequestHandler):
    findings = 0
    requests = []

    def log_message(self, *args):
        pass

    def _reply(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        type(self).requests.append(("GET", self.path))
        if self.path == "/v1/summary":
            self._reply(200, {"open": self.findings, "resolved": 0})
        else:
            self._reply(404, {"error": "not in this test"})

    def do_POST(self):
        type(self).requests.append(("POST", self.path))
        self._reply(500, {"error": "the demo must not write"})


@pytest.fixture
def fake_api(tls_server, identity):
    _SummaryOnly.requests = []
    yield tls_server(_SummaryOnly).url, identity


def run_demo(api, *args):
    url, identity = api
    env = dict(os.environ, DRAWBRIDGE_API_URL=url, DRAWBRIDGE_API_ID=API_ID, DRAWBRIDGE_API_SERVER_NAME="localhost",
               DRAWBRIDGE_SVID_CERT=identity.cert, DRAWBRIDGE_SVID_KEY=identity.key,
               DRAWBRIDGE_SVID_BUNDLE=identity.bundle)
    # The drawbridge command lives next to the interpreter running the tests.
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    return subprocess.run(["bash", str(DEMO), *args], env=env, capture_output=True, text=True, timeout=60)


def test_refuses_a_database_with_findings(fake_api):
    _SummaryOnly.findings = 5
    result = run_demo(fake_api)
    assert result.returncode != 0
    assert "--force" in result.stderr
    assert not [r for r in _SummaryOnly.requests if r[0] == "POST"]


def test_rejects_unknown_arguments(fake_api):
    result = run_demo(fake_api, "--frce")
    assert result.returncode == 2
    assert not _SummaryOnly.requests
