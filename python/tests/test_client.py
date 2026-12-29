import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from drawbridge.client import APIError, Client

TOKEN = "t" * 40


@pytest.mark.parametrize(
    "url", ["http://drawbridge.example.com", "http://10.0.0.5:8080", "ftp://127.0.0.1", "file:///etc/passwd", "nonsense"]
)
def test_refuses_urls_that_would_expose_the_token(url):
    with pytest.raises(ValueError):
        Client(url, TOKEN)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "https://drawbridge.example.com"])
def test_accepts_loopback_http_and_any_https(url):
    Client(url, TOKEN)


def test_requires_a_token():
    with pytest.raises(ValueError):
        Client("http://127.0.0.1:8080", "")


class _FakeAPI(BaseHTTPRequestHandler):
    """A stand-in API: pages of findings, one error route, one redirect."""

    seen = []

    def log_message(self, *args):
        pass

    def _send(self, status, body, headers=None):
        payload = json.dumps(body).encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        if self.path.startswith("/v1/findings"):
            query = dict(part.split("=") for part in self.path.split("?")[1].split("&"))
            offset, limit = int(query["offset"]), int(query["limit"])
            ids = list(range(1, 451))[offset : offset + limit]
            self._send(200, {"findings": [{"id": i} for i in ids], "total": 450})
        elif self.path == "/v1/summary":
            self._send(302, {}, {"Location": "http://127.0.0.1:1/steal"})
        else:
            self._send(404, {"error": "no such thing"})

    def do_POST(self):
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        self.rfile.read(int(self.headers["Content-Length"]))
        self._send(201, {"scan_id": 1})


@pytest.fixture
def api():
    _FakeAPI.seen = []
    server = HTTPServer(("127.0.0.1", 0), _FakeAPI)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield Client(f"http://127.0.0.1:{server.server_port}", TOKEN)
    server.shutdown()


def test_iter_findings_walks_every_page(api):
    ids = [f["id"] for f in api.iter_findings(status="open")]
    assert ids == list(range(1, 451))
    assert len(_FakeAPI.seen) == 3  # 200 + 200 + 50
    assert all(auth == f"Bearer {TOKEN}" for _, auth in _FakeAPI.seen)


def test_api_errors_carry_the_servers_message(api):
    with pytest.raises(APIError) as caught:
        api._request("GET", "/v1/nope")
    assert caught.value.status == 404 and caught.value.message == "no such thing"


def test_upload_declares_trivy_scanners(api):
    api.upload_scan("trivy", b"{}", scanners="vuln,secret", asset="github.com/acme/web")
    path, _ = _FakeAPI.seen[-1]
    assert path.startswith("/v1/scans?")
    query = dict(urllib.parse.parse_qsl(path.split("?", 1)[1]))
    assert query == {"source": "trivy", "scanners": "vuln,secret", "asset": "github.com/acme/web"}


def test_upload_declares_the_manifest_digest(api):
    digest = "sha256:" + "ab" * 32
    api.upload_scan("trivy", b"{}", scanners="vuln", asset="ghcr.io/acme/web", digest=digest)
    query = dict(urllib.parse.parse_qsl(_FakeAPI.seen[-1][0].split("?", 1)[1]))
    assert query["digest"] == digest


def test_upload_omits_unset_scanners(api):
    api.upload_scan("nessus", b"<x/>")
    path, _ = _FakeAPI.seen[-1]
    assert "scanners" not in path


def test_redirects_are_not_followed(api):
    # Following the redirect would resend the bearer token to another host.
    with pytest.raises(APIError) as caught:
        api.summary()
    assert caught.value.status == 302
    assert len(_FakeAPI.seen) == 1
