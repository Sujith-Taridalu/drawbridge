import json
import urllib.parse
from http.server import BaseHTTPRequestHandler

import pytest

from conftest import API_ID, CLI_ID, install, peer
from drawbridge.client import STALE_HEADER, STALE_VALUE, APIError, Client, Identity


def client(identity, url, **kwargs):
    return Client(url, identity, API_ID, server_name="localhost", **kwargs)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8443", "http://drawbridge-api.drawbridge-system.svc:8443", "ftp://127.0.0.1",
    "file:///etc/passwd", "nonsense", "https://localhost:8443/v1", "https://localhost?x=1",
    "https://user:pw@localhost:8443", "https://localhost:notaport",
])
def test_refuses_anything_but_an_https_base_url(identity, url):
    # There is no plain-HTTP mode, not even on loopback.
    with pytest.raises(ValueError):
        Client(url, identity, API_ID)


@pytest.mark.parametrize("url", ["https://localhost:8443", "https://drawbridge-api.drawbridge-system.svc:8443/"])
def test_accepts_an_https_base_url(identity, url):
    Client(url, identity, API_ID)


@pytest.mark.parametrize("server_id", ["", "drawbridge-api", "spiffe://td", "spiffe://TD/api", "https://td/api"])
def test_requires_the_apis_spiffe_id(identity, server_id):
    with pytest.raises(ValueError):
        Client("https://localhost:8443", identity, server_id)


def test_identity_from_the_environment_needs_all_three_files(monkeypatch):
    monkeypatch.setenv("DRAWBRIDGE_SVID_CERT", "cert.pem")
    monkeypatch.setenv("DRAWBRIDGE_SVID_KEY", "key.pem")
    monkeypatch.delenv("DRAWBRIDGE_SVID_BUNDLE", raising=False)
    with pytest.raises(ValueError, match="DRAWBRIDGE_SVID_BUNDLE"):
        Identity.from_env()


class _FakeAPI(BaseHTTPRequestHandler):
    """A stand-in API: pages of findings, one error route, one redirect,
    and a route that refuses a stale certificate a set number of times."""

    seen = []
    stale = 0
    refusal = (401, {STALE_HEADER: STALE_VALUE})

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

    def _record(self):
        caller, serial = peer(self)
        type(self).seen.append({"path": self.path, "caller": caller, "serial": serial,
                                "authorization": self.headers.get("Authorization"),
                                "connection_header": self.headers.get("Connection"),
                                "connection": id(self.connection)})

    def do_GET(self):
        self._record()
        if self.path.startswith("/v1/findings"):
            query = dict(part.split("=") for part in self.path.split("?")[1].split("&"))
            offset, limit = int(query["offset"]), int(query["limit"])
            ids = list(range(1, 451))[offset : offset + limit]
            self._send(200, {"findings": [{"id": i} for i in ids], "total": 450})
        elif self.path == "/v1/summary":
            self._send(302, {}, {"Location": "https://127.0.0.1:1/steal"})
        elif self.path == "/v1/verdict":
            if type(self).stale > 0:
                type(self).stale -= 1
                status, headers = type(self).refusal
                self._send(status, {"error": "this connection's certificate is no longer valid; reconnect"},
                           {**headers, "Connection": "close"})
            else:
                self._send(200, {"verdict": {"allowed": True}})
        else:
            self._send(404, {"error": "no such thing"})

    def do_POST(self):
        self._record()
        self.rfile.read(int(self.headers["Content-Length"]))
        self._send(201, {"scan_id": 1})


@pytest.fixture
def api(tls_server, identity):
    _FakeAPI.seen, _FakeAPI.stale, _FakeAPI.refusal = [], 0, (401, {STALE_HEADER: STALE_VALUE})
    server = tls_server(_FakeAPI)
    yield client(identity, server.url)


def test_iter_findings_walks_every_page_with_the_callers_identity(api):
    ids = [f["id"] for f in api.iter_findings(status="open")]
    assert ids == list(range(1, 451))
    assert len(_FakeAPI.seen) == 3  # 200 + 200 + 50
    # The server saw the CLI's SPIFFE ID, and no token was sent.
    assert all(s["caller"] == CLI_ID and s["authorization"] is None for s in _FakeAPI.seen)


def test_api_errors_carry_the_servers_message(api):
    with pytest.raises(APIError) as caught:
        api._request("GET", "/v1/nope")
    assert caught.value.status == 404 and caught.value.message == "no such thing"


def test_refuses_a_server_with_another_spiffe_id(tls_server, identity):
    # The impostor's certificate is from the right CA and names localhost:
    # only the SPIFFE ID check stops it.
    _FakeAPI.seen = []
    server = tls_server(_FakeAPI, name="impostor")
    with pytest.raises(APIError, match="impostor"):
        client(identity, server.url).summary()
    assert _FakeAPI.seen == []


def test_checks_the_servers_dns_name(tls_server, identity):
    # Without the override, 127.0.0.1 is not a name in the certificate.
    server = tls_server(_FakeAPI)
    with pytest.raises(APIError) as caught:
        Client(server.url, identity, API_ID).summary()
    assert caught.value.status == 0


def test_a_certificate_from_another_ca_is_refused(tls_server, pki, tmp_path):
    _FakeAPI.seen = []
    server = tls_server(_FakeAPI)
    stranger = install(pki.other, "cli", tmp_path / "stranger")
    # Its bundle does not trust the API either; give it the right one so
    # that only the server's check of the client is tested.
    stranger = Identity(stranger.cert, stranger.key, str(pki.main / "bundle.pem"))
    with pytest.raises(APIError) as caught:
        client(stranger, server.url).summary()
    assert caught.value.status == 0
    assert _FakeAPI.seen == []


def test_a_renewed_certificate_is_used_by_the_next_request(api, pki, identity, tmp_path):
    # Nothing is pooled: each request has its own connection and reads the
    # files again, so a renewal on disk is picked up with no restart.
    api.verdict()
    install(pki.main, "cli-renewed", tmp_path / "svid")
    api.verdict()
    first, second = _FakeAPI.seen
    assert first["caller"] == second["caller"] == CLI_ID
    assert first["serial"] != second["serial"]


def test_a_stale_certificate_is_retried_once_on_a_new_connection(api):
    _FakeAPI.stale = 1
    assert api.verdict() == {"verdict": {"allowed": True}}
    assert len(_FakeAPI.seen) == 2


def test_a_stale_refusal_is_retried_only_once(api):
    _FakeAPI.stale = 5
    with pytest.raises(APIError) as caught:
        api.verdict()
    assert caught.value.status == 401
    assert len(_FakeAPI.seen) == 2


@pytest.mark.parametrize("refusal", [(401, {}), (403, {STALE_HEADER: STALE_VALUE}), (401, {STALE_HEADER: "other"})])
def test_other_refusals_are_not_retried(api, refusal):
    _FakeAPI.stale, _FakeAPI.refusal = 1, refusal
    with pytest.raises(APIError) as caught:
        api.verdict()
    assert caught.value.status == refusal[0]
    assert len(_FakeAPI.seen) == 1


def test_upload_declares_trivy_scanners(api):
    api.upload_scan("trivy", b"{}", scanners="vuln,secret", asset="github.com/acme/web")
    path = _FakeAPI.seen[-1]["path"]
    assert path.startswith("/v1/scans?")
    query = dict(urllib.parse.parse_qsl(path.split("?", 1)[1]))
    assert query == {"source": "trivy", "scanners": "vuln,secret", "asset": "github.com/acme/web"}


def test_upload_declares_the_manifest_digest(api):
    digest = "sha256:" + "ab" * 32
    api.upload_scan("trivy", b"{}", scanners="vuln", asset="ghcr.io/acme/web", digest=digest)
    query = dict(urllib.parse.parse_qsl(_FakeAPI.seen[-1]["path"].split("?", 1)[1]))
    assert query["digest"] == digest


def test_does_not_ask_the_server_to_close(api):
    # With "Connection: close", Go's server does not read the rest of a body
    # it refused, and resets the connection; that kills a kubectl
    # port-forward (DESIGN.md, "A refusal must not reset the connection").
    api.upload_scan("nessus", b"<x/>")
    assert _FakeAPI.seen[-1]["connection_header"] is None


def test_upload_omits_unset_scanners(api):
    api.upload_scan("nessus", b"<x/>")
    assert "scanners" not in _FakeAPI.seen[-1]["path"]


def test_redirects_are_not_followed(api):
    with pytest.raises(APIError) as caught:
        api.summary()
    assert caught.value.status == 302
    assert len(_FakeAPI.seen) == 1


def test_an_unloadable_identity_is_a_clear_error(api, identity):
    with open(identity.key, "w") as f:
        f.write("not a key")
    with pytest.raises(ValueError, match="identity"):
        api.summary()
