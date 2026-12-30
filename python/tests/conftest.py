"""Mutual TLS for the tests: certificates from scripts/dev-pki.sh, and a
stand-in API that, like the real one, speaks only TLS 1.3 and requires a
client certificate from the trust bundle."""

import shutil
import ssl
import subprocess
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from drawbridge.client import Identity

REPO = Path(__file__).resolve().parents[2]
TRUST_DOMAIN = "test.drawbridge.internal"
API_ID = f"spiffe://{TRUST_DOMAIN}/api"
CLI_ID = f"spiffe://{TRUST_DOMAIN}/cli"


def _dev_pki(directory, *names):
    subprocess.run(["bash", str(REPO / "scripts" / "dev-pki.sh"), str(directory), TRUST_DOMAIN, *names],
                   check=True, capture_output=True, timeout=60)


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    """Two CAs. The main one issues the API, an impostor with a valid
    certificate but another SPIFFE ID, and two certificates for the CLI's
    one ID (before and after a rotation). The other CA issues a CLI
    certificate the API must not trust."""
    main = tmp_path_factory.mktemp("pki")
    _dev_pki(main, "api=/api@localhost", "impostor=/impostor@localhost", "cli=/cli", "cli-renewed=/cli")
    other = tmp_path_factory.mktemp("other-pki")
    _dev_pki(other, "cli=/cli")
    return SimpleNamespace(main=main, other=other)


def install(source_dir, name, dest):
    """Copy one identity into dest as cert.pem, key.pem and bundle.pem, the
    way spiffe-helper writes a renewed one over the last."""
    dest.mkdir(exist_ok=True)
    shutil.copy(source_dir / f"{name}.pem", dest / "cert.pem")
    shutil.copy(source_dir / f"{name}-key.pem", dest / "key.pem")
    shutil.copy(source_dir / "bundle.pem", dest / "bundle.pem")
    return Identity(str(dest / "cert.pem"), str(dest / "key.pem"), str(dest / "bundle.pem"))


@pytest.fixture
def identity(pki, tmp_path):
    """The CLI's identity, in files a test may overwrite."""
    return install(pki.main, "cli", tmp_path / "svid")


@pytest.fixture
def cli_env(identity, monkeypatch):
    """The CLI's environment, pointing at the stand-in API's identity."""
    monkeypatch.setenv("DRAWBRIDGE_SVID_CERT", identity.cert)
    monkeypatch.setenv("DRAWBRIDGE_SVID_KEY", identity.key)
    monkeypatch.setenv("DRAWBRIDGE_SVID_BUNDLE", identity.bundle)
    monkeypatch.setenv("DRAWBRIDGE_API_ID", API_ID)
    monkeypatch.setenv("DRAWBRIDGE_API_SERVER_NAME", "localhost")
    monkeypatch.delenv("DRAWBRIDGE_API_TOKEN", raising=False)
    return identity


def peer(handler):
    """The caller's SPIFFE ID and certificate serial, as the handler sees them."""
    cert = handler.connection.getpeercert()
    uris = [v for k, v in cert.get("subjectAltName", ()) if k == "URI"]
    return uris[0] if uris else None, cert.get("serialNumber")


class TLSServer:
    """handler behind mutual TLS, on 127.0.0.1, presenting the named identity."""

    def __init__(self, handler, pki_dir, name="api"):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(pki_dir / f"{name}.pem", pki_dir / f"{name}-key.pem")
        ctx.load_verify_locations(pki_dir / "bundle.pem")
        ctx.verify_mode = ssl.CERT_REQUIRED
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_port
        # The certificate names localhost, so the client is told to expect
        # that name: the same override a port-forward needs.
        self.url = f"https://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def tls_server(pki):
    servers = []

    def start(handler, name="api"):
        server = TLSServer(handler, pki.main, name)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()
