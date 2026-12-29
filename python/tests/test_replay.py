"""The signature replay setup (scripts/e2e/replay.py), against fake registries.

The end-to-end test proves policy-controller rejects the replays. These
tests prove the replays are what they claim to be: the same bundles, with
only the subject changed, under the fallback tag the verifier reads.
"""

import hashlib
import importlib.util
import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "replay", Path(__file__).resolve().parents[2] / "scripts" / "e2e" / "replay.py")
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)

OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class FakeRegistry:
    """An in-memory OCI distribution API: manifests, blobs and uploads."""

    def __init__(self):
        self.manifests = {}  # (repo, ref) -> (body, media type)
        self.blobs = {}  # (repo, digest) -> body
        self.lie = False  # serve other bytes than asked for
        self.uploads = 0
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body=b"", headers=None):
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _parts(self):
                path = self.path.split("?")[0]
                repo, kind, ref = path[len("/v2/"):].rsplit("/", 2)
                return repo, kind, ref

            def do_GET(self):
                repo, kind, ref = self._parts()
                if kind == "manifests" and (repo, ref) in registry.manifests:
                    body, ctype = registry.manifests[(repo, ref)]
                    lie = registry.lie and ref.startswith("sha256:")  # tags cannot be checked
                    self._send(200, b"x" + body if lie else body, {"Content-Type": ctype})
                elif kind == "blobs" and (repo, ref) in registry.blobs:
                    self._send(200, registry.blobs[(repo, ref)])
                else:
                    self._send(404)

            def do_HEAD(self):
                repo, kind, ref = self._parts()
                self._send(200 if (repo, ref) in registry.blobs else 404)

            def do_POST(self):
                registry.uploads += 1
                repo = self.path[len("/v2/"):].split("/blobs/uploads/")[0]
                self._send(202, headers={"Location": f"/v2/{repo}/blobs/uploads/u1"})

            def do_PUT(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                path, _, query = self.path.partition("?")
                if "/blobs/uploads/" in path:
                    repo = path[len("/v2/"):].split("/blobs/uploads/")[0]
                    want = query.split("digest=")[1].replace("%3A", ":")
                    assert digest(body) == want, "upload digest mismatch"
                    registry.blobs[(repo, want)] = body
                    self._send(201)
                else:
                    repo, _, ref = path[len("/v2/"):].rsplit("/", 2)
                    registry.manifests[(repo, ref)] = (body, self.headers["Content-Type"])
                    self._send(201)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def put(self, repo, body, ctype=OCI_MANIFEST, ref=None):
        self.manifests[(repo, ref or digest(body))] = (body, ctype)
        return digest(body)


def image(registry, repo, content):
    """Push a one-layer image; return its descriptor."""
    config, layer = b"{}", content
    for b in (config, layer):
        registry.blobs[(repo, digest(b))] = b
    m = {"schemaVersion": 2, "mediaType": OCI_MANIFEST,
         "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(config), "size": 2},
         "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(layer), "size": len(layer)}]}
    body = json.dumps(m).encode()
    return {"mediaType": OCI_MANIFEST, "digest": registry.put(repo, body), "size": len(body)}


@pytest.fixture
def ghcr():
    src = FakeRegistry()
    signed = image(src, "acme/app", b"release 2")
    victim = image(src, "acme/app", b"release 1")
    # One referrer: a bundle whose subject is the signed release, listed in
    # the fallback index under the tag sha256-<hex>.
    bundle = b'{"dsseEnvelope": "signed statement naming release 2"}'
    src.blobs[("acme/app", digest(bundle))] = bundle
    src.blobs[("acme/app", digest(b"{}"))] = b"{}"
    ref = {"schemaVersion": 2, "mediaType": OCI_MANIFEST, "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json",
           "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": digest(b"{}"), "size": 2},
           "layers": [{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "digest": digest(bundle),
                       "size": len(bundle)}],
           "subject": signed}
    ref_body = json.dumps(ref).encode()
    ref_digest = src.put("acme/app", ref_body)
    index = {"schemaVersion": 2, "mediaType": replay.INDEX, "manifests": [
        {"mediaType": OCI_MANIFEST, "digest": ref_digest, "size": len(ref_body),
         "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json"}]}
    src.put("acme/app", json.dumps(index).encode(), replay.INDEX, ref="sha256-" + signed["digest"][7:])
    yield src, signed, victim, bundle
    src.server.shutdown()


def test_replay_moves_the_same_bundle_and_nothing_else(ghcr):
    src, signed, victim, bundle = ghcr
    dst = FakeRegistry()
    refs = replay.replay(replay.Registry(src.url, token="t"), "acme/app", signed["digest"], victim["digest"],
                         replay.Registry(dst.url), "reg:5000")

    assert refs["signed"] == f"reg:5000/drawbridge@{signed['digest']}"
    assert refs["victim"] == f"reg:5000/victim@{victim['digest']}"
    twin_digest = refs["twin"].split("@")[1]
    assert twin_digest not in (signed["digest"], victim["digest"])

    for repo, subject in [("drawbridge", signed["digest"]), ("victim", victim["digest"]), ("twin", twin_digest)]:
        index = json.loads(dst.manifests[(repo, "sha256-" + subject[7:])][0])
        (entry,) = index["manifests"]
        ref = json.loads(dst.manifests[(repo, entry["digest"])][0])
        # The subject points at the image in that repository...
        assert ref["subject"]["digest"] == subject
        # ...and the signed bundle is byte for byte the original.
        assert dst.blobs[(repo, ref["layers"][0]["digest"])] == bundle
        assert entry["size"] == len(dst.manifests[(repo, entry["digest"])][0])

    # The twin has the release's layers under a new manifest.
    twin = json.loads(dst.manifests[("twin", twin_digest)][0])
    original = json.loads(src.manifests[("acme/app", signed["digest"])][0])
    assert twin["layers"] == original["layers"]
    assert twin["annotations"] == {"dev.drawbridge.e2e/twin": "true"}


def test_a_registry_serving_other_content_is_refused(ghcr):
    src, signed, victim, _ = ghcr
    src.lie = True
    with pytest.raises(ValueError, match="other content"):
        replay.replay(replay.Registry(src.url), "acme/app", signed["digest"], victim["digest"],
                      replay.Registry(FakeRegistry().url), "reg:5000")


def test_an_index_is_not_copied(ghcr):
    src, signed, _, _ = ghcr
    body = json.dumps({"schemaVersion": 2, "mediaType": replay.INDEX, "manifests": []}).encode()
    index_digest = src.put("acme/app", body, replay.INDEX)
    with pytest.raises(ValueError, match="is an index"):
        replay.copy_image(replay.Registry(src.url), "acme/app", index_digest, replay.Registry(FakeRegistry().url), "x")


def test_existing_blobs_are_not_uploaded_again(ghcr):
    src, signed, _, _ = ghcr
    dst = FakeRegistry()
    client = replay.Registry(dst.url)
    replay.copy_image(replay.Registry(src.url), "acme/app", signed["digest"], client, "drawbridge")
    first = dst.uploads
    replay.copy_image(replay.Registry(src.url), "acme/app", signed["digest"], client, "drawbridge")
    assert first == 2 and dst.uploads == first


def test_the_local_registry_is_verified(tmp_path):
    key, cert = tmp_path / "ca.key", tmp_path / "ca.crt"
    subprocess.run(["openssl", "req", "-x509", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=test CA"],
                   check=True, capture_output=True)
    ctx = replay.verifying_context(str(cert))
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    # A CA file that is not a certificate fails at once, rather than
    # quietly falling back to an unverified connection.
    bad = tmp_path / "bad.crt"
    bad.write_text("not a certificate")
    with pytest.raises(ssl.SSLError):
        replay.verifying_context(str(bad))
