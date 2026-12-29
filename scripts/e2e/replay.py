"""Set up the signature replay test in a throwaway local registry.

Can a signature made for one image be reused for another? This script
copies our signed release from GHCR into a local registry together with its
signature bundles (the referrers cosign attached), then re-attaches those
same bundles to two other images:

  victim  an older, different release
  twin    the signed release's layers under a new manifest (one added
          annotation), so a new digest with the same content

policy-controller must admit the faithful copy and reject both replays: a
bundle's in-toto statement names the digest it was made for, and the
verifier compares it with the digest being admitted.

GHCR has no OCI referrers API, so cosign stores referrers under the
fallback tag sha256-<hex>: an index of the referrer manifests. The script
reads and writes that tag. It only reads from GHCR.

Prints the three in-cluster image references as JSON. Standard library
only; run it with python3 -I.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
INDEX = "application/vnd.oci.image.index.v1+json"
MAX_BLOB = 512 << 20


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Registry:
    def __init__(self, base: str, *, token: str | None = None, context: ssl.SSLContext | None = None):
        self.base, self.token, self.context = base.rstrip("/"), token, context

    def _do(self, method: str, url: str, *, data: bytes | None = None, headers: dict | None = None):
        if not url.startswith("http"):
            url = self.base + url
        h = dict(headers or {})
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        return urllib.request.urlopen(req, context=self.context, timeout=60)

    def get(self, path: str, accept: str = "*/*") -> tuple[bytes, str]:
        with self._do("GET", path, headers={"Accept": accept}) as resp:
            body = resp.read(MAX_BLOB + 1)
            if len(body) > MAX_BLOB:
                raise ValueError(f"{path} is larger than {MAX_BLOB} bytes")
            return body, resp.headers.get("Content-Type", "")

    def manifest(self, repo: str, ref: str) -> tuple[bytes, str]:
        body, ctype = self.get(f"/v2/{repo}/manifests/{ref}", MANIFEST_TYPES)
        if ref.startswith("sha256:") and sha256(body) != ref:
            raise ValueError(f"{repo}@{ref}: the registry returned other content")
        return body, ctype

    def blob(self, repo: str, digest: str) -> bytes:
        body, _ = self.get(f"/v2/{repo}/blobs/{digest}")
        if sha256(body) != digest:
            raise ValueError(f"{repo} blob {digest}: the registry returned other content")
        return body

    def has_blob(self, repo: str, digest: str) -> bool:
        try:
            with self._do("HEAD", f"/v2/{repo}/blobs/{digest}"):
                return True
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return False
            raise

    def put_blob(self, repo: str, digest: str, data: bytes) -> None:
        if self.has_blob(repo, digest):
            return
        with self._do("POST", f"/v2/{repo}/blobs/uploads/") as resp:
            location = resp.headers["Location"]
        if not location.startswith("http"):
            location = self.base + location
        sep = "&" if "?" in location else "?"
        url = location + sep + urllib.parse.urlencode({"digest": digest})
        with self._do("PUT", url, data=data, headers={"Content-Type": "application/octet-stream"}):
            pass

    def put_manifest(self, repo: str, ref: str, body: bytes, media_type: str) -> str:
        with self._do("PUT", f"/v2/{repo}/manifests/{ref}", data=body, headers={"Content-Type": media_type}):
            pass
        return sha256(body)


def copy_blobs(src: Registry, src_repo: str, dst: Registry, dst_repo: str, manifest: dict) -> None:
    for b in [manifest["config"], *manifest.get("layers", [])]:
        dst.put_blob(dst_repo, b["digest"], src.blob(src_repo, b["digest"]))


def copy_image(src: Registry, src_repo: str, digest: str, dst: Registry, dst_repo: str) -> dict:
    body, ctype = src.manifest(src_repo, digest)
    m = json.loads(body)
    if "layers" not in m:
        raise ValueError(f"{src_repo}@{digest} is an index; this script copies single-platform images")
    copy_blobs(src, src_repo, dst, dst_repo, m)
    media_type = m.get("mediaType") or ctype
    dst.put_manifest(dst_repo, digest, body, media_type)
    return {"mediaType": media_type, "digest": digest, "size": len(body)}


def attach(src: Registry, src_repo: str, index: dict, dst: Registry, dst_repo: str, subject: dict, *, rewrite: bool) -> None:
    """Push the referrers in index to dst_repo, pointing at subject, and the fallback tag."""
    entries = []
    for entry in index["manifests"]:
        body, _ = src.manifest(src_repo, entry["digest"])
        m = json.loads(body)
        copy_blobs(src, src_repo, dst, dst_repo, m)
        if rewrite:
            # The replay: the same signed bundle, now claiming another image.
            m["subject"] = subject
            body = json.dumps(m, separators=(",", ":")).encode()
        digest = dst.put_manifest(dst_repo, sha256(body), body, m["mediaType"])
        entries.append({**entry, "digest": digest, "size": len(body)})
    fallback = {**index, "manifests": entries}
    dst.put_manifest(dst_repo, "sha256-" + subject["digest"][7:], json.dumps(fallback).encode(), INDEX)


def verifying_context(cafile: str) -> ssl.SSLContext:
    """A TLS client context that trusts only the given CA.

    PROTOCOL_TLS_CLIENT checks the certificate chain and the host name;
    both are set again here so nobody has to remember the defaults.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.load_verify_locations(cafile=cafile)
    return context


def replay(src: Registry, source: str, signed_digest: str, victim_digest: str, dst: Registry, host: str) -> dict:
    """Copy, replay and twin, as the module docstring describes. Returns the three references."""
    index_body, _ = src.manifest(source, "sha256-" + signed_digest[7:])
    index = json.loads(index_body)

    # 1. A faithful copy: the release and its own bundles. Admitting it
    # shows that the cluster can verify from this registry at all.
    signed = copy_image(src, source, signed_digest, dst, "drawbridge")
    attach(src, source, index, dst, "drawbridge", signed, rewrite=False)

    # 2. Another release, carrying the first release's bundles.
    victim = copy_image(src, source, victim_digest, dst, "victim")
    attach(src, source, index, dst, "victim", victim, rewrite=True)

    # 3. The signed release's layers under a new manifest digest.
    body, _ = src.manifest(source, signed_digest)
    m = json.loads(body)
    m.setdefault("annotations", {})["dev.drawbridge.e2e/twin"] = "true"
    twin_body = json.dumps(m, separators=(",", ":")).encode()
    copy_blobs(src, source, dst, "twin", m)
    twin_digest = dst.put_manifest("twin", sha256(twin_body), twin_body, m["mediaType"])
    twin = {"mediaType": m["mediaType"], "digest": twin_digest, "size": len(twin_body)}
    attach(src, source, index, dst, "twin", twin, rewrite=True)

    return {
        "signed": f"{host}/drawbridge@{signed['digest']}",
        "victim": f"{host}/victim@{victim['digest']}",
        "twin": f"{host}/twin@{twin_digest}",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True, help="GHCR repository, e.g. sujith-taridalu/drawbridge")
    ap.add_argument("--signed", required=True, help="digest of the signed release")
    ap.add_argument("--victim", required=True, help="digest of another release to attach its bundles to")
    ap.add_argument("--registry", required=True, help="local registry as this host reaches it, e.g. https://127.0.0.1:5443")
    ap.add_argument("--ca", required=True, help="the local registry's CA certificate")
    ap.add_argument("--cluster-host", required=True, help="the local registry as the cluster reaches it")
    args = ap.parse_args()

    q = urllib.parse.urlencode({"scope": f"repository:{args.source}:pull", "service": "ghcr.io"})
    with urllib.request.urlopen(f"https://ghcr.io/token?{q}", timeout=30) as resp:
        token = json.load(resp)["token"]
    ghcr = Registry("https://ghcr.io", token=token)
    local = Registry(args.registry, context=verifying_context(args.ca))
    json.dump(replay(ghcr, args.source, args.signed, args.victim, local, args.cluster_host), sys.stdout)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
