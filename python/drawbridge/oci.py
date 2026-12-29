"""The manifest digest of an OCI image layout tarball.

CI builds the image once, as an OCI tarball, and then scans it, gates it,
pushes it and signs it in separate jobs. The manifest digest is how each
job proves it holds the image the previous one judged: it is the hash a
registry serves, a deploy references and cosign signs.

The tarball is read, never extracted, so a hostile archive cannot write
outside a directory (the classic tar path-traversal problem).
"""

from __future__ import annotations

import hashlib
import json
import re
import tarfile

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_IMAGE_MANIFESTS = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
_MAX_INDEX_BYTES = 1 << 20
_MAX_MANIFEST_BYTES = 4 << 20


class OCIError(Exception):
    """The file is not a single-image OCI layout, or it is inconsistent."""


def _read(tar: tarfile.TarFile, name: str, limit: int) -> bytes:
    for candidate in (name, "./" + name):
        try:
            member = tar.getmember(candidate)
        except KeyError:
            continue
        if not member.isfile() or member.size > limit:
            raise OCIError(f"{name} in the layout is not a regular file of at most {limit} bytes")
        return tar.extractfile(member).read()
    raise OCIError(f"{name} not found; is this an OCI image layout tarball?")


def manifest_digest(path: str) -> str:
    """Return the digest of the one image manifest in the layout at path.

    Refuses a layout with several manifests or an image index (buildx adds
    one for provenance attestations), because then "the image" is
    ambiguous. Checks that the manifest blob really hashes to its digest.
    """
    try:
        with tarfile.open(path) as tar:
            try:
                index = json.loads(_read(tar, "index.json", _MAX_INDEX_BYTES))
            except json.JSONDecodeError as exc:
                raise OCIError(f"index.json is not JSON: {exc}") from exc
            manifests = index.get("manifests") if isinstance(index, dict) else None
            if not isinstance(manifests, list) or len(manifests) != 1:
                count = len(manifests) if isinstance(manifests, list) else 0
                raise OCIError(f"expected exactly one manifest in index.json, found {count}; "
                               "build with --provenance=false --sbom=false")
            entry = manifests[0]
            if entry.get("mediaType") not in _IMAGE_MANIFESTS:
                raise OCIError(f"index.json points to {entry.get('mediaType')!r}, not an image manifest")
            digest = entry.get("digest", "")
            if not _DIGEST.match(digest):
                raise OCIError(f"manifest digest {digest!r} is not sha256 with 64 lower-case hex digits")
            blob = _read(tar, "blobs/sha256/" + digest.removeprefix("sha256:"), _MAX_MANIFEST_BYTES)
    except (tarfile.TarError, OSError) as exc:
        raise OCIError(f"cannot read {path}: {exc}") from exc
    if "sha256:" + hashlib.sha256(blob).hexdigest() != digest:
        raise OCIError("the manifest blob does not match its digest; the layout has been altered")
    return digest
