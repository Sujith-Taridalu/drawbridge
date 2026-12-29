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
import urllib.parse

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_IMAGE_MANIFESTS = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
# A repository reference without a tag or digest, lower case as registries
# require: registry host (optional port), then one or more path segments.
_REPOSITORY = re.compile(r"^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)+$")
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


def label_sbom(sbom: dict, repository: str, digest: str) -> dict:
    """Name the image an SBOM describes by its repository and manifest digest.

    Trivy names the image after the path it was given, which in CI is a
    temporary directory on the runner. A reader of the SBOM, or of its
    attestation, should see which image it describes. The package URL ties
    the document itself to the digest; the attestation's subject already
    does, but only for someone who checks the envelope.
    """
    if not _REPOSITORY.match(repository):
        raise OCIError(f"{repository!r} is not a lower-case repository reference without a tag or digest")
    if not _DIGEST.match(digest):
        raise OCIError(f"digest {digest!r} is not sha256 with 64 lower-case hex digits")
    root = (sbom.get("metadata") or {}).get("component") if isinstance(sbom, dict) else None
    if not isinstance(root, dict) or root.get("type") != "container":
        raise OCIError("the SBOM's metadata.component is not a container image")
    # purl spec, oci type: no namespace; the name is the last path segment;
    # the version is the digest; the registry location is repository_url.
    name = repository.rsplit("/", 1)[1]
    root["name"] = repository
    root["version"] = digest
    root["purl"] = (f"pkg:oci/{name}@{urllib.parse.quote(digest, safe='')}"
                    f"?repository_url={urllib.parse.quote(repository, safe='')}")
    return sbom
