import hashlib
import io
import json
import tarfile

import pytest

from drawbridge import cli
from drawbridge.oci import OCIError, manifest_digest

MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def _layout(tmp_path, manifests=None, blob=b'{"schemaVersion": 2}', tamper=False, extra=None):
    """Write an OCI image layout tarball and return (path, digest of blob)."""
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    if manifests is None:
        manifests = [{"mediaType": MANIFEST, "digest": digest, "size": len(blob)}]
    files = {
        "oci-layout": b'{"imageLayoutVersion": "1.0.0"}',
        "index.json": json.dumps({"schemaVersion": 2, "manifests": manifests}).encode(),
        "blobs/sha256/" + digest[7:]: blob + (b" " if tamper else b""),
        **(extra or {}),
    }
    path = tmp_path / "image.tar"
    with tarfile.open(path, "w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return str(path), digest


def test_reads_the_manifest_digest(tmp_path):
    path, digest = _layout(tmp_path)
    assert manifest_digest(path) == digest


def test_refuses_a_blob_that_does_not_match_its_digest(tmp_path):
    path, _ = _layout(tmp_path, tamper=True)
    with pytest.raises(OCIError, match="does not match"):
        manifest_digest(path)


def test_refuses_more_than_one_manifest(tmp_path):
    blob = b"{}"
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    entry = {"mediaType": MANIFEST, "digest": digest, "size": len(blob)}
    path, _ = _layout(tmp_path, manifests=[entry, entry], blob=blob)
    with pytest.raises(OCIError, match="exactly one"):
        manifest_digest(path)


def test_refuses_an_image_index(tmp_path):
    # buildx wraps the manifest in an index when it adds provenance
    # attestations; which manifest would then be "the image"?
    blob = b"{}"
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    index = {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": digest, "size": len(blob)}
    path, _ = _layout(tmp_path, manifests=[index], blob=blob)
    with pytest.raises(OCIError, match="not an image manifest"):
        manifest_digest(path)


def test_refuses_something_that_is_not_a_layout(tmp_path):
    path = tmp_path / "x.tar"
    with tarfile.open(path, "w"):
        pass
    with pytest.raises(OCIError):
        manifest_digest(str(path))


def test_cli_prints_and_checks_the_digest(tmp_path, capsys):
    path, digest = _layout(tmp_path)
    assert cli.main(["image-digest", path]) == 0
    assert capsys.readouterr().out.strip() == digest
    assert cli.main(["image-digest", path, "--expect", digest]) == 0
    assert cli.main(["image-digest", path, "--expect", "sha256:" + "0" * 64]) == 1
    assert "does not match" in capsys.readouterr().err
