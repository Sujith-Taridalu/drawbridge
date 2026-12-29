import hashlib
import io
import json
import tarfile

import pytest

from drawbridge import cli
from drawbridge.oci import OCIError, label_sbom, manifest_digest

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


DIGEST = "sha256:" + "ab" * 32


def _sbom(name="/home/runner/work/_temp/oci", type="container"):
    """The shape Trivy writes for trivy image --input DIR --format cyclonedx."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {"component": {"bom-ref": "root", "type": type, "name": name,
                                   "properties": [{"name": "aquasecurity:trivy:DiffID", "value": "sha256:1"}]}},
        "components": [{"bom-ref": "c1", "type": "library", "name": "tzdata"}],
    }


def test_sbom_names_the_image_by_repository_and_digest():
    sbom = label_sbom(_sbom(), "ghcr.io/acme/web", DIGEST)
    root = sbom["metadata"]["component"]
    assert root["name"] == "ghcr.io/acme/web"
    assert root["version"] == DIGEST
    # purl spec, oci type: name is the last path segment, version the digest,
    # registry location in repository_url; all percent-encoded.
    assert root["purl"] == "pkg:oci/web@sha256%3A" + "ab" * 32 + "?repository_url=ghcr.io%2Facme%2Fweb"
    # Everything else Trivy wrote is kept.
    assert root["bom-ref"] == "root" and root["properties"][0]["value"] == "sha256:1"
    assert sbom["components"] == _sbom()["components"]


@pytest.mark.parametrize("image", ["ghcr.io/acme/web:1.0", "ghcr.io/acme/web@" + DIGEST, "GHCR.io/Acme/Web", "web", ""])
def test_sbom_label_refuses_anything_but_a_plain_repository(image):
    with pytest.raises(OCIError, match="repository"):
        label_sbom(_sbom(), image, DIGEST)


def test_sbom_label_refuses_a_bad_digest():
    with pytest.raises(OCIError, match="digest"):
        label_sbom(_sbom(), "ghcr.io/acme/web", "sha256:abc")


@pytest.mark.parametrize("sbom", [{}, {"metadata": {}}, _sbom(type="application")])
def test_sbom_label_refuses_an_sbom_that_does_not_describe_an_image(sbom):
    with pytest.raises(OCIError):
        label_sbom(sbom, "ghcr.io/acme/web", DIGEST)


def test_cli_labels_the_sbom_in_place(tmp_path):
    path = tmp_path / "sbom.cdx.json"
    path.write_text(json.dumps(_sbom()))
    assert cli.main(["sbom-label", str(path), "--image", "ghcr.io/acme/web", "--digest", DIGEST]) == 0
    assert json.loads(path.read_text())["metadata"]["component"]["name"] == "ghcr.io/acme/web"
    assert cli.main(["sbom-label", str(path), "--image", "ghcr.io/acme/web:1", "--digest", DIGEST]) == 2


def test_cli_prints_and_checks_the_digest(tmp_path, capsys):
    path, digest = _layout(tmp_path)
    assert cli.main(["image-digest", path]) == 0
    assert capsys.readouterr().out.strip() == digest
    assert cli.main(["image-digest", path, "--expect", digest]) == 0
    assert cli.main(["image-digest", path, "--expect", "sha256:" + "0" * 64]) == 1
    assert "does not match" in capsys.readouterr().err
