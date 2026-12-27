"""Read OCI data by verified digest. Never extract archive paths or execute layers."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

INDEX = "application/vnd.oci.image.index.v1+json"
SOURCE = "https://github.com/DSLZL/new-api"
DIGEST = re.compile("sha256:[a-f0-9]{64}")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def blob(root, descriptor):
    name = descriptor["digest"]
    if not DIGEST.fullmatch(name) or descriptor.get("urls"):
        raise ValueError("Invalid OCI content reference")
    path = root / "blobs" / "sha256" / name[7:]
    if path.stat().st_size != descriptor["size"]:
        raise ValueError("OCI content size mismatch")
    return path


def unpack(root, archive, arch, revision, tag):
    objects = root / "blobs" / "sha256"
    objects.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, mode="r:") as image:
        for member in image:
            if not member.isfile() or not re.fullmatch(r"blobs/sha256/[a-f0-9]{64}", member.name):
                continue
            dest = objects / member.name.split("/")[-1]
            if dest.exists():
                continue
            with image.extractfile(member) as stream, dest.open("xb") as output:
                checksum = hashlib.sha256()
                while chunk := stream.read(1048576):
                    output.write(chunk)
                    checksum.update(chunk)
                if dest.name != checksum.hexdigest():
                    raise ValueError("Corrupt OCI blob")
        entry = image.getmember("index.json")
        if not entry.isfile() or entry.size > 1048576:
            raise ValueError("Invalid OCI index")
        descriptors = json.load(image.extractfile(entry))["manifests"]
    if len(descriptors) == 1 and descriptors[0]["mediaType"] == INDEX:
        descriptors = json.loads(blob(root, descriptors[0]).read_bytes())["manifests"]
    native, attest = [], []
    for item in descriptors:
        manifest = json.loads(blob(root, item).read_bytes())
        config = json.loads(blob(root, manifest["config"]).read_bytes())
        for layer in manifest["layers"]:
            blob(root, layer)
        if item.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest":
            attest.append((item, manifest))
            continue
        for platform in (config, item["platform"]):
            if platform["architecture"] != arch or platform["os"] != "linux":
                raise ValueError("Unexpected platform")
        labels = config["config"]["Labels"]
        for key, value in (("source", SOURCE), ("revision", revision), ("version", tag)):
            if labels.get("org.opencontainers.image." + key) != value:
                raise ValueError(f"Wrong image {key}")
        native.append(item)
    if len(native) != 1 or not attest:
        raise ValueError("Expected one native image and associated evidence")
    (platform,) = native
    predicates = set()
    for item, manifest in attest:
        if item["annotations"]["vnd.docker.reference.digest"] != platform["digest"]:
            raise ValueError("Unrelated attestation")
        for layer in manifest["layers"]:
            record = json.loads(blob(root, layer).read_bytes())
            if not any(s["digest"].get("sha256") == platform["digest"][7:] for s in record["subject"]):
                raise ValueError("Attestation subject mismatch")
            predicates.add(record["predicateType"])
    if "https://spdx.dev/Document" not in predicates or not any(
            p.startswith("https://slsa.dev/provenance/") for p in predicates):
        raise ValueError("Missing SBOM or provenance")
    return platform, [item for item, _ in attest]


def layout(root, descriptors, ref):
    body = json.dumps({"schemaVersion": 2, "mediaType": INDEX, "manifests": descriptors},
                      separators=(",", ":")).encode()
    descriptor = {"mediaType": INDEX, "digest": digest(body), "size": len(body),
                  "annotations": {"org.opencontainers.image.ref.name": ref}}
    blob_path = root / "blobs" / "sha256" / descriptor["digest"][7:]
    blob_path.write_bytes(body)
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (root / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [descriptor]}))
    return body


def assemble(root, archives, revision, tag):
    descriptors, platforms = [], []
    for arch in ("amd64", "arm64"):
        native, evidence = unpack(root, archives / f"{arch}.tar", arch, revision, tag)
        descriptors += [native, *evidence]
        platforms.append(native["digest"])
    return digest(layout(root, descriptors, "ds")), platforms


if __name__ == "__main__":
    archive, arch, revision, tag, dest = sys.argv[1:]
    root = Path(dest)
    native, _ = unpack(root, archive, arch, revision, tag)
    native["annotations"] = {"org.opencontainers.image.ref.name": "native"}
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (root / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [native]}))
