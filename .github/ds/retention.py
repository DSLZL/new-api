"""Preview retention from complete GHCR version and manifest inventories."""
import json
import os
from collections import defaultdict
from oci import DIGEST
from publish import IMAGE, history, manifest, package, protected
from sync import command, git, read_state

VERSIONS = "users/DSLZL/packages/container/new-api/versions"


def inventory():
    pages = json.loads(command("gh", "api", "--paginate", "--slurp", VERSIONS + "?per_page=100"))
    records = {}
    if not pages or any(len(page) != 100 for page in pages[:-1]):
        raise ValueError("Incomplete pagination")
    for page in pages:
        for item in page:
            key = item["name"]
            if not DIGEST.fullmatch(key) or key in records:
                raise ValueError("Ambiguous registry inventory")
            tags = set(item["metadata"]["container"]["tags"])
            raw = command("skopeo", "inspect", "--no-creds", "--raw", f"docker://{IMAGE}@{key}")
            doc = json.loads(raw)
            if doc.get("schemaVersion") != 2 or not ("manifests" in doc or "layers" in doc):
                raise ValueError("Unknown manifest type")
            records[key] = (item["id"], tags, doc)
    return records


def candidates(builds, objects, live):
    edges = defaultdict(set)
    owners = {b["digest"]: b["commit_tag"] for b in builds}
    keep = protected(builds, live)
    roots = set(owners) & objects.keys()
    if not keep <= objects.keys():
        raise ValueError("Missing protected index")
    for key, (_, tags, doc) in objects.items():
        edges[key].update(child["digest"] for child in doc.get("manifests", []))
        if "subject" in doc:
            subject = doc["subject"]["digest"]
            edges[subject].add(key)
            edges[key].add(subject)
        for tag in tags:
            if tag in (owners.get(key), "stage-" + key[7:]):
                continue
            subject = tag.split(".")[0].replace("sha256-", "sha256:")
            if DIGEST.fullmatch(subject) and tag.endswith((".sig", ".att", ".sbom")):
                edges[subject].add(key)
                edges[key].add(subject)
            else:
                keep.add(key)
    if not (set(edges) | {v for refs in edges.values() for v in refs}) <= objects.keys():
        raise ValueError("Incomplete reference graph")

    def reachable(start):
        seen, pending = set(), list(start)
        while pending:
            node = pending.pop()
            if node not in seen:
                seen.add(node)
                pending.extend(edges[node])
        return seen

    owned = reachable(roots)
    # Unknown objects and all their dependencies are outside our deletion authority.
    safe = owned - reachable(keep | (objects.keys() - owned))
    return sorted(safe, key=lambda key: (key not in roots, key))


def cleanup():
    package()
    ref, state = read_state()
    if state.get("pending") or state["attempt"]["result"] != "published":
        raise ValueError("Release has not converged")
    builds = history(ref)
    live = manifest("latest")
    if live != state["published"]["digest"]:
        raise ValueError("Unexpected latest")
    objects = inventory()
    remove = candidates(builds, objects, {live})
    print("Unreferenced DS versions after per-release retention:", remove)
    if not remove or os.getenv("DS_CLEANUP") != "enabled":
        return
    package()
    if (read_state()[0] != ref or inventory() != objects or manifest("latest") != live
            or git("ls-remote", "origin", "refs/heads/main").split()[0] != state["published"]["revision"]):
        raise ValueError("Registry or main changed since preview")
    for key in remove:
        version = objects[key][0]
        command("gh", "api", "--method", "DELETE", f"{VERSIONS}/{int(version)}")


if __name__ == "__main__":
    cleanup()
