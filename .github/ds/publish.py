"""Publish only verified indexes to the explicitly approved replacement package."""
from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from control import Status, current
from oci import DIGEST, digest, layout, unpack
from sync import REPO, UPSTREAM, api, command, git, now, retry, resolve

IMAGE = "ghcr.io/dslzl/new-api"
OLD_PACKAGE = 11347894
ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY = f"https://github.com/{REPO}/.github/workflows/ds.yml@refs/heads/main"


def package():
    expected = int(os.environ["DS_PACKAGE_ID"])
    info = api("users/DSLZL/packages/container/new-api")
    if (expected <= 0 or expected == OLD_PACKAGE or info["id"] != expected
            or info["visibility"] != "public" or info["repository"]["full_name"] != REPO):
        raise ValueError("Replacement package is not approved, public and linked to this fork")


def manifest(ref):
    suffix = "@" + ref if DIGEST.fullmatch(ref) else ":" + ref
    result = subprocess.run(["skopeo", "inspect", "--no-creds", "--raw", "docker://" + IMAGE + suffix],
                            capture_output=True)
    if result.returncode and b"manifest unknown" in result.stderr.lower():
        return None
    result.check_returncode()
    return digest(result.stdout)


def alias(tag, index):
    command("skopeo", "copy", "--all", "--preserve-digests",
            f"docker://{IMAGE}@{index}", f"docker://{IMAGE}:{tag}")
    if manifest(tag) != index:
        raise ConnectionError("Tag read-back failed")


def history(ref):
    if not ref:
        return []
    paths = git("ls-tree", "-r", "--name-only", ref, "--", "builds/").splitlines()
    return [json.loads(git("show", f"{ref}:{path}")) for path in paths]


def immutable_tag(tag, revision, builds):
    for size in range(9, 41):
        name = f"{tag}-{revision[:size]}"
        owner = next((b for b in builds if b["commit_tag"] == name), None)
        if not owner or owner["revision"] == revision:
            return name
    raise ValueError("Conflicting revision mapping")


def protected(builds, live):
    versions = defaultdict(dict)
    for record in sorted(builds, key=lambda r: r["sequence"]):
        versions[record["tag"]][record["digest"]] = record
    keep = set(live)
    for group in versions.values():
        unique = list(group)
        keep.update(unique[:1] + unique[-10:])
    return keep


def release(build, first, previous):
    if not first:
        return
    tag = build["tag"]
    revision = build["revision"]
    ref = f"refs/tags/{tag}"
    remote = git("ls-remote", "origin", ref)
    if not remote:
        api(f"repos/{REPO}/git/refs", ref=ref, sha=revision)
    if git("ls-remote", "origin", ref).split()[0] != revision:
        raise ValueError("Refusing to move an existing release tag")
    start = previous["revision"] if previous else build["upstream"]["sha"]
    notes = "\n\n".join([
        f"[Upstream notes](https://github.com/{UPSTREAM}/releases/tag/{build['upstream']['tag']})",
        f"[Fork changes](https://github.com/{REPO}/compare/{start}...{revision})",
        f"First image `{IMAGE}@{build['digest']}`",
        f"`docker pull {IMAGE}:latest`",
        f"[Current build](https://github.com/{REPO}/blob/ds-status/status.json)"])
    result = subprocess.run(["gh", "api", f"repos/{REPO}/releases/tags/{tag}"], capture_output=True)
    if result.returncode == 0:
        if build["digest"] not in json.loads(result.stdout)["body"]:
            raise ValueError("Release digest differs")
    elif b"HTTP 404" in result.stderr:
        api(f"repos/{REPO}/releases", tag_name=tag, name=tag, target_commitish=revision, body=notes)
    else:
        result.check_returncode()


def stage(plan, root, builds):
    revision, tag = plan["sha"], plan["target"]["tag"] + "-DS"
    if revision == os.environ["DS_BOOTSTRAP_SHA"]:
        run = api(f"repos/{REPO}/actions/runs/{int(os.environ['DS_STAGED_RUN'])}")
        if (run["head_sha"] != revision or run["head_branch"] != "main"
                or run["path"] != ".github/workflows/ds.yml" or run["conclusion"] != "success"
                or run["event"] not in ("push", "workflow_dispatch", "schedule")):
            raise ValueError("Unverified staging run")
    descriptors, platforms = [], []
    for arch in ("amd64", "arm64"):
        archive = Path(os.environ["RUNNER_TEMP"]) / "images" / (arch + ".tar")
        native, evidence = unpack(root, archive, arch, revision, tag)
        descriptors += [native, *evidence]
        platforms.append(native["digest"])
    index = digest(layout(root, descriptors, "ds"))
    name = immutable_tag(tag, revision, builds)
    if any(b["revision"] == revision and b["digest"] != index for b in builds):
        raise ValueError("Already published revision has a different digest")
    if manifest(name) not in (None, index):
        raise ValueError("Immutable tag is already in use")
    retry(lambda: command("skopeo", "copy", "--all", "--preserve-digests",
                          f"oci:{root}:ds", f"docker://{IMAGE}:stage-{index[7:]}"))
    if manifest(index) != index:
        raise ValueError("Immutable index changed in transit")
    for subject in [*platforms, index]:
        retry(lambda: command("cosign", "sign", "--yes", f"{IMAGE}@{subject}"))
        command("cosign", "verify", "--certificate-identity", IDENTITY,
                "--certificate-oidc-issuer", ISSUER, f"{IMAGE}@{subject}")
    with TemporaryDirectory() as anonymous:
        retry(lambda: command("skopeo", "copy", "--src-no-creds", "--all", "--preserve-digests",
                              f"docker://{IMAGE}@{index}", f"oci:{anonymous}:verify"))
    return {"tag": tag, "revision": revision, "upstream": plan["target"], "digest": index,
            "commit_tag": name, "sequence": 1 + max((b["sequence"] for b in builds), default=0)}


def promote(status):
    pending = status.data["pending"]
    build = pending["build"]
    tag, index = build["tag"], build["digest"]
    previous = status.data["published"]
    names = (tag, "latest")
    old = pending["before"]
    if manifest(build["commit_tag"]) not in (None, index):
        raise ValueError("Commit tag already belongs to a different image")
    if manifest(build["commit_tag"]) != index:
        retry(lambda: alias(build["commit_tag"], index))
    try:
        for name in names:
            if current() != build["revision"] or resolve(build["upstream"]["tag"]) != build["upstream"]:
                raise ValueError("Stale publication")
            observed = manifest(name)
            if observed == index:
                continue
            if observed != old[name]:
                raise ValueError("Unexpected alias change")
            retry(lambda: alias(name, index))
        if any(manifest(name) != index for name in names):
            raise ValueError("Aliases disagree")
    except Exception:
        for name in reversed(names):
            if manifest(name) == index and old[name] and old[name] != index:
                retry(lambda: alias(name, old[name]))
        if all(manifest(n) == old[n] for n in names) and current() != build["revision"]:
            status.data.pop("pending")
        status.write("reconcile")
        raise
    retry(lambda: release(build, pending["first"], previous))
    build["published_at"] = now()
    status.data["published"] = build
    for key in ("pending", "merging", "repaired"):
        status.data.pop(key, None)
    status.write("published", {f"builds/{build['revision']}.json": build})


def publish(plan):
    status = Status(plan)
    if os.environ["DS_BUILD"] in ("failure", "cancelled"):
        status.write("retry")
        raise RuntimeError("Incomplete native builds")
    retry(package)
    if not status.data.get("pending"):
        builds = history(status.ref)
        before = {name: manifest(name) for name in (plan["target"]["tag"] + "-DS", "latest")}
        previous = status.data["published"]
        if previous and before["latest"] != previous["digest"]:
            raise ValueError("Registry differs from published state")
        with TemporaryDirectory() as tmp:
            build = stage(plan, Path(tmp), builds)
        status.data["pending"] = {"build": build, "target": plan["target"], "before": before,
                                  "first": not any(b["tag"] == build["tag"] for b in builds)}
        status.write("publishing")
    promote(status)


if __name__ == "__main__":
    publish(json.loads(Path("plan.json").read_text()))
