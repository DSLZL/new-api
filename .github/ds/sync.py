"""Plan an exact merge in a read-only checkout. Never execute the proposed tree."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import time
from shards import WEB_PARTS

REPO = "DSLZL/new-api"
UPSTREAM = "QuantumNous/new-api"
FIRST = "819d5665dc690a21b186cdb2d6168ffc79c88bc1"
FIRST_PARENT = "712452ffe007248016bf678228210b73af3f1204"
FIRST_RELEASE = {"tag": "v1.0.0-rc.53", "sha": "0143253591179419b6a1a374ee8e350018dd6c66"}
SHA = re.compile("[0-9a-f]{40}")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-(?:rc|alpha|beta|patch)\.[0-9]+)?(?:\.[0-9]+)?")
PRIVILEGED = (".github/workflows/", ".github/actions/", ".github/ds/", ".gitmodules", ".gitattributes")
REMOTE = f"https://github.com/{UPSTREAM}.git"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout.decode().strip()


def git(*args):
    return command("git", *args)


def retry(operation, wait=time.sleep):
    for attempt in range(4):
        try:
            return operation()
        except (subprocess.CalledProcessError, TimeoutError, ConnectionError):
            if attempt == 3:
                raise
            wait(5 * 2**attempt)


def api(path, **fields):
    args = ["gh", "api", path]
    for key, value in fields.items():
        args.extend(["-f", f"{key}={value}"])
    return json.loads(command(*args))


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def ancestor(old, new):
    result = subprocess.run(["git", "merge-base", "--is-ancestor", old, new])
    if result.returncode > 1:
        raise RuntimeError("Missing commit history")
    return result.returncode == 0


def resolve(tag, remote=REMOTE):
    if not TAG.fullmatch(tag) or len(tag) > 84:
        raise ValueError("Unsafe or unsupported upstream tag")
    git("fetch", "--no-tags", remote, f"refs/tags/{tag}")
    return {"tag": tag, "sha": git("rev-parse", "FETCH_HEAD^{commit}")}


def latest():
    release = api(f"repos/{UPSTREAM}/releases/latest")
    if release["draft"]:
        raise ValueError("Unexpected draft")
    return resolve(release["tag_name"])


def changed(old, new):
    paths = git("diff", "--no-renames", "--name-only", "-z", old, new)
    return paths.rstrip("\0").split("\0") if paths else []


def candidate(head, previous, target):
    old, new = previous["sha"], target["sha"]
    if not ancestor(old, head) or not ancestor(old, new):
        return {"issue": "divergent-history"}
    if previous["tag"] == target["tag"] and old != new:
        return {"issue": "moved-tag"}
    if ancestor(new, head):
        return {"sha": head}
    paths = changed(git("merge-base", head, new), new)
    if any(p.startswith(PRIVILEGED) for p in paths):
        return {"issue": "privileged-change"}
    tree = subprocess.run(["git", "merge-tree", "--write-tree", "--name-only", head, new],
                          capture_output=True, text=True)
    if tree.returncode == 1:
        files = tree.stdout.partition("\n")[2].partition("\n\n")[0].splitlines()
        return {"issue": "merge-conflict", "files": files[:50]}
    tree.check_returncode()
    tree_id = tree.stdout.splitlines()[0]
    message = f"Merge {UPSTREAM} {target['tag']} into main"
    return {"sha": git("commit-tree", tree_id, "-p", head, "-p", new, "-m", message)}


def read_state():
    listing = git("ls-remote", "--heads", "origin", "refs/heads/ds-status")
    if not listing:
        return "", {"schema_version": 1, "published": None}
    git("fetch", "--no-tags", "origin", "refs/heads/ds-status")
    ref = git("rev-parse", "FETCH_HEAD")
    state = json.loads(git("show", f"{ref}:status.json"))
    if state["schema_version"] != 1:
        raise ValueError("Unknown public status schema")
    return ref, state


def plan(head, state, bootstrap, event):
    published = state["published"]
    if not published:
        if (head != bootstrap or not ancestor(FIRST, head) or git("rev-parse", FIRST + "^") != FIRST_PARENT
                or not ancestor(FIRST_RELEASE["sha"], FIRST_PARENT)):
            raise ValueError("First release must match the reviewed commit and baseline")
        if resolve(FIRST_RELEASE["tag"]) != FIRST_RELEASE:
            raise ValueError("First upstream tag moved")
        # FIRST is the accepted fork baseline, including its reviewed DB migration.
        return {"mode": "publish", "sha": head, "target": FIRST_RELEASE, "base": FIRST}

    previous = published["upstream"]
    if not ancestor(published["revision"], head):
        raise ValueError("Published history is no longer on main")
    if state.get("pending"):
        return {"mode": "recover", "target": state["pending"]["target"]}
    merging = state.get("merging")
    if merging and not state.get("blocked") and not state.get("repaired") and ancestor(merging["revision"], head):
        return {"mode": "publish", "sha": head, "target": merging["target"], "base": published["revision"]}
    if state.get("blocked"):
        repair = api(f"repos/{REPO}/pulls/{int(state['blocked']['pr'])}")
        if (not repair["merged"] or not ancestor(repair["merge_commit_sha"], head)
                or git("ls-tree", head, "--", ".github/ds-repair.json")):
            return {"mode": "blocked", "target": latest(), "pr": repair["number"]}
        return {"mode": "recheck", "sha": head, "target": latest()}

    if resolve(previous["tag"]) != previous:
        raise ValueError("Previously accepted tag moved")
    accepted = state.get("accepted", previous)
    if not ancestor(accepted["sha"], head):
        raise ValueError("Accepted upstream history missing")
    if head != published["revision"] and not state.get("repaired"):
        return {"mode": "publish", "sha": head, "target": accepted, "base": published["revision"]}
    if event == "push" and head == published["revision"]:
        return {"mode": "noop", "target": accepted}
    target = latest()
    if target == accepted and head == published["revision"]:
        return {"mode": "noop", "target": target}
    decision = candidate(head, accepted, target)
    if "issue" in decision:
        return {"mode": "repair", "target": target, **decision}
    mode = "publish" if decision["sha"] == head else "merge"
    return {"mode": mode, "target": target, "base": head, **decision}


def check_refs(plan, current, target):
    if plan["head"] != current or plan["target"] != target:
        raise ValueError("Discarding stale candidate")
    if plan["mode"] == "merge":
        parents = git("show", "-s", "--format=%P", plan["sha"]).split()
        if parents != [current, target["sha"]]:
            raise ValueError("Unexpected merge parents")


def prepare():
    head = git("rev-parse", "HEAD")
    if head != os.environ["GITHUB_SHA"] or head != git("ls-remote", "origin", "refs/heads/main").split()[0]:
        raise ValueError("Obsolete run")
    ref, state = retry(read_state)
    data = retry(lambda: plan(head, state, os.environ.get("BOOTSTRAP_SHA"), os.environ["GITHUB_EVENT_NAME"]))
    data.update(head=head, state_ref=ref, run=int(os.environ["GITHUB_RUN_ID"]))
    if data["mode"] == "merge":
        old = state["published"]["upstream"]["sha"]
        data["fork_base"] = git("merge-base", head, data["target"]["sha"])
        if not ancestor(old, data["fork_base"]):
            raise ValueError("Unexpected upstream ancestry")
        git("update-ref", "refs/ds/candidate", data["sha"])
        git("bundle", "create", "candidate.bundle", "refs/ds/candidate", "^" + head)
    Path("plan.json").write_text(json.dumps(data))
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print("parts=" + json.dumps(["go", *WEB_PARTS]), file=output)
        print("mode=" + data["mode"], file=output)
        print("tag=" + data["target"]["tag"] + "-DS", file=output)
        print("sha=" + data.get("sha", head), file=output)


if __name__ == "__main__":
    prepare()
