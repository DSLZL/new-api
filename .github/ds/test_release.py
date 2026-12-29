import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import control
import oci
import publish
from retention import candidates
import sync

TAG = "v1.0.0-rc.53-DS"
SHA = "1" * 40
OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64
TARGET = {"tag": TAG[:-3], "sha": "2" * 40}


def build(i=1, tag=TAG):
    return {"digest": NEW, "revision": SHA, "sequence": i, "tag": tag, "upstream": TARGET,
            "commit_tag": tag + "-" + SHA[:9]}


class Publishing(unittest.TestCase):
    def setUp(self):
        self.status = Mock()
        self.status.data = {
            "published": dict(build(), digest=OLD, revision="3" * 40),
            "pending": {"build": build(2), "before": {TAG: OLD, "latest": OLD}, "first": False},
        }
        self.images = {TAG: OLD, "latest": OLD}
        self.enterContext(patch.object(publish, "manifest", side_effect=self.images.get))
        self.enterContext(patch.object(publish, "resolve", return_value=TARGET))
        self.enterContext(patch.object(publish, "current", return_value=SHA))
        self.write = self.enterContext(patch.object(publish, "alias", side_effect=self.images.__setitem__))

    def test_promotion_and_short_hash_collision(self):
        publish.promote(self.status)
        self.assertEqual(set(self.images.values()), {NEW})
        self.assertEqual(self.status.data["published"]["sequence"], 2)
        self.assertNotIn("pending", self.status.data)
        self.assertEqual(publish.immutable_tag(TAG, SHA[:9] + "2" * 31, [build()]), TAG + "-" + SHA[:9] + "2")

    def test_partial_promotion_then_recovery(self):
        def interrupt(name, index):
            if name == "latest":
                raise ValueError("Interrupted")
            self.images[name] = index

        self.write.side_effect = interrupt
        with self.assertRaises(ValueError):
            publish.promote(self.status)
        self.assertEqual(self.images[TAG], OLD)
        self.assertEqual(self.status.data["published"]["digest"], OLD)
        self.assertIn("pending", self.status.data)
        self.write.side_effect = self.images.__setitem__
        publish.promote(self.status)
        self.assertEqual(self.images["latest"], NEW)

    def test_unknown_owner_is_not_overwritten(self):
        self.images["latest"] = "other"
        with self.assertRaises(ValueError):
            publish.promote(self.status)
        self.assertEqual(self.images["latest"], "other")
        self.assertEqual(self.images[TAG], OLD)
        self.status.write.assert_called_once_with("reconcile")

    def test_stale_main_or_commit_label(self):
        self.images[build()["commit_tag"]] = OLD
        with self.assertRaises(ValueError):
            publish.promote(self.status)
        self.write.assert_not_called()
        self.images.pop(build()["commit_tag"])
        with patch.object(publish, "current", return_value="4" * 40):
            with self.assertRaises(ValueError):
                publish.promote(self.status)
        self.assertEqual(self.images["latest"], OLD)

    def test_release_is_created_once_and_never_moved(self):
        with patch.object(publish, "git", return_value=SHA + " refs/tags/" + TAG), \
                patch.object(publish, "api") as api, \
                patch.object(publish.subprocess, "run") as request:
            request.return_value = subprocess.CompletedProcess([], 1, b"", b"HTTP 404")
            publish.release(build(), True, None)
            self.assertIn(NEW, api.call_args.kwargs["body"])
            self.assertIn(TARGET["tag"], api.call_args.kwargs["body"])
            request.return_value = subprocess.CompletedProcess([], 0, json.dumps({"body": NEW}).encode())
            publish.release(build(), True, None)
            publish.release(build(2), False, build())
            api.assert_called_once()

    def test_no_old_or_unlinked_package(self):
        for identity, repo in [(publish.OLD_PACKAGE, sync.REPO), (123, "other/repo")]:
            with patch.dict(os.environ, DS_PACKAGE_ID=str(identity)), patch.object(
                publish, "api", return_value={"id": identity, "visibility": "public", "repository": {"full_name": repo}}
            ), self.assertRaises(ValueError):
                publish.package()

    def test_retention_is_per_release_and_transitive(self):
        builds = [dict(build(i), digest=f"sha256:{i:064x}") for i in range(1, 13)]
        builds.append(dict(build(13, "v1.1.0-DS"), digest=OLD))
        objects = {b["digest"]: (b["sequence"], {b["commit_tag"]}, {}) for b in builds}
        shared = "sha256:" + "f" * 64
        objects[shared] = (14, set(), {})
        objects[NEW] = (15, {shared.replace(":", "-") + ".sig"}, {})
        for record in builds[:2]:
            objects[record["digest"]][2]["manifests"] = [{"digest": shared}]
        self.assertEqual(candidates(builds, objects, {OLD}), [builds[1]["digest"]])
        self.assertEqual(candidates(builds, objects, {OLD, builds[1]["digest"]}), [])
        del objects[shared]
        with self.assertRaises(ValueError):
            candidates(builds, objects, {OLD})


class NativeArchive(unittest.TestCase):
    def test_cache_failure_retries_the_same_revision_without_remote_cache(self):
        script = Path(__file__).with_name("build.sh").resolve()
        with TemporaryDirectory() as tmp:
            result = subprocess.run(["bash", "-c", """
                git() { echo "$DS_SHA"; }
                go() { echo "$ARCH"; }
                sleep() { :; }
                docker() {
                    echo "$*"
                    [[ "$*" == *--cache-from* ]] && return 1
                    exit 0
                }
                source "$1"
            """, "test", script.as_posix()], cwd=tmp, capture_output=True, text=True, check=True,
                env=dict(os.environ, ARCH="arm64", DS_SHA=SHA, DS_TAG=TAG, RUNNER_TEMP=tmp,
                         ACTIONS_RUNTIME_TOKEN="fixture", ACTIONS_RESULTS_URL="https://example.invalid/"))
        attempts = result.stdout.splitlines()
        self.assertEqual(len(attempts), 2, result.stdout)
        first, retry = attempts
        self.assertIn("scope=ds-arm64", first)
        self.assertIn("--cache-to", first)
        self.assertNotIn("--cache-", retry)
        self.assertIn(f"DS_REVISION={SHA}", retry)

    def archive(self, path, architecture, revision, sbom=True, named=True):
        with tarfile.open(path, "w") as archive:
            def put(value, name=None):
                data = json.dumps(value).encode()
                digest = oci.digest(data)
                info = tarfile.TarInfo(name or "blobs/sha256/" + digest[7:])
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
                return {"digest": digest, "size": len(data), "mediaType": "application/vnd.oci.image.manifest.v1+json"}

            platform = {"architecture": architecture, "os": "linux"}
            labels = {"org.opencontainers.image." + k: v for k, v in
                      [("revision", revision), ("version", TAG), ("source", oci.SOURCE)]}
            config = put({**platform, "config": {"Labels": labels}})
            image = put({"config": config, "layers": [put("layer")]})
            image["platform"] = platform
            types = ["https://slsa.dev/provenance/v1"]
            if sbom:
                types.append("https://spdx.dev/Document")
            subjects = [{"digest": {"sha256": image["digest"][7:]}}] if named else []
            layers = [put({"predicateType": kind, "subject": subjects})
                      for kind in types]
            proof = put({"config": put({}), "layers": layers})
            proof["annotations"] = {"vnd.docker.reference.type": "attestation-manifest",
                                    "vnd.docker.reference.digest": image["digest"]}
            put({"manifests": [image, proof]}, "index.json")

    def test_same_revision_and_attestations_required(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "native.tar"
            for arch, rev, sbom in (("amd64", SHA, True), ("arm64", "f" * 40, True), ("arm64", SHA, False)):
                self.archive(archive, arch, rev, sbom)
                with self.assertRaises(ValueError):
                    oci.unpack(root, archive, "arm64", SHA, TAG)
            self.archive(archive, "arm64", SHA, named=False)
            with self.assertRaisesRegex(ValueError, "subject mismatch"):
                oci.unpack(root, archive, "arm64", SHA, TAG)
            self.archive(archive, "arm64", SHA)
            archive.rename(root / "arm64.tar")
            with self.assertRaises(FileNotFoundError):
                oci.assemble(root, root, SHA, TAG)
            self.archive(root / "amd64.tar", "amd64", "f" * 40)
            with self.assertRaisesRegex(ValueError, "revision"):
                oci.assemble(root, root, SHA, TAG)
            self.archive(root / "amd64.tar", "amd64", SHA)
            index, platforms = oci.assemble(root, root, SHA, TAG)
            data = (root / "blobs" / "sha256" / index[7:]).read_bytes()
            self.assertEqual(oci.digest(data), index)
            self.assertEqual(len(json.loads(data)["manifests"]), 4)
            self.assertEqual(len(set(platforms)), 2)


class Reporting(unittest.TestCase):
    def test_failed_checks_preserve_last_release_and_hide_diagnostics(self):
        data = {"head": SHA, "target": TARGET, "state_ref": "old", "run": 23}
        state = {"schema_version": 1, "published": build()}
        with patch.object(control, "read_state", return_value=("old", state)), \
                patch.object(control, "current", return_value=SHA), \
                patch.object(control, "commit", return_value="next") as commit, \
                patch.object(control, "push") as push:
            status = control.Status(data)
            control.coordinate(dict(data, mode="publish"), status, "retry", ["private error"])
            saved = commit.call_args.args[1]["status.json"]
            self.assertNotIn("private error", json.dumps(saved))
            self.assertEqual(saved["attempt"]["result"], "retry")
            self.assertEqual(saved["published"], build())
            push.assert_called_once_with("next", "ds-status")
            with self.assertRaises(ValueError):
                control.Status(dict(data, run=1))

    def test_existing_repair_is_not_replaced(self):
        with patch.object(control, "api", return_value=[{"number": 9}]), patch.object(control, "push") as push:
            self.assertEqual(control.repair({"head": SHA}, []), 9)
            push.assert_not_called()

    def test_closed_pr_is_not_a_repair(self):
        state = {"published": build(), "blocked": {"pr": 81}}
        with patch.object(sync, "ancestor", return_value=True), \
                patch.object(sync, "api", return_value={"number": 81, "merged": False}), \
                patch.object(sync, "latest", return_value=TARGET):
            self.assertEqual(sync.plan(SHA, state, "", "schedule")["mode"], "blocked")

    def test_initial_scope_is_exact(self):
        with patch.object(sync, "resolve", return_value=sync.FIRST_RELEASE), \
                patch.object(sync, "ancestor", return_value=True), \
                patch.object(sync, "git", return_value=sync.FIRST_PARENT):
            self.assertEqual(sync.plan(SHA, {"published": None}, SHA, "push")["target"], sync.FIRST_RELEASE)
            with self.assertRaises(ValueError):
                sync.plan(SHA, {"published": None}, "other", "push")
