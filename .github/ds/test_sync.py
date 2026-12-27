import json
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import unittest
from unittest.mock import patch

import checks
from evaluate import classify
import sync
from sync import candidate, git


class SyncTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        git("init", "-b", "main")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Fixture")
        Path("go.mod").write_text("module example.test/app\n")
        self.old = self.commit("item", "base")
        self.previous = {"tag": "v1.0.0", "sha": self.old}
        git("tag", "-a", "v1.0.0", "-m", "annotated")
        git("branch", "upstream")

    def commit(self, path, text):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text)
        git("add", ".")
        git("commit", "-m", "fixture")
        return git("rev-parse", "HEAD")

    def branches(self, upstream_path="official", local_path="local"):
        git("switch", "-q", "upstream")
        target = {"tag": "v1.1.0-rc.2", "sha": self.commit(upstream_path, "new")}
        git("switch", "-q", "main")
        return self.commit(local_path, "mine"), target

    def test_exact_merge_and_races(self):
        head, target = self.branches()
        result = candidate(head, self.previous, target)
        data = dict(result, mode="merge", head=head, target=target)
        sync.check_refs(data, head, target)
        self.assertEqual(git("show", result["sha"] + ":local"), "mine")
        self.assertEqual(git("show", result["sha"] + ":official"), "new")
        for current, changed in [(self.old, target), (head, self.previous)]:
            with self.assertRaises(ValueError):
                sync.check_refs(data, current, changed)
        self.assertEqual(candidate(result["sha"], self.previous, target), result)
        self.assertEqual(git("rev-parse", "main"), head)

    def test_annotated_tag_official_rc_and_noop(self):
        self.assertEqual(sync.resolve("v1.0.0", "."), self.previous)
        head, target = self.branches()
        git("tag", target["tag"], target["sha"])
        git("tag", "v9.0.0", self.old)
        state = {"published": {"revision": head, "upstream": self.previous}}
        resolve = sync.resolve
        with patch.object(sync, "resolve", side_effect=lambda tag: resolve(tag, ".")), \
             patch.object(sync, "api", return_value={"draft": False, "tag_name": target["tag"]}):
            self.assertEqual(sync.plan(head, state, "", "schedule")["target"], target)
            self.assertEqual(sync.plan(head, state, "", "push")["mode"], "noop")
        for tag in ("-x", "v1.2.3\nrun", "../v1", "v1.2.3-DS"):
            with self.assertRaises(ValueError):
                sync.resolve(tag, ".")

    def test_privileged_paths_and_conflicts(self):
        head, target = self.branches(".github/workflows/new.yml")
        self.assertEqual(candidate(head, self.previous, target)["issue"], "privileged-change")
        self.assertEqual(candidate(head, self.previous, dict(target, tag="v1.0.0"))["issue"], "moved-tag")
        self.assertEqual(candidate(head, target, self.previous)["issue"], "divergent-history")

    def test_conflict_does_not_modify_checkout(self):
        head, target = self.branches("item", "item")
        result = candidate(head, self.previous, target)
        self.assertEqual(result["issue"], "merge-conflict")
        self.assertIn("item", result["files"])
        self.assertEqual(Path("item").read_text(), "mine")
        self.assertEqual(git("status", "--porcelain"), "")

    def test_retries(self):
        delays = []
        with self.assertRaises(subprocess.CalledProcessError):
            sync.retry(lambda: git("rev-parse", "--verify", "--quiet", "missing"), delays.append)
        self.assertEqual(delays, [5, 10, 20])

    def test_missing_changed_and_skipped(self):
        path = "web/src/a/same.test.tsx"
        head = self.commit(path, "test('local', () => { expect(1).toBe(1) })")
        key = ("web", path, "suite", "local")
        baseline = {key: {"passed": 1}}
        data = {"fork_base": self.old, "head": head, "sha": head}
        for observed in ({}, {key: {"pending": 1}}, {("web", "web/src/b/same.test.tsx", "suite", "local"): {"passed": 1}}):
            self.assertTrue(checks.regression(data, baseline, observed))
        self.assertFalse(checks.regression(data, baseline, baseline))
        data["sha"] = self.commit(path, "test('renamed', () => {})")
        self.assertTrue(checks.regression(data, baseline, baseline))

    def test_table_input_assertion_and_common_fixture(self):
        original = """var values = []int{1, 2}
func TestLocal(t *testing.T) {
    for _, v := range values { assert.Equal(t, v, f(v)) }
}
func TestOther(t *testing.T) {
    other()
}
"""
        upstream = original.replace("TestLocal", "TestOld")
        for before, after in [("1, 2", "1"), ("assert.Equal", "assert.NotEqual"), ("TestLocal", "TestRenamed")]:
            self.assertTrue(checks.modified_tests("a_test.go", upstream, original, original.replace(before, after)))
        for before, after in [("1, 2", "1,2"), ("other()", "unrelated()")]:
            self.assertFalse(checks.modified_tests("a_test.go", upstream, original, original.replace(before, after)))

    def test_database_evidence_and_missing_reports(self):
        head = self.commit("model.go", "db.AutoMigrate(&Item{})")
        data = {"mode": "publish", "head": head, "sha": head, "base": self.old}
        outcomes = {("go", "app/model", "TestMigrationSchemaStability/" + db): {"pass": 1}
                    for db in ("sqlite", "mysql", "postgres")}
        self.assertTrue(checks.database_evidence(data, outcomes, ""))
        self.assertFalse(checks.database_evidence(data, outcomes, git("rev-parse", "HEAD^{tree}")))
        outcomes.popitem()
        with self.assertRaises(checks.MissingReport):
            checks.database_evidence(data, outcomes, "")
        with self.assertRaises(FileNotFoundError):
            classify(data, Path("."), "")

    def test_new_feature_without_registration(self):
        folder = Path("candidate")
        folder.mkdir()
        (folder / "verified").write_text(self.old)
        (folder / "web.json").write_text(json.dumps({"numTotalTests": 1, "testResults": [{
            "name": "/checkout/web/new.test.ts", "assertionResults": [
                {"ancestorTitles": ["suite"], "title": "brand new", "status": "failed"}]}]}))
        for module in ["root", "relaykit", "tokenkit", "pluginkit"]:
            rows = [{"Action": "pass", "Package": module + "/model"}]
            if module == "root":
                rows += [dict(rows[0], Test="TestMigrationSchemaStability/" + name)
                         for name in ("sqlite", "mysql", "postgres")]
            (folder / (module + ".jsonl")).write_text("\n".join(map(json.dumps, rows)))
        result, issues = classify({"mode": "publish", "head": self.old, "sha": self.old}, Path("."), "")
        self.assertEqual((result, issues), ("repair", ["Failed tests"]))
