import json
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import unittest
from unittest.mock import patch

import checks
from evaluate import classify
from shards import read_times, split_tests
import sync
from sync import candidate, git


class ShardTests(unittest.TestCase):
    def test_go_cache_only_for_packages_without_database_tests(self):
        script = Path(__file__).with_name("verify.sh").resolve()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ("relaykit", "tokenkit", "pluginkit", "web/dist"):
                (root / folder).mkdir(parents=True)
            (root / "web/dist/index.html").write_text("web")
            subprocess.run(["bash", "-c", """
                export RUNNER_TEMP="$PWD" PART=go DS_TAG=trial DS_SHA=head
                bun() { :; }
                go() {
                    case "$1" in
                        list)
                            echo 'ordinary [testing] []'
                            if [[ $PWD == "$RUNNER_TEMP" ]]; then
                                echo 'app/model [] []'
                                echo 'app/pkg/perf_metrics [app/model] []'
                                echo 'app/controller [gorm.io/gorm] []'
                                echo 'app/external [] [database/sql]'
                            fi ;;
                        test) echo "$*" ;;
                    esac
                }
                source "$1"
            """, "test", script.as_posix()], cwd=tmp, stdout=subprocess.PIPE, check=True)
            reports = root / "results"
            self.assertEqual((reports / "root.jsonl").read_text().splitlines(), [
                "test -json ordinary",
                "test -count=1 -json app/model app/pkg/perf_metrics app/controller app/external",
            ])
            for module in ("relaykit", "tokenkit", "pluginkit"):
                self.assertEqual((reports / f"{module}.jsonl").read_text().strip(), "test -json ordinary")

    def test_missing_or_invalid_history_uses_file_sizes(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "web-times.json"
            self.assertEqual(read_times(path), {})
            for data in ("{", "[]", '{"a": -42}', '{"b": "slow"}'):
                path.write_text(data)
                self.assertEqual(read_times(path), {})
            path.write_text('{"a": 137}')
            self.assertEqual(read_times(path), {"a": 137})

    def test_balance_by_runtime_with_new_files_and_no_history(self):
        sizes = {"small": 400, "large": 40000, "new": 20000, "fast": 800}
        history = {"small": 20000, "large": 1000, "fast": 100, "removed": 90000}
        self.assertEqual(split_tests(sizes, history),
                         [["small"], ["new"], ["large", "fast"]])
        self.assertEqual(split_tests(dict(reversed(sizes.items())), {}),
                         [["large"], ["new"], ["fast", "small"]])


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

    def reports(self, side, revision):
        folder = Path(f"verify-{side}-go")
        folder.mkdir()
        (folder / "verified").write_text(revision)
        for module in ["root", "relaykit", "tokenkit", "pluginkit"]:
            rows = [{"Action": "pass", "Package": module + "/model"}]
            if module == "root":
                rows += [dict(rows[0], Test="TestMigrationSchemaStability/" + name)
                         for name in ("sqlite", "mysql", "postgres")]
            (folder / (module + ".jsonl")).write_text("\n".join(map(json.dumps, rows)))
        files = ["a.test.ts", "b.test.ts", "new.test.ts"]
        for index, name in enumerate(files, 1):
            web = Path(f"verify-{side}-web-{index}")
            web.mkdir()
            (web / "verified").write_text(revision)
            (web / "files.json").write_text(json.dumps(files))
            (web / "web.json").write_text(json.dumps({"numTotalTests": 1, "testResults": [{
                "name": "/checkout/web/" + name, "startTime": 100, "endTime": 350,
                "assertionResults": [{"ancestorTitles": ["suite"], "title": "brand new",
                                      "status": "passed"}]}]}))

    def test_complete_reports_and_missing_or_duplicate_shard(self):
        self.reports("candidate", self.old)
        plan = {"mode": "publish", "head": self.old, "sha": self.old}
        self.assertEqual(classify(plan, Path("."), ""), ("verified", []))
        self.assertEqual(json.loads(Path("web-times.json").read_text())["new.test.ts"], 250)
        last = Path("verify-candidate-web-3")
        (last / "verified").write_text("wrong")
        with self.assertRaises(checks.MissingReport):
            classify(plan, Path("."), "")
        (last / "verified").write_text(self.old)
        report = last / "web.json"
        report.write_text(Path("verify-candidate-web-1/web.json").read_text())
        with self.assertRaises(checks.MissingReport):
            classify(plan, Path("."), "")
        report.unlink()
        with self.assertRaises(OSError):
            classify(plan, Path("."), "")

    def test_new_feature_without_registration(self):
        self.reports("candidate", self.old)
        report = Path("verify-candidate-web-3/web.json")
        report.write_text(report.read_text().replace("passed", "failed"))
        result, issues = classify({"mode": "publish", "head": self.old, "sha": self.old}, Path("."), "")
        self.assertEqual((result, issues), ("repair", ["Failed tests"]))

    def test_incomplete_test_counts_block_release_even_if_all_files_are_present(self):
        self.reports("candidate", self.old)
        plan = {"mode": "publish", "head": self.old, "sha": self.old}
        report = Path("verify-candidate-web-2/web.json")
        web = json.loads(report.read_text())
        web["numTotalTests"] = 2
        report.write_text(json.dumps(web))
        with self.assertRaises(checks.MissingReport):
            classify(plan, Path("."), "")

    def test_absent_timing_does_not_discard_passed_test(self):
        self.reports("candidate", self.old)
        plan = {"mode": "publish", "head": self.old, "sha": self.old}
        report = Path("verify-candidate-web-2/web.json")
        web = json.loads(report.read_text())
        del web["testResults"][0]["endTime"]
        report.write_text(json.dumps(web))
        self.assertEqual(classify(plan, Path("."), ""), ("verified", []))
        self.assertNotIn("b.test.ts", json.loads(Path("web-times.json").read_text()))

    def test_merge_verifies_both_sides_and_uses_candidate_timings(self):
        head, target = self.branches()
        sha = candidate(head, self.previous, target)["sha"]
        plan = {"mode": "merge", "head": head, "sha": sha, "fork_base": self.old}
        self.reports("baseline", head)
        self.reports("candidate", sha)
        last = Path("verify-candidate-web-3")
        report = last / "web.json"
        report.write_text(report.read_text().replace("350", "800"))
        self.assertEqual(classify(plan, Path("."), ""), ("verified", []))
        self.assertEqual(json.loads(Path("web-times.json").read_text())["new.test.ts"], 700)
        (last / "interrupted").write_text("web")
        self.assertEqual(classify(plan, Path("."), "")[0], "repair")
        Path("verify-baseline-web-2/interrupted").write_text("web")
        self.assertEqual(classify(plan, Path("."), "")[0], "retry")
