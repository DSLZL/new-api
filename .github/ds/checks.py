"""Evaluate isolated run reports without importing or running candidate code."""
from collections import Counter
import json
from pathlib import Path
import re
from sync import changed, git

TEST = re.compile(r"(?:_test\.go|\.(?:test|spec)\.tsx?)$")
GO_FUNC = re.compile(r"(?m)^func (Test\w+)\s*\(")
JS_FUNC = re.compile(r"""(?m)^[ \t]*(?:it|test)\s*\(\s*(['"])([^\n'"]+)\1""")
TOKENS = re.compile(r"""(?s)//[^\n]*|/\*.*?\*/|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\w+|[^\s]""")


class MissingReport(Exception):
    pass


def sections(path, source):
    """Separate independent tests, retaining shared setup and unparsed code."""
    functions = GO_FUNC if path.endswith(".go") else JS_FUNC
    result = {"<shared>": []}
    pos = 0
    for match in functions.finditer(source):
        if match.start() < pos:
            continue
        end = re.search(r"(?m)^}\s*$" if functions is GO_FUNC else r"(?m)^[ \t]*}\s*\)\s*;?[ \t]*$",
                        source[match.end():])
        if not end:
            break
        result["<shared>"].extend(TOKENS.findall(source[pos:match.start()]))
        pos = match.end() + end.end()
        name = match.group(1 if functions is GO_FUNC else 2)
        result.setdefault(name, []).append(TOKENS.findall(source[match.start():pos]))
    result["<shared>"].extend(TOKENS.findall(source[pos:]))
    return result


def modified_tests(path, upstream, original, proposed):
    before = sections(path, original)
    after = sections(path, proposed)
    source = sections(path, upstream)
    local = {k for k in before if source.get(k) != before[k]}
    if local:
        local.add("<shared>")
    return sorted(k for k in local if before[k] != after.get(k))


def read_reports(folder, web_folders):
    results = {}
    for module in ("root", "relaykit", "tokenkit", "pluginkit"):
        report = folder / f"{module}.jsonl"
        packages = set()
        for line in report.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row["Action"] not in ("pass", "skip", "fail"):
                continue
            if not row.get("Test"):
                packages.add(row["Package"])
                continue
            key = ("go", row["Package"], row["Test"])
            results.setdefault(key, Counter())[row["Action"]] += 1
        if not packages:
            raise MissingReport(module)
    seen = set()
    times = {}
    inventory = None
    for part in web_folders:
        files = json.loads((part / "files.json").read_text(encoding="utf-8"))
        if not files or (inventory is not None and files != inventory):
            raise MissingReport("Inconsistent Vitest file lists")
        inventory = files
        web = json.loads((part / "web.json").read_text(encoding="utf-8"))
        if not web["testResults"] or web["numTotalTests"] != sum(
                len(suite["assertionResults"]) for suite in web["testResults"]):
            raise MissingReport("web")
        for suite in web["testResults"]:
            name = suite["name"].replace("\\", "/").split("/web/", 1)[-1]
            if name in seen or not suite["assertionResults"]:
                raise MissingReport(name)
            seen.add(name)
            start, end = suite.get("startTime"), suite.get("endTime")
            if (isinstance(start, (int, float)) and isinstance(end, (int, float))
                    and 0 <= start <= end < float("inf")):
                times[name] = round(end - start)
            for case in suite["assertionResults"]:
                key = ("web", "web/" + name, *case["ancestorTitles"], case["title"])
                results.setdefault(key, Counter())[case["status"]] += 1
    if sorted(seen) != inventory:
        raise MissingReport("Incomplete Vitest coverage")
    return results, times


def protected_results(path, results, tests):
    if path.endswith(".go"):
        directory = Path(path).parent
        prefix = next(p for p in [directory, *directory.parents] if (p / "go.mod").is_file())
        module = re.search(r"(?m)^module\s+(\S+)", (prefix / "go.mod").read_text())[1]
        package = (module + "/" + directory.relative_to(prefix).as_posix()).removesuffix("/.")
        return {k: v for k, v in results.items() if k[:2] == ("go", package)
                and k[2].split("/", 1)[0] in tests}
    return {k: v for k, v in results.items() if k[:2] == ("web", path)}


def regression(plan, baseline, actual):
    base, head, sha = plan["fork_base"], plan["head"], plan["sha"]
    incoming = set(changed(head, sha))
    failures = []
    for path in changed(base, head):
        if path in incoming and set(Path(path).parts) & {"testdata", "__fixtures__", "fixtures"}:
            failures.append(f"{path}: local fixture changed")
        if not TEST.search(path) or not git("ls-tree", head, "--", path):
            continue
        original = git("show", f"{head}:{path}")
        upstream = git("show", f"{base}:{path}") if git("ls-tree", base, "--", path) else ""
        official = sections(path, upstream)
        tests = {k for k, code in sections(path, original).items() if code != official.get(k)}
        if path in incoming:
            proposed = git("show", f"{sha}:{path}") if git("ls-tree", sha, "--", path) else ""
            for case in modified_tests(path, upstream, original, proposed):
                failures.append(f"{path} / {case}: content changed")
        for key, outcomes in protected_results(path, baseline, tests).items():
            if outcomes != actual.get(key):
                failures.append(f"{path} / {' / '.join(key[1:])}: execution changed")
    return sorted(set(failures))


def database_evidence(plan, actual, reviewed):
    for name in ("sqlite", "mysql", "postgres"):
        if not any(k[0] == "go" and k[1].endswith("/model")
                   and k[2] == "TestMigrationSchemaStability/" + name
                   and result == {"pass": 1} for k, result in actual.items()):
            raise MissingReport(f"database {name}")
    base, sha = plan.get("base", plan["head"]), plan["sha"]
    diff = git("diff", "-U0", base, sha, "--", "*.go", "go.mod", ":!**/*_test.go")
    if re.search(r"(?im)^[+-].*(automigrate|migrat(?:e|ion)|gorm:|gorm\.io/|alter table|create (?:unique )?index)", diff):
        if reviewed != git("rev-parse", sha + "^{tree}"):
            return ["Schema change needs reviewed fresh/upgrade/restart and data integrity evidence"]
    return []
