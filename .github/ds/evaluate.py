"""Classify isolated checks. Only the decision, never report code, reaches a writer."""
import json
import os
from pathlib import Path
from checks import database_evidence, MissingReport, read_reports, regression
from sync import git


def classify(plan, directory, evidence):
    problems = []
    results = {}
    for name in (["baseline", "candidate"] if plan["mode"] == "merge" else ["candidate"]):
        folder = directory / name
        interrupted = folder / "interrupted"
        if interrupted.exists():
            phase = interrupted.read_text().strip()
            if name == "candidate" and phase in ("web", "go"):
                return "repair", [f"{phase} checks failed"]
            return "retry", ["Baseline or dependency setup failed"]
        expected = plan["head"] if name == "baseline" else plan["sha"]
        if (folder / "verified").read_text().strip() != expected:
            raise MissingReport(name)
        results[name] = read_reports(folder)
    actual = results["candidate"]
    if any("fail" in c or "failed" in c for c in actual.values()):
        problems.append("Failed tests")
    if "baseline" in results:
        problems.extend(regression(plan, results["baseline"], actual))
    problems.extend(database_evidence(plan, actual, evidence))
    return ("repair" if problems else "verified"), problems


if __name__ == "__main__":
    plan = json.loads(Path("plan.json").read_text())
    if plan["mode"] == "merge":
        git("fetch", "./candidate.bundle", "refs/ds/candidate")
    try:
        result, issues = classify(plan, Path("reports"), os.getenv("REVIEWED_TREE"))
    except (MissingReport, OSError, ValueError, KeyError, TypeError) as error:
        print(f"Report unavailable ({type(error).__name__})")
        result, issues = "retry", []
    if result == "verified" and os.environ["VERIFICATION_JOB"] != "success":
        result = "retry"
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"result={result}", file=output)
    Path("findings.json").write_text(json.dumps(issues[:50]))
