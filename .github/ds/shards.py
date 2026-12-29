"""Balance Vitest files across runners. History never selects which files run."""
import json
import os
from pathlib import Path
import subprocess

WEB_PARTS = ("web-1", "web-2", "web-3")


def read_times(path):
    try:
        times = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if isinstance(times, dict) and all(type(ms) is int and 0 <= ms <= 45 * 60_000
                                       for ms in times.values()):
        return times
    return {}


def split_tests(sizes, history):
    # Allow for per-file jsdom startup. Estimate unseen tests from source size.
    costs = {name: 2000 + history.get(name, size // 4) for name, size in sizes.items()}
    groups = [[] for _ in WEB_PARTS]
    loads = [0] * len(groups)
    for name in sorted(costs, key=lambda f: (-costs[f], f)):
        index = loads.index(min(loads))
        groups[index].append(name)
        loads[index] += costs[name]
    return groups


if __name__ == "__main__":
    temp = Path(os.environ["RUNNER_TEMP"])
    out = temp / "results"
    history = read_times(temp / "ds/web-times.json")
    discovered = subprocess.check_output(["bun", "run", "vitest", "list", "--filesOnly", "--json"])
    files = [Path(item["file"]).relative_to(Path.cwd()).as_posix() for item in json.loads(discovered)]
    (out / "files.json").write_text(json.dumps(sorted(files)))
    groups = split_tests({f: Path(f).stat().st_size for f in files}, history)
    part = os.environ["PART"]
    selected = groups[WEB_PARTS.index(part)]
    if not selected:
        raise SystemExit("Empty Vitest shard")
    print(f"{part}: {len(selected)}/{len(files)} files, {len(history.keys() & set(files))} known times",
          flush=True)
    subprocess.run(["bun", "run", "test", "--reporter=default", "--reporter=json",
                    f"--outputFile.json={out / 'web.json'}", *selected], check=True)
