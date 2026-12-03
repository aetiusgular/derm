"""auto-flake (plan 3.7 row 11): a step that passed and failed on the same
commit is flaky. Held runs are neither."""

import json
from pathlib import Path


def flaky(runs):
    seen = {}
    for r in runs:
        for step, s in r.get("steps", {}).items():
            res = s.get("result")
            if res in ("pass", "fail"):
                seen.setdefault((step, r["commit"]), set()).add(res)
    out = {}
    for (step, commit), results in sorted(seen.items()):
        if results == {"pass", "fail"}:
            out.setdefault(step, []).append(commit)
    return out


def scan(repo):
    runs = []
    for p in sorted(Path(repo).glob("results/*/result.json")):
        try:
            r = json.loads(p.read_text())
        except ValueError:
            continue
        if r.get("status") == "done":
            runs.append(r)
    return flaky(runs)
