"""auto-labels (plan 3.7 row 8): every Jev call in decisions.jsonl, in Tony's
row shape (`{t, loop, pick, p}`, loop-architecture.md line 149; note CI F37)
plus question, state hash, model, band, mode and the outcome Claude labels
later. Bands by distance from 0.5 for yes/no: top at max(p, 1-p) >= 0.85,
middle >= 0.6. Mode: shadow until 150 labelled top-band answers agree at
least 95%; live after; back to shadow under 90% over the last 100, or on a
model version change."""

import json
import time
from pathlib import Path

from .common import commit_push, load_cfg, read_json, sync, wall, write_json  # noqa: F401

TOP, MIDDLE = 0.85, 0.6


def band(p):
    c = max(p, 1 - p)
    return "top" if c >= TOP - 1e-12 else "middle" if c >= MIDDLE - 1e-12 else "low"


def mode(rows, current):
    top = [r for r in rows if r.get("band") == "top"]
    if not top:
        return "shadow"
    newest_model = rows[-1].get("model") if rows else None
    labelled = [r for r in top if r.get("outcome") in ("yes", "no")]
    if current == "live":
        if any(r.get("model") != newest_model for r in labelled[-100:]):
            return "shadow"
        last = labelled[-100:]
        if last and sum(r["pick"] == r["outcome"] for r in last) / len(last) < 0.90:
            return "shadow"
        return "live"
    same = [r for r in labelled if r.get("model") == newest_model]
    if len(same) >= 150 and sum(r["pick"] == r["outcome"] for r in same) / len(same) >= 0.95:
        return "live"
    return "shadow"


def get_mode(repo):
    return (read_json(Path(repo) / "labels" / "mode.json", {}) or {}).get("mode", "shadow")


def set_mode(repo, m):
    write_json(Path(repo) / "labels" / "mode.json", {"mode": m})


def record(repo, row):
    p = Path(repo) / "decisions.jsonl"
    row = dict(row)
    row.setdefault("t", int(time.time() * 1000))
    row["loop"] = "derm-auto"
    row.setdefault("outcome", None)
    with open(p, "a") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")


def rows(repo):
    p = Path(repo) / "decisions.jsonl"
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]


def label(repo, call_id, outcome):
    """Claude's verdict on one call (`auto-labels label <id> yes|no`), then
    the mode recomputed."""
    if outcome not in ("yes", "no"):
        raise ValueError("outcome is yes or no")
    rs = rows(repo)
    hit = False
    for r in rs:
        if r.get("id") == call_id:
            r["outcome"] = outcome
            hit = True
    if not hit:
        raise KeyError(call_id)
    (Path(repo) / "decisions.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rs))
    set_mode(repo, mode(rs, get_mode(repo)))


def main(argv):
    import sys
    cfg = load_cfg()
    if len(argv) > 1 and argv[0] == "--repo":
        repo, args = Path(argv[1]), argv[2:]
    else:
        repo, args = Path(cfg["results"]), argv
    if len(args) == 3 and args[0] == "label":
        from .common import lock_for
        with lock_for(cfg, repo):
            sync(repo, cfg)
            label(repo, args[1], args[2])
            commit_push(repo, cfg, "labels: %s %s" % (args[1], args[2]))
        print("mode: " + get_mode(repo))
        return 0
    if args == ["mode"]:
        wall(repo)  # round 16 nit: before the tree is read, with no sync first
        print(get_mode(repo))
        return 0
    print("usage: auto-labels [--repo R] label <id> yes|no | mode", file=sys.stderr)
    return 2
