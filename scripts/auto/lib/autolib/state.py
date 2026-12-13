"""auto-state (plan 3.2, 3.7 row 3): the only writer of state.json in the
results repository. It checks the shape before it commits, and merges on a
remote change rather than overwriting it."""

import json
import re
from pathlib import Path

from .common import commit_push, git, iso, load_cfg, now, parse_iso, results_lock, sync, wall, write_json  # noqa: F401

KEYS = {"step", "status", "updated", "session", "next", "waitsFor", "note"}
STATUS = {"running", "done", "waiting", "blocked"}
STEP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
WAIT = re.compile(r"^(vm|ci|tony|mac):[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
LIMIT = re.compile(r"^limit:(driver|claude-code|codex):(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ|unknown)$")
# /fire's claude_code_session_url came back as .../code/cse_<id> on 4 Dec
# (S0-6's real fire, 14:30:41); session_<id> is the app's own URL shape.
SESSION = re.compile(r"^(|https://claude\.ai/code/(session|cse)_[A-Za-z0-9]{1,64})$")


class StateError(Exception):
    pass


def validate(obj):
    errs = []
    if not isinstance(obj, dict):
        return ["state is not an object"]
    missing = KEYS - set(obj)
    extra = set(obj) - KEYS
    if missing:
        errs.append("missing: " + ", ".join(sorted(missing)))
    if extra:
        errs.append("unknown: " + ", ".join(sorted(extra)))
    if not isinstance(obj.get("step"), str) or not STEP.match(obj.get("step") or ""):
        errs.append("step")
    if obj.get("status") not in STATUS:
        errs.append("status")
    try:
        parse_iso(obj.get("updated"))
    except (TypeError, ValueError):
        errs.append("updated")
    if not isinstance(obj.get("session"), str) or not SESSION.match(obj.get("session") or ""):
        errs.append("session")
    nxt = obj.get("next")
    if nxt is not None and (not isinstance(nxt, str) or not STEP.match(nxt)):
        errs.append("next")
    waits = obj.get("waitsFor")
    if not isinstance(waits, list):
        errs.append("waitsFor")
    else:
        for w in waits:
            if not isinstance(w, str) or not (WAIT.match(w) or LIMIT.match(w)):
                errs.append("waitsFor item %r" % (w,))
    note = obj.get("note")
    if not isinstance(note, str) or len(note) > 200 or any(c in note for c in "\r\n\x00"):
        errs.append("note")
    return errs


def read(repo):
    return json.loads((Path(repo) / "state.json").read_text())


def write(repo, obj, message):
    errs = validate(obj)
    if errs:
        raise StateError("; ".join(errs))
    cfg = load_cfg()
    write_json(Path(repo) / "state.json", obj)  # by rename, never half a file (RR-6)
    commit_push(repo, cfg, "state: " + message, ["state.json"])


def update_waits(repo, add, remove, message, tries=4):
    """Adds and removes wait items on the newest remote state."""
    cfg = load_cfg()
    for _ in range(tries):
        sync(repo, cfg)
        s = read(repo)
        waits = [w for w in s["waitsFor"] if w not in remove]
        for w in add:
            if w not in waits:
                waits.append(w)
        if waits == s["waitsFor"]:
            return False
        s["waitsFor"] = waits
        try:
            write(repo, s, message)
            return True
        except RuntimeError:
            git(repo, "reset", "-q", "--hard", "origin/" + cfg.get("results_branch", "main"))
    raise RuntimeError("could not update waits")


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="auto-state")
    ap.add_argument("--repo", required=True, help="a clone of derm-vm-results")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("set", help="change fields: key=value ... (waitsFor as a comma list)")
    s.add_argument("pairs", nargs="+")
    s.add_argument("--message", default="update")
    w = sub.add_parser("write", help="write a whole state from a JSON file")
    w.add_argument("file")
    sub.add_parser("check", help="validate the current state.json")
    a = ap.parse_args(argv)
    repo = Path(a.repo)
    from .common import lock_for
    with lock_for(load_cfg(), repo):
        return _main(a, repo)


def _main(a, repo):
    # The wall before the tree is read (round 16 nit): check and write read
    # and write it with no sync first.
    if a.cmd in ("check", "write"):
        wall(repo)
    if a.cmd == "check":
        errs = validate(read(repo))
        print("ok" if not errs else "; ".join(errs))
        return 0 if not errs else 1
    if a.cmd == "write":
        write(repo, json.loads(Path(a.file).read_text()), "write")
        return 0
    sync(repo, load_cfg())
    obj = read(repo)
    for pair in a.pairs:
        k, _, v = pair.partition("=")
        if k == "waitsFor":
            obj[k] = [x for x in v.split(",") if x]
        elif k == "next" and v in ("", "null"):
            obj[k] = None
        else:
            obj[k] = v
    obj["updated"] = iso(now())
    try:
        write(repo, obj, a.message)
    except StateError as e:
        print("refused: %s" % e)
        return 1
    return 0
