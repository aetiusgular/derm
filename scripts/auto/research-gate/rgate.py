#!/usr/bin/env python3
"""The research gate's tools (README.md): validate, check, approve,
refuse-exemption, close, audit, index, commits, commit-msg."""

import argparse
import hashlib
import html
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "plugin/gate"))
import core  # noqa: E402
from core import Refused  # noqa: E402

ROUNDS = 3


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not core.URL_REF.match(newurl):
            raise urllib.error.URLError(f"redirected to {newurl[:100]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(HttpsOnly)


def fetch(url):
    """("ok", text), ("fail", why) for a link that is gone, or ("not checked", why) for all else."""
    try:
        with OPENER.open(urllib.request.Request(url, headers={"User-Agent": "research-gate"}), timeout=30) as r:
            kind = r.headers.get_content_type()
            if not (kind.startswith("text/") or kind in ("application/json", "application/xhtml+xml")):
                return "not checked", f"{kind} is not text"
            return "ok", r.read(8 * 1024 * 1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return (
            ("fail", f"HTTP {e.code}: the link does not resolve") if e.code in (404, 410) else ("not checked", f"HTTP {e.code}")
        )
    except (OSError, ValueError) as e:
        return "not checked", str(e)[:200] or type(e).__name__


def on_page(want, s):
    """In the page's text, read without its tags or (a plain text page) as it is; never in a script."""
    s = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", s)
    return any(want in core.squash(html.unescape(t)) for t in (re.sub(r"(?s)<[^>]*>", "", s), s))


def check_source(src, pins, get=fetch):
    """What a machine can check: the version, the link, the passage."""
    version, pin = core.source_version(src), pins[src["tool"]]
    if src["version"] and version != src["version"]:
        return "fail", f"the tag is {version}, the record says {src['version']}"
    if version and core.line_of(version) != core.line_of(pin) and not src["about_change"]:
        return "fail", f"it is about {version}, the pin is {pin}"
    m = core.REPO_REF.match(src["ref"])
    state, body = get(
        f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}" if m else src["ref"].split("#")[0]
    )
    if state != "ok":
        return state, body
    want = core.squash(src["passage"])
    if m:
        at, size = int(m.group(4)) - 1, len(src["passage"].strip().splitlines())
        found = want in core.squash("\n".join(body.split("\n")[at : at + size]))
    else:
        found = on_page(want, body)
    return ("pass", "") if found else ("fail", "the passage is not " + ("at that line" if m else "on the page"))


def load(root, task):
    if not core.ID.match(task):
        raise Refused("not a task id")
    raw = core.read(root, f"research/{task}.json")
    rec = core.parse(raw)
    errs = core.record_errors(rec, task)
    if errs:
        raise Refused("; ".join(errs))
    return raw, rec


def write(root, rel, text, mode="w"):
    p = Path(root, rel)
    if p.is_symlink():
        raise Refused(f"{rel} is a symlink")
    with open(p, mode) as f:
        f.write(text)
    p.chmod(0o644)


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def transcript(a):
    if not core.TRANSCRIPT.match(a.transcript):
        raise Refused("--transcript needs the reviewer's transcript id")
    return a.transcript


def cmd_validate(root, a):
    load(root, a.task)
    print(f"{a.task}: the record is well formed")


def cmd_check(root, a):
    raw, rec = load(root, a.task)
    rows = [check_source(s, rec["pins"]) for s in rec["sources"]]
    print(f"{a.task} sha256 {hashlib.sha256(raw).hexdigest()}")
    for n, (s, (state, why)) in enumerate(zip(rec["sources"], rows), 1):  # noqa: B905
        print(f"{n}. {state}{': ' + why if why else ''}  {s['ref']}")
    return 0 if all(r[0] == "pass" for r in rows) else 1


def cmd_approve(root, a):
    raw, rec = load(root, a.task)
    sha, who = hashlib.sha256(raw).hexdigest(), transcript(a)
    if os.path.lexists(Path(root, f"research/done/{a.task}.json")):
        raise Refused(f"task {a.task} is closed")
    rv = core.parse(Path(a.review).read_bytes())
    if rv.get("task") != a.task or rv.get("record_sha256") != sha:
        raise Refused("the review is not of this record as it is now")
    log = f"research/{a.task}.rounds.jsonl"
    try:
        failed = core.read(root, log).count(b"\n")
    except FileNotFoundError:
        failed = 0
    if failed >= ROUNDS:
        raise Refused(f"{a.task} failed {failed} rounds and is a research gap in the digest; go on under a new task id")
    judged = rv.get("sources")
    if not isinstance(judged, list) or len(judged) != len(rec["sources"]) or not all(isinstance(j, dict) for j in judged):
        raise Refused("the review does not rate each source once")
    # The fetch check is run again here: nobody's word is taken for it.
    rows = [check_source(s, rec["pins"]) for s in rec["sources"]]
    judged = [
        {
            "n": j.get("n"),
            "machine": m[0],
            "rating": j.get("rating"),
            "kind_ok": j.get("kind_ok"),
            "version_ok": j.get("version_ok"),
        }
        for j, m in zip(judged, rows)  # noqa: B905
    ]
    why = core.shortfall(rec, judged)
    if not why:
        app = {
            "schema": 1,
            "task": a.task,
            "verdict": "PASS",
            "record_sha256": sha,
            "reviewer_transcript": who,
            "round": failed + 1,
            "approved_at": now(),
            "sources": judged,
        }
        write(root, f"research/{a.task}.approved", json.dumps(app, indent=2) + "\n")
        print(f"PASS {a.task}, round {failed + 1}")
        return 0
    if not core.shortfall(rec, [dict(j, machine="pass") if j["machine"] == "not checked" else j for j in judged]):
        print(f"WAIT {a.task}: not a pass and not a failed round. This environment could not fetch:")
        for s, m in zip(rec["sources"], rows):  # noqa: B905
            if m[0] == "not checked":
                print(f"  {s['ref']} ({m[1]})")
        return 3
    row = {
        "round": failed + 1,
        "at": now(),
        "record_sha256": sha,
        "reviewer_transcript": who,
        "why": why,
        "machine": [": ".join(x for x in m if x) for m in rows],
        "missing": str(rv.get("missing", ""))[:1000],
    }
    write(root, log, json.dumps(row) + "\n", "a")
    print(f"FAIL {a.task}, round {failed + 1} of {ROUNDS}: {why}. Missing: {row['missing']}")
    if failed + 1 >= ROUNDS:
        print(
            f"RESEARCH GAP {a.task}: {rec['problem']} Found: "
            + "; ".join(s["ref"] for s in rec["sources"])
            + f". Missing: {row['missing']}"
        )
    return 1


def cmd_refuse(root, a):
    if not core.ID.match(a.task):
        raise Refused("not a task id")
    row = {"task": a.task, "reviewer_transcript": transcript(a), "reason": a.reason, "at": now()}
    write(root, f"research/{a.task}.exempt-refused", json.dumps(row) + "\n")
    print(f"{a.task}: the exemption is refused; the task needs a research record")


def cmd_close(root, a):
    core.verify(a.task, core.read(root, f"research/{a.task}.json"), core.read(root, f"research/{a.task}.approved"))
    done = Path(root, "research/done")
    done.mkdir(mode=0o755, exist_ok=True)
    for ext in ("json", "approved", "rounds.jsonl"):
        p = Path(root, f"research/{a.task}.{ext}")
        if p.exists():
            p.rename(done / p.name)
    print(f"{a.task} closed: its approval opens nothing more; the record stays in the index")


def approvals(root):
    for p in sorted([*Path(root, "research").glob("*.approved"), *Path(root, "research/done").glob("*.approved")]):
        yield p.stem, str(p.relative_to(root))


def cmd_audit(root, a):
    bad, seen = [], {}
    for task, rel in approvals(root):
        try:
            raw = core.read(root, rel)
            who = core.parse(raw).get("reviewer_transcript")
            if not (isinstance(who, str) and core.TRANSCRIPT.match(who)):
                bad.append(f"{task}: no reviewer transcript")
                continue
            rec = core.read(root, rel[: -len("approved")] + "json")
            core.verify(task, rec, raw)
        except (Refused, FileNotFoundError) as e:
            bad.append(f"{task}: {e}")
            continue
        if who in seen:
            bad.append(f"{task}: the same transcript as {seen[who]}")
        seen[who] = task
        if a.transcripts:
            logs = [p for n in (f"agent-{who}.jsonl", f"{who}.jsonl") for p in Path(a.transcripts).rglob(n)]
            if not logs:
                bad.append(f"{task}: transcript {who} not found")
            elif not any(hashlib.sha256(rec).hexdigest() in p.read_text(errors="replace") for p in logs):
                bad.append(f"{task}: transcript {who} never names this record")
    print("\n".join(bad) or f"{len(seen)} approvals, none without a reviewer transcript id")
    if not a.transcripts:
        print("ids only: pass --transcripts, in the run that made them, to check the transcripts themselves")
    return 1 if bad else 0


def cmd_index(root, a):
    for task, rel in approvals(root):
        try:
            rec = core.verify(task, core.read(root, rel[: -len("approved")] + "json"), core.read(root, rel))
        except (Refused, FileNotFoundError):
            continue
        if a.tool and a.tool not in rec["pins"]:
            continue
        print(f"{task} ({', '.join(f'{k} {v}' for k, v in rec['pins'].items())}): {rec['problem']}")
        for s in rec["sources"]:
            print(f"  [{s['mark']}] {s['claim']}  {s['ref']}")


# The check at commit time: what a commit holds, not what a command said.


def blob(root, tree, rel):
    p = core.git(root, "cat-file", "blob", f"{tree}:{rel}", ok=(0, 128))
    return p.stdout if p.returncode == 0 else None


def judge_commit(root, tree, parent, tip, files, tasks):
    """(passes, why)"""
    if blob(root, parent, core.MARKER) is None:
        return True, "before the gate"
    if blob(root, tree, core.MARKER) is None:
        return False, f"{core.MARKER} was taken out"
    if all(f.startswith("research/") for f in files):
        return True, "research files only"
    if len(tasks) != 1 or not core.ID.match(tasks[0]):
        return False, "needs one 'Task: <id>' line at the end of its message"
    task = tasks[0]
    if blob(root, parent, f"research/done/{task}.json") is not None:
        return False, f"task {task} was already closed"
    base = "research/done/" if blob(root, tree, f"research/done/{task}.json") is not None else "research/"
    try:
        rec, app = (blob(root, tree, f"{base}{task}.{e}") for e in ("json", "approved"))
        if rec is None or app is None:
            raise Refused(f"the commit does not hold research/{task}.json and its approval")
        core.verify(task, rec, app)
        return True, f"task {task} approved"
    except Refused as no:
        ex = blob(root, tree, f"research/{task}.exempt.json")
        if ex is None:
            return False, str(no)
        try:
            if any(blob(root, t, f"research/{task}.exempt-refused") is not None for t in (tree, tip)):
                raise Refused("the exemption was refused by the reviewer")
            ex = core.exemption(task, ex)
            for f in files:
                if not f.startswith("research/"):
                    old, new = ((blob(root, t, f) or b"").decode("utf-8", "replace") for t in (parent, tree))
                    why = core.exempt_change(ex, f, old, new)
                    if why:
                        raise Refused(why)
            return True, f"exempt ({ex['class']}: {ex['reason']}); for the reviewer"
        except Refused as e:
            return False, str(e)


def names(p):
    return [f for f in p.stdout.decode("utf-8", "surrogateescape").split("\0") if f]


def trailers(root, rev):
    out = core.git(root, "log", "-1", "--format=%(trailers:key=Task,valueonly)", rev).stdout.decode(errors="replace")
    return sorted({t.strip() for t in out.splitlines() if t.strip()})


def cmd_commits(root, a):
    if a.range.startswith("-") or ".." not in a.range:
        raise Refused("give a range, BASE..HEAD")
    tip, bad = a.range.split("..")[-1] or "HEAD", 0
    for line in core.git(root, "rev-list", "--reverse", "--parents", a.range).stdout.decode().splitlines():
        rev, *parents = line.split()
        if not parents:
            print(f"ok   {rev[:10]} a root commit")
            continue
        if len(parents) > 1:  # only what the merge itself changed
            files = names(core.git(root, "diff-tree", "--no-commit-id", "--name-only", "-r", "-c", "-z", rev))
        else:
            files = names(core.git(root, "diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", "-z", rev))
        ok, why = judge_commit(root, rev, parents[0], tip, files, trailers(root, rev))
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {rev[:10]} {why}")
    return 1 if bad else 0


def cmd_commit_msg(root, a):
    tree = core.git(root, "write-tree").stdout.decode().strip()
    msg = core.git(root, "interpret-trailers", "--parse", os.path.abspath(a.file)).stdout.decode(errors="replace")
    tasks = sorted({m.strip() for m in re.findall(r"(?mi)^Task:(.*)$", msg)})
    task = core.current_task(root)
    files = names(core.git(root, "diff-tree", "--name-only", "-r", "--no-renames", "-z", "HEAD", tree))
    ok, why = judge_commit(root, tree, "HEAD", tree, files, tasks)
    if tasks and tasks != [task]:
        ok, why = False, f"the message says task {', '.join(tasks)}, research/.task says {task}"
    if not ok:
        raise Refused(why)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rgate.py", description=__doc__)
    ap.add_argument("--repo", default=".")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (
        ("validate", cmd_validate),
        ("check", cmd_check),
        ("approve", cmd_approve),
        ("refuse-exemption", cmd_refuse),
        ("close", cmd_close),
    ):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        p.add_argument("task")
        if name in ("approve", "refuse-exemption"):
            p.add_argument("--transcript", required=True)
        if name == "approve":
            p.add_argument("--review", required=True)
        if name == "refuse-exemption":
            p.add_argument("--reason", required=True)
    for name, fn, arg in (
        ("audit", cmd_audit, "--transcripts"),
        ("index", cmd_index, "--tool"),
        ("commits", cmd_commits, "range"),
        ("commit-msg", cmd_commit_msg, "file"),
    ):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        p.add_argument(arg)
    a = ap.parse_args(argv)
    try:
        root = core.repo_of(os.path.abspath(a.repo))
        if not root:
            raise Refused("not in a git repository")
        return a.fn(root, a) or 0
    except (Refused, OSError) as e:
        print(f"research gate: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
