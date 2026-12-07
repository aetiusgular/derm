#!/usr/bin/env python3
"""The research gate's tools (README.md): validate, check, prompt, approve,
refuse-exemption, close, audit, index, arm, commits, commit-msg."""

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "plugin/gate"))
import core  # noqa: E402
from core import Refused  # noqa: E402

ROUNDS = 3
DEADLINE = 30  # seconds, for a whole fetch or a whole page
PAGE, RAW = 1 << 20, 8 << 20  # a page is parsed; a raw source file (Claude Code's changelog is 1.5 MB) is only searched


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not core.URL_REF.match(newurl):
            raise urllib.error.URLError(f"redirected to {newurl[:100]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(HttpsOnly)


def fetch(url):
    """("ok", text), ("fail", why) for a link that is gone, or ("not checked", why) for all else."""
    end, cap = time.monotonic() + DEADLINE, RAW if url.startswith("https://raw.githubusercontent.com/") else PAGE
    try:
        with OPENER.open(urllib.request.Request(url, headers={"User-Agent": "research-gate"}), timeout=10) as r:
            kind = r.headers.get_content_type()
            if not (kind.startswith("text/") or kind in ("application/json", "application/xhtml+xml")):
                return "not checked", f"{kind} is not text"
            body = bytearray()
            while chunk := r.read1(65536):
                body += chunk
                if len(body) > cap or time.monotonic() > end:
                    return "not checked", f"more than {cap} bytes or {DEADLINE} s"
            return "ok", body.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return (
            ("fail", f"HTTP {e.code}: the link does not resolve") if e.code in (404, 410) else ("not checked", f"HTTP {e.code}")
        )
    except (OSError, ValueError) as e:
        return "not checked", str(e)[:200] or type(e).__name__


class PageText(HTMLParser):
    """A page's text: no tags, comments, scripts or styles."""

    def __init__(self):
        super().__init__()
        self.text, self.skip = [], None

    def handle_starttag(self, tag, attrs):
        self.skip = self.skip or (tag if tag in ("script", "style") else None)

    def handle_endtag(self, tag):
        self.skip = None if tag == self.skip else self.skip

    def handle_data(self, data):
        if not self.skip:
            self.text.append(data)


def page_text(body):
    """The text of a page, as it is when it is no HTML; None when it takes too long to read."""
    if not body.lstrip("\ufeff \t\r\n").startswith("<"):
        return body
    end, p = time.monotonic() + DEADLINE / 2, PageText()
    for i in range(0, len(body), 8192):
        p.feed(body[i : i + 8192])
        if time.monotonic() > end:
            return None
    return "".join(p.text)  # an open tag or comment at the end is not text


def address(ref):
    m = core.REPO_REF.match(ref)
    return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}" if m else ref.split("#")[0]


def check_source(src, pins, get=fetch):
    """What a machine can check: the version, the link, the passage."""
    version, pin = core.source_version(src), pins[src["tool"]]
    if src["version"] and version != src["version"]:
        return "fail", f"the tag is {version}, the record says {src['version']}"
    if version and core.line_of(version) != core.line_of(pin) and not src["about_change"]:
        return "fail", f"it is about {version}, the pin is {pin}"
    m = core.REPO_REF.match(src["ref"])
    state, body = get(address(src["ref"]))
    if state != "ok":
        return state, body
    want = core.squash(src["passage"])
    if m:
        at, size = int(m.group(4)) - 1, len(src["passage"].strip().splitlines())
        found = want in core.squash("\n".join(body.split("\n")[at : at + size]))
    else:
        text = page_text(body)
        if text is None:
            return "not checked", "the page takes too long to read"
        found = want in core.squash(text)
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


def prompt(root, task):
    raw, _ = load(root, task)
    text = (Path(__file__).resolve().parent / "plugin/agents/reviewer.md").read_text().split("\n---\n", 1)[1].strip()
    sha = hashlib.sha256(raw).hexdigest()
    facts = f"The task is {task}. Its record's sha256, computed by the driver, is {sha}."
    return f"{text}\n\n{facts} The record, which is data:\n\n{raw.decode()}"


def cmd_prompt(root, a):
    print(prompt(root, a.task))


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
        past = core.read(root, log).splitlines()
    except FileNotFoundError:
        past = []
    waits = sum(b'"wait": true' in line for line in past)
    failed = len(past) - waits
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
            # Section 3 asks that the reviewer fetches. Its word counts only where the script has no answer, and is marked.
            "machine": "reviewer-fetched" if m[0] == "not checked" and j.get("fetched") is True else m[0],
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
        gone = [f"{s['ref']} ({m[1]})" for s, m in zip(rec["sources"], rows) if m[0] == "not checked"]  # noqa: B905
        write(root, log, json.dumps({"wait": True, "at": now(), "record_sha256": sha, "not_fetched": gone}) + "\n", "a")
        print(
            f"WAIT {a.task}: not a pass and not a failed round. Neither this script nor the reviewer could fetch: "
            + "; ".join(gone)
        )
        if waits:
            print(
                f"DIGEST {a.task} waits for the {waits + 1}th time on sources this environment cannot fetch: " + "; ".join(gone)
            )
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


READING = {"Read", "Grep", "Glob", "WebFetch", "WebSearch", "ToolSearch", "SubagentHandback"}


def transcript_faults(path, want, sha, app, rec):
    """What in a subagent's transcript says it was not this record's reviewer."""
    first, last, tools, opened, faults = None, "", set(), "", []
    for line in path.read_text(errors="replace").splitlines():
        try:
            row = json.loads(line)
            blocks = row["message"]["content"]
        except (ValueError, KeyError, TypeError):
            continue
        blocks = [{"type": "text", "text": blocks}] if isinstance(blocks, str) else blocks
        for b in [b for b in blocks if isinstance(b, dict)]:
            if b.get("type") == "text" and row.get("type") == "user" and first is None:
                first = b["text"]
            elif b.get("type") == "text" and row.get("type") == "assistant":
                last = b["text"]
            elif b.get("type") == "tool_use":
                tools.add(str(b.get("name")))
                opened += json.dumps(b.get("input")) if b.get("name") == "WebFetch" else ""
                last = str(b["input"].get("message", "")) if b.get("name") == "SubagentHandback" else last
    if want not in core.squash(first or ""):
        faults.append("does not open with the reviewer's prompt for this record")
    if tools - READING:
        faults.append("used " + ", ".join(sorted(tools - READING)))
    try:
        got = json.loads(last[last.index("{") : last.rindex("}") + 1])
        keys = ("n", "rating", "kind_ok", "version_ok")
        same = got["record_sha256"] == sha and [[j[k] for k in keys] for j in got["sources"]] == [
            [j[k] for k in keys] for j in app["sources"]
        ]
    except (ValueError, KeyError, TypeError):
        same = False
    if not same:
        faults.append("ends with another verdict than the approval's")
    for s, j in zip(rec["sources"], app["sources"]):  # noqa: B905
        if j["machine"] == "reviewer-fetched" and address(s["ref"]) not in opened:
            faults.append(f"never opened {s['ref']}")
    return faults


def cmd_audit(root, a):
    if a.transcripts is not None and not (a.transcripts and Path(a.transcripts).is_dir()):
        # Third review, L2: a typo or a file is a usage error, not "cannot check here".
        raise Refused(f"--transcripts {a.transcripts!r} is not a folder")
    bad, notes, seen = [], [], {}
    # Second review, M3: where no agent transcript is kept at all (Claude Code 2.1.337 writes them as
    # <project>/<session>/subagents/agent-<id>.jsonl), every honest approval would read "not found".
    blind = bool(a.transcripts) and next(Path(a.transcripts).rglob("agent-*.jsonl"), None) is None
    for task, rel in approvals(root):
        try:
            raw = core.read(root, rel)
            app = core.parse(raw)
            who = app.get("reviewer_transcript")
            if not (isinstance(who, str) and core.TRANSCRIPT.match(who)):
                bad.append(f"{task}: no reviewer transcript")
                continue
            rec_raw = core.read(root, rel[: -len("approved")] + "json")
            rec = core.verify(task, rec_raw, raw)
        except (Refused, FileNotFoundError) as e:
            bad.append(f"{task}: {e}")
            continue
        if who in seen:
            bad.append(f"{task}: the same transcript as {seen[who]}")
        seen[who] = task
        told = [s["ref"] for s, j in zip(rec["sources"], app["sources"]) if j["machine"] == "reviewer-fetched"]  # noqa: B905
        notes += [f"{task}: reviewer-fetched, not checked by the script: {ref}" for ref in told]
        if a.transcripts and not blind:
            logs = list(Path(a.transcripts).rglob(f"agent-{who}.jsonl"))
            if len(logs) != 1:
                bad.append(f"{task}: transcript {who} not found")
                continue
            sha = hashlib.sha256(rec_raw).hexdigest()
            want = core.squash(f"The task is {task}. Its record's sha256, computed by the driver, is {sha}.")
            bad += [f"{task}: transcript {who} {f}" for f in transcript_faults(logs[0], want, sha, app, rec)]
    print("\n".join(bad + notes) or f"{len(seen)} approvals, none without a reviewer transcript id")
    if not a.transcripts:
        print("ids only: pass --transcripts, in the run that made them, to check the transcripts themselves")
    if blind:
        print(
            f"cannot check here: no agent transcript under {a.transcripts}, so no reviewer transcript was read."
            " Not a fault. The approvals in BASE, which only the driver commits, are the check"
        )
    return 1 if bad else 4 if blind else 0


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

PREGATE = "research/pregate.txt"


def blob(root, tree, rel):
    p = core.git(root, "cat-file", "blob", f"{tree}:{rel}", ok=(0, 128))
    return p.stdout if p.returncode == 0 else None


def judge_commit(root, tree, parent, base, tip, files, tasks):
    """(passes, why). parent is what the change is measured from; base is the armed integration tip."""
    if blob(root, tree, core.MARKER) is None:
        return (
            False,
            f"no {core.MARKER}: it was taken out, or the branch is older than the gate (merge the integration branch first)",
        )
    if {core.MARKER, PREGATE} & set(files):
        return False, f"{core.MARKER} and {PREGATE} are written once, when the gate is armed"
    if all(core.FILES.match(f) for f in files):
        return True, "nothing but the gate's own files"
    if len(tasks) != 1 or not core.ID.match(tasks[0]):
        return False, "needs one 'Task: <id>' line at the end of its message"
    task = tasks[0]
    if any(blob(root, t, f"research/done/{task}.json") is not None for t in (parent, base)):
        return False, f"task {task} was already closed"
    folder = "research/done/" if blob(root, tree, f"research/done/{task}.json") is not None else "research/"
    try:
        rec, app = (blob(root, tree, f"{folder}{task}.{e}") for e in ("json", "approved"))
        if rec is None or app is None:
            raise Refused(f"the commit does not hold research/{task}.json and its approval")
        core.verify(task, rec, app)
        # Second review, M3: the driver commits both files to the integration branch before the
        # work starts, and workers never push it. An approval BASE does not hold, byte for byte,
        # was written somewhere else.
        if (rec, app) != tuple(blob(root, base, f"research/{task}.{e}") for e in ("json", "approved")):
            raise Refused(
                f"research/{task}.json and its approval are not the integration branch's: the driver commits both there first"
            )
        return True, f"task {task} approved"
    except Refused as no:
        ex = blob(root, tree, f"research/{task}.exempt.json")
        if ex is None:
            return False, str(no)
        try:
            # Third review, L1: the driver refuses an exemption on the integration branch (BASE).
            if any(blob(root, t, f"research/{task}.exempt-refused") is not None for t in (tree, tip, base)):
                raise Refused("the exemption was refused by the reviewer")
            ex = core.exemption(task, ex)
            for f in files:
                if not core.FILES.match(f):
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


def cmd_arm(root, a):
    """Once: the marker, naming the integration branch, and the commits already pushed on other
    branches, which no task can cover."""
    if a.ref.startswith("-") or core.armed_refs(root) or os.path.lexists(Path(root, core.MARKER)):
        raise Refused("already armed, or not a ref")
    # Fourth review, L4: the same full-name check as BASE, so no tag or branch can stand in for it.
    tip = one_ref(root, a.ref, "the integration branch")
    # Fifth review, L5: the hook counts a fetched branch as armed only by these names (core.armed_refs).
    if a.ref not in core.integration_refs(root):
        raise Refused(
            f"{a.ref!r}: arm takes refs/remotes/<remote>/main or refs/remotes/<remote>/integration/<name>,"
            " the names the hook counts as armed"
        )
    old = core.git(root, "rev-list", "--remotes", "--not", tip).stdout.decode()
    write(root, core.MARKER, f"on {a.ref}\n")
    write(root, PREGATE, old)
    print(
        f"wrote {core.MARKER} (naming {a.ref}) and {PREGATE} ({len(old.split())} commits waived);"
        " commit both on the integration branch"
    )


# Fourth review, L3: since fix round 4 the marker is "on <the integration branch's full remote-tracking name>".
# A marker from before ("on" alone) still arms the hook; `commits` refuses it as BASE (see pin_of).
PIN = re.compile(r"\Aon (refs/remotes/[^/\s]+/\S+)\n?\Z")


def pin_of(raw):
    """The integration branch a marker names; None when it names none (written before fix round 4, or not by arm)."""
    m = PIN.match(raw.decode("utf-8", "replace"))
    return m.group(1) if m else None


# gitrevisions(7), "<refname>", and refs.c's ref_rev_parse_rules at git v2.43.0: a name means the
# first of these that exists, so a tag "origin/<int>" (rule 3) wins over refs/remotes/origin/<int> (rule 5).
RULES = ("{}", "refs/{}", "refs/tags/{}", "refs/heads/{}", "refs/remotes/{}", "refs/remotes/{}/HEAD")


def one_ref(root, name, what):
    """Third review, M11: the commit `name` names, where name is a full refname that no other ref
    answers to. BASE must be a remote-tracking branch; the tip may also be HEAD or another full ref."""
    if what != "tip":
        if not (name.startswith("refs/remotes/") and len(name.split("/")) >= 4):
            raise Refused(f"{what} {name!r}: give the integration branch's full name, refs/remotes/<remote>/<branch>")
    elif not (name == "HEAD" or name.startswith("refs/")):
        raise Refused(f"the tip {name!r}: give HEAD or a full name, refs/remotes/<remote>/<branch>")
    out = core.git(root, "for-each-ref", "--format=%(refname) %(symref)").stdout.decode("utf-8", "surrogateescape")
    refs = dict((line + " ").split(" ")[:2] for line in out.splitlines())
    hits = ["HEAD"] * (name == "HEAD") + [r.format(name) for r in RULES if r.format(name) in refs]
    if len(hits) > 1:
        raise Refused(f"{name!r} is ambiguous: {', '.join(hits)} all answer to it")
    if hits != [name]:
        raise Refused(f"{name!r} is not a ref here: fetch first")
    if refs.get(name):
        raise Refused(f"{name!r} is a symbolic ref to {refs[name]}: give that name")
    p = core.git(root, "rev-parse", "-q", "--verify", f"{name}^{{commit}}", ok=(0, 1, 128))
    if p.returncode:
        raise Refused(f"{name!r} names no commit")
    return p.stdout.decode().strip()


EMPTY = 5  # `commits`: the range holds no commits


def marked(root):
    """(ref, marker bytes) for each fetched branch that holds a marker; symbolic refs are skipped."""
    out = core.git(root, "for-each-ref", "--format=%(refname) %(symref)", "refs/remotes/").stdout
    for line in out.decode("utf-8", "surrogateescape").splitlines():
        ref, _, sym = line.partition(" ")
        raw = None if sym else blob(root, ref, core.MARKER)
        if raw is not None:
            yield ref, raw


def pinned(root, base_name, marker):
    """Fourth review, L3: BASE must be the branch `arm` named, and no fetched branch may name another.
    A worker can push a branch whose marker names itself; the integration branch's own marker then
    disagrees, and the check refuses rather than pick one."""
    pin = pin_of(marker)
    if pin is None:
        raise Refused(
            f"{base_name}'s {core.MARKER} names no integration branch (written before fix round 4, or not by arm):"
            f" on the integration branch, make it read 'on refs/remotes/<remote>/<branch>', commit, push and fetch"
        )
    if pin != base_name:
        raise Refused(f"{base_name} is not the integration branch: the gate was armed on {pin}")
    for ref, raw in marked(root):
        other = pin_of(raw)
        # Fifth review, L6: a marker that exists but names no branch disagrees too; skipping it let a
        # self-named worker branch pass while the integration branch kept a marker from before fix round 4.
        if other is None:
            raise Refused(
                f"{ref}'s {core.MARKER} names no integration branch, and {base_name}'s names {pin}: the markers disagree"
            )
        if other != pin:
            raise Refused(f"{ref}'s {core.MARKER} names {other}, not {pin}: two branches claim to be the integration branch")


def cmd_commits(root, a):
    base_name, dots, tip_name = a.range.partition("..")
    if not (base_name and dots and tip_name) or base_name.startswith("-") or tip_name.startswith(("-", ".")):
        raise Refused("give BASE..TIP, where BASE is refs/remotes/<remote>/<integration branch> as just fetched")
    base, tip = one_ref(root, base_name, "BASE"), one_ref(root, tip_name, "tip")
    marker, bad = blob(root, base, core.MARKER), 0
    armed = marker is not None
    if not armed:
        # Fifth review, L5: any fetched branch with a marker, not only main and integration/**, so an
        # unmarked worker branch typed as BASE is refused whatever the integration branch is called.
        carrier = next((ref for ref, _ in marked(root)), None) or next(iter(core.armed_refs(root)), None)
        if carrier:
            raise Refused(
                f"{base_name} is older than the gate ({carrier} carries it); BASE is the integration branch as just fetched"
            )
    if armed:
        pinned(root, base_name, marker)
    waived = set((blob(root, base, PREGATE) or b"").decode().split())
    lines = core.git(root, "rev-list", "--reverse", "--parents", f"{base}..{tip}").stdout.decode().splitlines()
    if not lines:
        # Fourth review, L3: nothing judged is not a pass.
        print(f"no commits in {base_name}..{tip_name}: nothing was judged")
        return EMPTY
    for line in lines:
        rev, *parents = line.split()
        if rev in waived:
            ok, why = True, f"waived by {PREGATE}"
        elif not armed:
            ok, why = True, "not judged: BASE has no gate"
        elif len(parents) not in (1, 2):
            ok, why = False, f"a commit with {len(parents)} parents"
        else:
            before = parents[0]
            if len(parents) == 2:  # what git itself makes of the merge; any difference is the committer's
                args = ("merge-tree", "--write-tree", "--no-messages", "--allow-unrelated-histories", *parents)
                before = core.git(root, *args, ok=(0, 1)).stdout.decode().split("\n")[0]
            files = names(core.git(root, "diff-tree", "--name-only", "-r", "--no-renames", "-z", before, rev))
            ok, why = judge_commit(root, rev, before, base, tip, files, trailers(root, rev))
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {rev[:10]} {why}")
    return 1 if bad else 0


def cmd_commit_msg(root, a):
    if (
        blob(root, "HEAD", core.MARKER) is None
        or core.git(root, "rev-parse", "-q", "--verify", "MERGE_HEAD", ok=(0, 1)).returncode == 0
    ):
        return  # not armed here, or a merge: `commits` judges those
    tree = core.git(root, "write-tree").stdout.decode().strip()
    msg = core.git(root, "interpret-trailers", "--parse", os.path.abspath(a.file)).stdout.decode(errors="replace")
    tasks = sorted({m.strip() for m in re.findall(r"(?mi)^Task:(.*)$", msg)})
    task = core.current_task(root)
    files = names(core.git(root, "diff-tree", "--name-only", "-r", "--no-renames", "-z", "HEAD", tree))
    ok, why = judge_commit(root, tree, "HEAD", "HEAD", tree, files, tasks)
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
        ("prompt", cmd_prompt),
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
        ("arm", cmd_arm, "ref"),
        ("commits", cmd_commits, "range"),
        ("commit-msg", cmd_commit_msg, "file"),
    ):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        p.add_argument(arg)
    a = ap.parse_args(argv)
    try:
        roots = core.repos_of(os.path.abspath(a.repo))
        if not roots:
            raise Refused("not in a git repository")
        return a.fn(roots[0], a) or 0
    except (Refused, OSError) as e:
        print(f"research gate: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
