"""The research gate's rules (plans/autonomy_kit_plan.md section 3): the record,
the approval over its sha256, and the declared exemption. Read by the hook and
by rgate.py. Standard library only; Python 3.9 and later (macOS)."""

import difflib
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
TRANSCRIPT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,127}\Z")
REPO_REF = re.compile(r"([\w.-]+/[\w.-]+)@([\w./+-]+):([^:\s]+):([1-9]\d{0,6})\Z")
URL_REF = re.compile(r"https://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z][A-Za-z0-9-]+)(/[^\s]*)?\Z")
VERSION = re.compile(r"\d+(?:\.\d+)+\Z")
KINDS = ("official-docs", "source", "changelog", "issue", "vendor-forum", "paper")
MARKER = "research/.gate"
MAX = 64 * 1024
# A test and the gate itself are never a typo.
NEVER_EXEMPT = re.compile(r"(^|/)(tests?|\.git|\.claude|research|research-gate)(/|$)|(^|[/_.])tests?[_.]", re.I)


class Refused(Exception):
    pass


def parse(raw):
    def pairs(items):
        d = dict(items)
        if len(d) != len(items):
            raise Refused("a key is given twice")
        return d

    try:
        obj = json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, RecursionError) as e:
        raise Refused(f"not valid JSON ({type(e).__name__})") from None
    if not isinstance(obj, dict):
        raise Refused("not a JSON object")
    return obj


def text(v, limit=2000):
    return isinstance(v, str) and bool(v.strip()) and len(v) <= limit


def squash(s):
    return " ".join(s.split())


# The record


def source_version(src):
    """The version a source is about: its tag's, else the stated one, else None."""
    m = REPO_REF.match(src["ref"])
    tag = re.search(r"(?:^|[^\d.])(\d+(?:\.\d+)+)\Z", m.group(2)) if m else None
    return tag.group(1) if tag else src["version"]


def line_of(version):
    """What must match the pin: the major version, and for 0.x the minor too."""
    p = version.split(".")
    return p[:2] if p[0] == "0" else p[:1]


def primary(src, pins):
    if src["kind"] == "official-docs":
        return True
    return src["kind"] in ("source", "changelog") and source_version(src) == pins[src["tool"]]


def _keys(obj, want, where):
    return [] if isinstance(obj, dict) and set(obj) == set(want) else [f"{where}: the keys must be exactly {', '.join(want)}"]


def record_errors(rec, task):
    errs = _keys(rec, ("schema", "task", "problem", "pins", "sources", "planned_change", "failing_test"), "record")
    if errs:
        return errs
    if rec["schema"] != 1:
        errs.append("schema: not 1")
    if rec["task"] != task:
        errs.append(f"task: {rec['task']!r} is not {task!r}")
    for k in ("problem", "planned_change", "failing_test"):
        if not text(rec[k]):
            errs.append(f"{k}: empty or too long")
    if isinstance(rec["problem"], str) and "\n" in rec["problem"].strip():
        errs.append("problem: one sentence, on one line")
    pins = rec["pins"]
    if not isinstance(pins, dict) or not pins or not all(isinstance(v, str) and VERSION.match(v) for v in pins.values()):
        return errs + ["pins: a tool and its version (1.2.3) for each tool touched"]
    if not isinstance(rec["sources"], list) or not 2 <= len(rec["sources"]) <= 3:
        return errs + ["sources: 2 to 3"]
    seen = set()
    for n, s in enumerate(rec["sources"], 1):
        bad = _keys(s, ("ref", "kind", "tool", "version", "about_change", "passage", "claim", "mark"), f"source {n}")
        if bad:
            errs += bad
            continue
        ref = s["ref"] if isinstance(s["ref"], str) else ""
        m = REPO_REF.match(ref)
        if m and ".." not in ref and not m.group(3).startswith("/"):
            key = m.group(1, 2, 3)
        elif URL_REF.match(ref) and len(ref) <= 2000:
            key = ref.split("#")[0]
        else:
            bad.append("ref is not an https URL or owner/name@tag:file:line")
            key = None
        if key in seen:
            bad.append("the same page or file as another source")
        seen.add(key)
        if s["kind"] not in KINDS:
            bad.append("kind is not one of " + ", ".join(KINDS))
        if s["tool"] not in list(pins):
            bad.append("tool is not in pins")
        if s["version"] is not None and not (isinstance(s["version"], str) and VERSION.match(s["version"])):
            bad.append("version is not null or 1.2.3")
        if not isinstance(s["about_change"], bool):
            bad.append("about_change is not true or false")
        if not text(s["passage"], 600) or len(s["passage"].strip().splitlines()) > 2 or len(squash(s["passage"])) < 20:
            bad.append("passage is not 1 or 2 lines of 20 to 600 characters")
        if not text(s["claim"]):
            bad.append("claim is empty")
        if s["mark"] not in ("V", "I", "NF"):
            bad.append("mark is not V, I or NF")
        errs += [f"source {n}: {b}" for b in bad if not b.startswith("source ")]
    if not errs and not any(primary(s, pins) for s in rec["sources"]):
        errs.append("sources: no primary one (official docs, or source or changelog at the pinned version)")
    return errs


# The approval


def shortfall(rec, judged):
    """Why these judged sources do not pass, or None. At least 2 support, one of them primary."""
    if not isinstance(judged, list) or len(judged) != len(rec["sources"]):
        return "the judged sources are not the record's"
    good = []
    for n, (src, j) in enumerate(zip(rec["sources"], judged), 1):  # noqa: B905
        if not isinstance(j, dict) or j.get("n") != n:
            return "the judged sources are not the record's"
        if (j.get("machine"), j.get("rating"), j.get("kind_ok"), j.get("version_ok"), src["mark"]) == (
            "pass",
            "supports",
            True,
            True,
            "V",
        ):
            good.append(src)
    if len(good) < 2:
        return f"{len(good)} of the sources support their claim, 2 must"
    if not any(primary(s, rec["pins"]) for s in good):
        return "no primary source among those that support their claim"
    return None


def verify(task, rec_raw, app_raw):
    """Raises Refused unless app_raw is a PASS over exactly rec_raw, for this task."""
    try:
        rec = parse(rec_raw)
    except Refused as e:
        raise Refused(f"research/{task}.json: {e}") from None
    errs = record_errors(rec, task)
    if errs:
        raise Refused(f"research/{task}.json: " + "; ".join(errs[:4]))
    name = f"research/{task}.approved"
    try:
        app = parse(app_raw)
    except Refused as e:
        raise Refused(f"{name}: {e}") from None
    if app.get("schema") != 1:
        raise Refused(f"{name}: schema is not 1")
    if app.get("task") != task:
        raise Refused(f"{name} is for task {app.get('task')!r}, not {task}")
    if app.get("verdict") != "PASS":
        raise Refused(f"{name}: the verdict is {app.get('verdict')!r}, not PASS")
    if app.get("record_sha256") != hashlib.sha256(rec_raw).hexdigest():
        raise Refused(f"research/{task}.json changed after it was approved; it needs a new review")
    if not (isinstance(app.get("reviewer_transcript"), str) and TRANSCRIPT.match(app["reviewer_transcript"])):
        raise Refused(f"{name} carries no reviewer transcript id")
    why = shortfall(rec, app.get("sources"))
    if why:
        raise Refused(f"{name}: {why}")
    return rec


# The exemption


def exemption(task, raw):
    """A declared exemption, or Refused."""
    name = f"research/{task}.exempt.json"
    try:
        ex = parse(raw)
    except Refused as e:
        raise Refused(f"{name}: {e}") from None
    paths = ex.get("paths")
    if (
        _keys(ex, ("schema", "task", "class", "paths", "reason"), name)
        or ex["schema"] != 1
        or ex["task"] != task
        or ex["class"] not in ("typo", "formatting", "status-doc")
        or not text(ex["reason"])
        or not isinstance(paths, list)
        or not 1 <= len(paths) <= 5
    ):
        raise Refused(f"{name}: needs schema 1, this task, a class (typo, formatting, status-doc), 1 to 5 paths and a reason")
    for p in paths:
        if not text(p, 300) or p != os.path.normpath(p) or p.startswith(("/", "..")) or NEVER_EXEMPT.search(p):
            raise Refused(f"{name}: {p!r} cannot be exempt (tests and the gate never are)")
        if ex["class"] == "status-doc" and not p.endswith(".md"):
            raise Refused(f"{name}: {p!r} is not a .md status doc")
    return ex


def exempt_change(ex, rel, old, new):
    """None when old to new is what the class allows, else why not."""
    if rel not in ex["paths"]:
        return f"{rel} is not a path the exemption names"
    if ex["class"] == "typo":
        ops = [
            o for o in difflib.SequenceMatcher(None, old.splitlines(), new.splitlines(), False).get_opcodes() if o[0] != "equal"
        ]
        if max(sum(o[2] - o[1] for o in ops), sum(o[4] - o[3] for o in ops)) > 2:
            return f"{rel}: a typo is at most 2 changed lines"
    if ex["class"] == "formatting" and re.sub(r"[\s,]", "", old) != re.sub(r"[\s,]", "", new):
        return f"{rel}: formatting changes only white space and commas"
    return None


# The working tree


def read(root, rel):
    """A gate file's bytes. A link, or a file or folder others may write, is refused by name."""
    p = Path(root, rel)
    for d in p.relative_to(root).parents:
        st = os.lstat(Path(root, d))
        if d != Path(".") and (not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022):
            raise Refused(f"{d} is a symlink or is writable by others (chmod go-w {d})")
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError:
        raise Refused(f"{rel} is a symlink or cannot be read") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise Refused(f"{rel} is not a plain file with one name")
        if st.st_mode & 0o022 or st.st_uid not in (0, os.geteuid()):
            raise Refused(f"{rel} is writable by others (chmod go-w {rel})")
        raw = f.read(MAX + 1)
    if len(raw) > MAX:
        raise Refused(f"{rel} is too large")
    return raw


def current_task(root):
    try:
        t = read(root, "research/.task").decode("ascii", "replace").rstrip("\n")
    except FileNotFoundError:
        t = ""
    if not ID.match(t):
        raise Refused("research/.task holds no valid task id (one line: letters, digits, - and _)")
    return t


def check_worktree(root):
    """The worktree's task if its approval passes, else Refused."""
    task = current_task(root)
    if os.path.lexists(Path(root, f"research/done/{task}.json")):
        raise Refused(f"task {task} is closed (research/done); a new change is a new task")
    try:
        verify(task, read(root, f"research/{task}.json"), read(root, f"research/{task}.approved"))
    except FileNotFoundError as e:
        raise Refused(
            f"task {task} has no {os.path.relpath(e.filename, root)}. Write research/{task}.json with 2 to 3 sources "
            "and hand it to the driver for review (scripts/auto/research-gate/README.md)"
        ) from None
    return task


def git(root, *args, ok=(0,)):
    """Plumbing only: no hook, filter, pager or lazy fetch runs."""
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    p = subprocess.run(
        ["git", "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-C", str(root), *args],
        env=env,
        capture_output=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
    )
    if p.returncode not in ok:
        raise Refused(f"git {args[0]} failed: {p.stderr.decode(errors='replace').strip()[:200]}")
    return p


def repo_of(path):
    p = Path(path)
    for d in (p, *p.parents):
        if os.path.lexists(d / ".git"):
            return str(d)
    return None


def gated(root):
    if os.path.lexists(Path(root, MARKER)):
        return True
    # Deleted from the working tree is not disarmed.
    p = git(root, "cat-file", "-e", f"HEAD:{MARKER}", ok=(0, 1, 128))
    err = p.stderr.decode(errors="replace").lower()
    if p.returncode and not re.search(
        r"does not exist|not a valid object name|invalid object name|exists on disk, but not in|not a git repository", err
    ):
        raise Refused(f"git cannot say whether this repository is gated: {err.strip()[:200]}")
    return p.returncode == 0
