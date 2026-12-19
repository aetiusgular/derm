"""auto-tony (plan 3.4's `tony` tag, 3.6, 3.7 rows 18 to 21, 3.8 rows 9 and
11; Tony's call C2 (a), 5 Dec 2026): the command Tony runs himself, as root in
his own terminal on the rig, to run the `tony` steps of the box test suite
(tests/vm/README.md), and the one ntfy line that lists the ones that wait.

    sudo auto-tony                         the waiting steps, and a run line for each group
    sudo auto-tony run [--from <id>] <step>...
    sudo auto-tony approver                derm's approver in the VM, in a second terminal
    auto-tony waiting --repo <clone> [--json]   the same list from any clone (the driver)

Why Tony's own root command and not a worker request or a new verb of the
root helper (scripts/auto/README.md, "auto-tony", has the sources):
- A `tony` step needs Tony's yes for each run (rules section 11: "A step that
  needs you at a browser or a yes runs only when you start it"), and r07
  needs him at derm's terminal approver inside the VM while the step runs.
  derm's approver reads answers only from its controlling terminal
  (crates/derm-cli/src/watch/approve.rs:11-14), which only `incus exec -t`
  gives, and only root (incus-admin) may run it. The root helper's frame
  protocol carries no terminal, and adding one to a root service would widen
  it; so the helper (vmhelper.py) is unchanged.
- The prior art in this repository is T4's tests/vm/signin.sh: Tony's own
  root command into the VM. auto-tony follows it, without stopping the
  timers: the worker's own lock is held instead (below).

What it keeps:
- Repository code never runs on the host. derm-auto exports the commit and
  the suite with `git archive` (worker._export) and root pipes the tar,
  unread, into the VM, as the helper does; the suite runs inside the VM.
- Only commits reachable from refs/heads/<branch> of aetiusgular/derm, never a
  pull request ref (worker.ref_ok, R8), for the build and for the suite.
- The VM is restored from `clean` (else `clean-prev`) first.
- One run at a time: derm-auto's half holds the worker's own lock
  (<root>/vm.lock) for the whole run, so the worker and the watcher's limit
  probe find the VM busy and wait; root's half holds the helper's root lock
  (/run/derm-auto-vm.lock) for every incus call, and a marker
  (/run/derm-auto-tony.json) refuses a second auto-tony.
- `"tony": true` comes only from here: the worker refuses any queue request
  that carries `tony` (worker.validate), the helper has no way to set
  DERM_VM_TONY, and root checks the request derm-auto hands it before it
  runs anything.
- The sign-in store /srv/signin is bound inside the VM by run-suite.sh as on
  every run; nothing here reads or copies it. No network listener.
- Root opens no file derm-auto can write (case 37): it talks to derm-auto's
  half over pipes, reads root's own config (vmhelper.load_root_cfg) and
  writes only in /run and its own temporary folder.
"""

import codecs
import fcntl
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import labels, limits, state, vmhelper, worker
from .common import (DEFAULTS, LinkError, commit_push, ensure_results, iso, load_cfg, now, read_json,  # noqa: F401
                     results_lock, sync, write_json)

STEP = re.compile(r"[a-z0-9][a-z0-9_-]{0,40}")  # worker.STEP, matched whole
ALERT_KEY = "tony-steps"
CMD = "sudo /usr/local/bin/auto-tony"
MARKER = "/run/derm-auto-tony.json"
SELF = Path(__file__).resolve().parents[2] / "bin" / "auto-tony"
# The suite's person and the daemon's token, as tests/vm/lib.sh (PERSON,
# as_person) and run-suite.sh's setup name them.
PERSON = "tester"
TOKEN = "/home/%s/.derm/run/derm/daemon.token" % PERSON
MAX_HEADER = 1 << 20
SIGNIN = "sudo /usr/local/lib/derm-auto/vm/signin.sh <derm branch>"


class TonyError(Exception):
    pass


def _step_id(s):
    return isinstance(s, str) and STEP.fullmatch(s) is not None


# ---- which tony steps wait ----------------------------------------------------

UNWRITTEN = re.compile(r"^\[[0-9:]+\] FAIL: not written", re.M)


def load_results(repo):
    """results/<id>/result.json of a clone of derm-vm-results, by id. An
    auto-tony run's step that its own log calls not written, or that needs
    something (78), is named in `cannot`."""
    out = {}
    for p in sorted(Path(repo).glob("results/*/result.json")):
        r = read_json(p)
        if isinstance(r, dict):
            out[p.parent.name] = r
            if r.get("tony") is True and isinstance(r.get("steps"), dict):
                r["cannot"] = [s for s, v in r["steps"].items() if _step_id(s) and isinstance(v, dict) and (
                    v.get("result") == "needs" or UNWRITTEN.search(_read(p.parent / "steps" / (s + ".log"))))]
    return out


def _read(p):
    try:
        return p.read_text(errors="replace")[-200000:]
    except OSError:
        return ""


def _done(r):
    return isinstance(r, dict) and r.get("status") == "done" and isinstance(r.get("steps"), dict)


def waiting(results, cannot=None):
    """The `tony` steps that wait for Tony: a step waits when the newest
    worker result that has it recorded it `tony` (exit 77), unless auto-tony
    has run it on that result's commit since (any outcome but 77), or it
    cannot run (S-4): auto-tony's last run of it, from the same suite, said
    "not written" or "needs". `cannot(step, the suite now, the suite then)`
    says more where there is a mirror to read the step in (`Steps`)."""
    cannot = cannot or (lambda s, ref, then: then is not None and then == ref)
    last = {}
    runs = sorted((r for r in results.values() if _done(r)),
                  key=lambda r: (str(r.get("finished") or ""), str(r.get("id") or "")))
    ran = set()
    newest = {}
    for r in runs:
        for s, v in r["steps"].items():
            if not _step_id(s) or not isinstance(v, dict):
                continue
            if r.get("tony") is True:
                if v.get("result") != "tony":
                    ran.add((r.get("commit"), s))
                    last[s] = r.get("suiteRef") if s in r.get("cannot", ()) else None
            else:
                newest[s] = (r, v.get("result"))
    out = []
    for s in sorted(newest):
        r, res = newest[s]
        if res != "tony" or (r.get("commit"), s) in ran or cannot(s, r.get("suiteRef"), last.get(s)):
            continue
        out.append({"step": s, "id": r.get("id"), "branch": r.get("branch"), "commit": r.get("commit"),
                    "suiteRef": r.get("suiteRef"), "suiteBranch": r.get("suiteBranch")})
    return out


class Steps:
    """Whether a step can run, read in derm-auto's mirror: not when its file
    says `not written` in its last word, nor when auto-tony's last run of the same file
    could not."""

    def __init__(self, cfg):
        self.cfg = cfg

    def _show(self, ref, step):
        if not worker.SHA.match(ref or ""):
            return None
        p = subprocess.run(["git", "show", "%s:tests/vm/steps/%s.sh" % (ref, step)], cwd=worker._mirror(self.cfg),
                           capture_output=True)
        return p.stdout if p.returncode == 0 else None

    def __call__(self, step, ref, then):
        text = self._show(ref, step)
        if text is None:
            return then is not None and then == ref
        return re.search(rb'(?m)^(fail|needs) "not written', text) is not None or (
            then is not None and (then == ref or self._show(then, step) == text))


def alert_line(steps):
    """The one ntfy line (3.8 row 11): how many wait, their ids, and the
    command. Only step ids pass; no other text from the results."""
    ids = sorted({s for s in steps if _step_id(s)})
    if not ids:
        return None
    head = "derm: %d tony steps wait: " % len(ids)
    tail = ". Start them on the rig: " + CMD
    shown = list(ids)
    while True:
        more = len(ids) - len(shown)
        line = head + " ".join(shown) + (" +%d more" % more if more else "") + tail
        if len(line) <= 200:
            return line
        shown.pop()


def alert_waiting(cfg, repo, alert):
    """For the watcher: one alert while steps wait, rate-limited by the
    alerter (one per 6 hours per key), and one when none wait any more."""
    line = alert_line([e["step"] for e in waiting(load_results(repo), Steps(cfg))])
    if line:
        return alert(ALERT_KEY, line, priority="default")
    return alert(ALERT_KEY, "derm: no tony steps wait", clear=True)


# ---- derm-auto's half: resolve, export, record -----------------------------------

def _queued_suite_branch(repo, rid):
    """suiteBranch of the request that made a result, from the commit that
    added it to queue/ (the worker deletes the request once it has run)."""
    if not (worker.ID.match(rid or "") or worker.TONY_ID.match(rid or "")):
        return None
    p = subprocess.run(["git", "log", "--diff-filter=A", "--format=%H", "-1", "--", "queue/%s.json" % rid],
                       cwd=repo, capture_output=True, text=True, timeout=60)
    h = p.stdout.strip()
    if p.returncode != 0 or not worker.SHA.match(h):
        return None
    q = subprocess.run(["git", "show", "%s:queue/%s.json" % (h, rid)], cwd=repo, capture_output=True, text=True,
                       timeout=60)
    try:
        v = json.loads(q.stdout).get("suiteBranch")
    except (ValueError, AttributeError):
        return None
    return v if isinstance(v, str) and worker.BRANCH.match(v) else None


def parse_run(argv):
    from_rid, steps = None, []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--from" and i + 1 < len(argv):
            from_rid = argv[i + 1]
            i += 2
            continue
        if not _step_id(a):
            raise TonyError("not a step id: %r" % a[:40])
        if a not in steps:
            steps.append(a)
        i += 1
    if not steps:
        raise TonyError("name the steps to run, e.g. sudo auto-tony run r07")
    if len(steps) > vmhelper.MAX_STEPS:
        raise TonyError("at most %d steps a run" % vmhelper.MAX_STEPS)
    if from_rid is not None and not (worker.ID.match(from_rid) or worker.TONY_ID.match(from_rid)):
        raise TonyError("--from takes a result id, e.g. r-20261205-0531")
    return from_rid, steps


def _order(cfg, ref, steps):
    """Tony's order, but a step whose header says `# after: <step>` runs
    after that step when both are in the run (r09 reads what r11 did)."""
    order = list(steps)
    for s in list(order):
        a = worker._step_header(cfg, ref, s, "after")
        if a in order and order.index(a) > order.index(s):
            order.remove(s)
            order.insert(order.index(a) + 1, s)
    return order


def _flag(cfg, ref, steps, key):
    return [s for s in steps if (worker._step_header(cfg, ref, s, key) or "").lower() == "yes"]


def _new_id(repo):
    base = "t-" + now().strftime("%Y%m%d-%H%M")
    for rid in [base] + ["%s-%d" % (base, i) for i in range(2, 10)]:
        if not (Path(repo) / "results" / rid).exists():
            return rid
    raise TonyError("too many runs this minute; try again in a minute")


def resolve(cfg, repo, results, steps, from_rid=None):
    """The run's request: the commit, branch and suite of the result the
    steps wait on (or of `--from`), checked as the worker checks a queue
    request. Returns (request, sign-in enders, approver steps)."""
    if from_rid:
        base = results.get(from_rid)
        if not _done(base):
            raise TonyError("no finished result %s in derm-vm-results" % from_rid)
    else:
        w = {e["step"]: e for e in waiting(results)}
        missing = [s for s in steps if s not in w]
        if missing:
            raise TonyError("%s does not wait; to run it anyway name the result whose commit to use: "
                            "sudo auto-tony run --from <id> %s" % (" ".join(missing), " ".join(steps)))
        groups = {}
        for s in steps:
            groups.setdefault(w[s]["id"], []).append(s)
        if len(groups) > 1:
            raise TonyError("these steps wait on %d results; one run each: %s" % (
                len(groups), "; ".join("sudo auto-tony run --from %s %s" % (rid, " ".join(ss))
                                       for rid, ss in sorted(groups.items()))))
        base = results[next(iter(groups))]
    rid = base.get("id") or from_rid
    branch, commit, suite = base.get("branch"), base.get("commit"), base.get("suiteRef")
    suite_branch = base.get("suiteBranch")
    if not (isinstance(suite_branch, str) and worker.BRANCH.match(suite_branch)):
        suite_branch = _queued_suite_branch(repo, rid)
    if not suite_branch:
        raise TonyError("no suite branch for %s: neither its result nor its request names one" % rid)
    for k, v in (("branch", branch), ("suite branch", suite_branch)):
        if not isinstance(v, str) or not worker.BRANCH.match(v):
            raise TonyError("%s %r of %s is not a branch name" % (k, v, rid))
    for k, v in (("commit", commit), ("suite", suite)):
        if not isinstance(v, str) or not worker.SHA.match(v):
            raise TonyError("%s of %s is not a commit" % (k, rid))
    try:
        if not worker.ref_ok(cfg, branch, commit):
            raise TonyError("commit %s is not on refs/heads/%s of aetiusgular/derm" % (commit[:12], branch))
        if not worker.ref_ok(cfg, suite_branch, suite):
            raise TonyError("suite %s is not on refs/heads/%s of aetiusgular/derm" % (suite[:12], suite_branch))
    except worker.FetchError as e:
        raise TonyError("aetiusgular/derm could not be reached: %s" % e) from None
    from .health import kernel_mismatch
    mm = kernel_mismatch(cfg)
    if mm and worker._kernel_steps(cfg, suite, steps):
        raise TonyError("the VM's kernel is %s, the rig's %s; first: sudo bash scripts/auto/rig-setup.sh "
                        "--rebuild-vm" % (mm[1], mm[0]))
    can = Steps(cfg)
    no = [s for s in steps if can(s, suite, None)]
    if no:
        raise TonyError("%s: not written yet; nothing to run" % " ".join(no))
    order = _order(cfg, suite, steps)
    req = {"id": _new_id(repo), "tony": True, "branch": branch, "commit": commit, "suiteRef": suite,
           "suiteBranch": suite_branch, "steps": order, "from": rid,
           "harnesses": sorted(worker._suite_harnesses(cfg, suite, order))}
    errs = worker.validate(req, tony=True)
    if errs:
        raise TonyError("the request does not check: %s" % ", ".join(errs))
    return req, _flag(cfg, suite, order, "ends-signin"), _flag(cfg, suite, order, "approver")


def build_tar(cfg, req):
    """The build and the suite as one tar, made as derm-auto without
    following a link (worker._export, HelperVm._tar)."""
    with tempfile.TemporaryDirectory() as d:
        src, suite = Path(d) / "src", Path(d) / "suite"
        worker._export(cfg, req["commit"], src)
        worker._export(cfg, req["suiteRef"], suite, ("tests/vm",))
        return worker.HelperVm(cfg)._tar({"/root/derm-src": src, "/root/derm-suite": suite})


def take_worker_lock(cfg, wait=None, err=None):
    """The worker's own lock (worker.Lock's file): held, the worker and the
    watcher's limit probe leave the VM alone. None when `wait` runs out."""
    root = Path(cfg["root"])
    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root / "vm.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    end = None if wait is None else time.monotonic() + wait
    said = False
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            pass
        if end is not None and time.monotonic() >= end:
            os.close(fd)
            return None
        if not said and err is not None:
            err.write("auto-tony: the worker is running a suite on the VM; waiting for it to end\n")
            err.flush()
            said = True
        time.sleep(5)


def _read_exact(inp, n, dest):
    left = n
    with open(dest, "wb") as f:
        while left > 0:
            b = inp.read(min(left, 1 << 20))
            if not b:
                return False
            f.write(b)
            left -= len(b)
    return True


def record(cfg, req, tar_path, started):
    """_record, stopped by the wall (review W-1): a link or a wrong kind in
    derm-vm-results records nothing, and says so."""
    try:
        return _record(cfg, req, tar_path, started)
    except LinkError as e:
        return {"recorded": False, "id": req.get("id"), "why": "a link in derm-vm-results: %s" % str(e)[:200]}


def _record(cfg, req, tar_path, started):
    """The VM's output as a worker run's: scrubbed, triaged, results/<id>/
    in the worker's format with `"tony": true` and the result it came from.
    A usage limit writes no result and holds its kind, as the worker does
    (3.10); a `tony` step is never queued again (the worker would record 77)."""
    repo = Path(cfg["results"])
    rid = req["id"]
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "out"
        out.mkdir()
        try:
            worker.extract_output(tar_path, out)
        except (RuntimeError, OSError) as e:
            with results_lock(cfg):
                sync(repo, cfg)
                write_json(repo / "results" / rid / "result.json",
                           {"id": rid, "status": "error", "tony": True, "from": req.get("from"),
                            "why": str(e)[:500], "at": iso(now())})
                commit_push(repo, cfg, "auto-tony: error %s" % rid)
            return {"recorded": True, "id": rid, "status": "error", "why": str(e)[:300]}
        steps, logs = worker.collect(cfg, req, out)
        tri, rows = worker.triage_all(cfg, req, steps, logs, repo, 1)
        with results_lock(cfg):
            sync(repo, cfg)
            for row in rows:
                labels.record(repo, row)
            held = [t for t in tri.values() if t.get("verdict") == "limit"]
            if held:
                store = limits.Store(Path(cfg["root"]) / "limits.json")
                for t in held:
                    store.open(t["kind"], limits.parse_iso(t["reset"]) if t.get("reset") else None, now())
                kinds = sorted({t["kind"] for t in held})
                for k in kinds:
                    limits.hold(repo, k)
                commit_push(repo, cfg, "auto-tony: %s held by a usage limit" % rid)
                state.update_waits(repo, add=store.wait_items(), remove=[], message="limit seen by auto-tony")
                return {"recorded": False, "id": rid, "held": kinds,
                        "why": "a usage limit (%s); run it again once it has reset" % ",".join(kinds)}
            res = worker.write_results(repo, req, steps, logs, tri, out, started,
                                       extra={"tony": True, "from": req.get("from")})
            commit_push(repo, cfg, "auto-tony: results %s" % rid)
    return {"recorded": True, "id": rid, "status": "done",
            "steps": {s: v["result"] for s, v in res["steps"].items()}}


def session(cfg, argv, inp, out, err, lock_wait=None):
    """derm-auto's half, over pipes to root's half: `list`, or `run`. For
    `run` it holds the worker's lock, resolves and checks the request, sends
    a header line and the tar, then reads root's outcome line (and the VM's
    output tar after it) and records it; its last line is the summary."""
    def send(obj):
        out.write((json.dumps(obj, sort_keys=True) + "\n").encode())
        out.flush()
    if argv[:1] == ["list"]:
        return list_text(cfg, out)
    if argv[:1] != ["run"]:
        send({"ok": False, "why": "usage: _session list | run [--from <id>] <step>..."})
        return 2
    try:
        from_rid, steps = parse_run(argv[1:])
    except TonyError as e:
        send({"ok": False, "why": str(e)})
        return 2
    fd = take_worker_lock(cfg, lock_wait, err)
    if fd is None:
        send({"ok": False, "why": "the worker is running a suite on the VM; try again when it ends"})
        return 1
    try:
        repo = Path(cfg["results"])
        try:
            with results_lock(cfg):
                ensure_results(cfg)
                sync(repo, cfg)
                req, ends, appr = resolve(cfg, repo, load_results(repo), steps, from_rid)
            data = build_tar(cfg, req)
        except TonyError as e:
            send({"ok": False, "why": str(e)})
            return 1
        except Exception as e:  # noqa: BLE001 - said to Tony, nothing ran
            send({"ok": False, "why": "%s: %s" % (type(e).__name__, str(e)[:300])})
            return 1
        started = iso(now())
        send({"ok": True, "req": req, "tar": len(data), "endsSignin": ends, "approver": appr,
              "signin": worker.needs_signin(cfg, req["suiteRef"], req["steps"])})
        out.write(data)
        out.flush()
        line = inp.readline(MAX_HEADER)
        try:
            o = json.loads(line)
        except ValueError:
            o = None
        if not isinstance(o, dict) or o.get("outcome") != "ran":
            why = str(o.get("why", "")) if isinstance(o, dict) else "root's half ended"
            send({"recorded": False, "id": req["id"], "why": why[:300] or "not run"})
            return 1
        n = o.get("bytes")
        if not isinstance(n, int) or not 0 < n <= worker.MAX_OUT_TAR:
            send({"recorded": False, "id": req["id"], "why": "no output size"})
            return 1
        with tempfile.TemporaryDirectory() as d:
            tp = Path(d) / "out.tar"
            if not _read_exact(inp, n, tp):
                send({"recorded": False, "id": req["id"], "why": "the VM's output was cut"})
                return 1
            try:
                summary = record(cfg, req, tp, started)
            except Exception as e:  # noqa: BLE001 - said to Tony; the steps still wait
                summary = {"recorded": False, "id": req["id"], "why": "%s: %s" % (type(e).__name__, str(e)[:300])}
        send(summary)
        return 0 if summary.get("recorded") else 1
    finally:
        os.close(fd)


def _step_note(cfg, ref, step):
    """The reason a step gives in its own `tony_only "..."` line, for Tony's
    terminal only (never an alert): printable characters, at most 160."""
    p = subprocess.run(["git", "show", "%s:tests/vm/steps/%s.sh" % (ref, step)], cwd=worker._mirror(cfg),
                       capture_output=True, text=True, errors="replace")
    m = re.search(r'^tony_only "([^"\n]{1,300})"', p.stdout, re.M)
    return _printable(m.group(1))[:160] if m else ""


def _printable(text):
    """One line for Tony's terminal: every escape sequence and control
    character taken out (Clean), newlines and tabs too."""
    sink = _Sink()
    Clean(sink).write(str(text))
    return "".join(c for c in sink.text if c not in "\n\t")


class _Sink:
    def __init__(self):
        self.text = ""

    def write(self, t):
        self.text += t

    def flush(self):
        pass


def list_text(cfg, out):
    """What waits, grouped by the result it waits on, with one run line per
    group; as derm-auto, for root to print."""
    repo = Path(cfg["results"])
    try:
        with results_lock(cfg):
            ensure_results(cfg)
            sync(repo, cfg)
            entries = waiting(load_results(repo), Steps(cfg))
            sb = {e["id"]: e.get("suiteBranch") or _queued_suite_branch(repo, e["id"]) for e in entries}
    except LinkError as e:
        # Review W-1: nothing is read through it.
        out.write(("derm-vm-results holds a link or a wrong kind (%s); remove it, then run this again.\n"
                   % str(e)[:200]).encode())
        out.flush()
        return 1
    lines = []
    if not entries:
        lines.append("No tony steps wait in derm-vm-results.")
    else:
        lines.append("tony steps that wait (the newest results in derm-vm-results):")
        groups = {}
        for e in entries:
            groups.setdefault(e["id"], []).append(e)
        for rid, es in sorted(groups.items()):
            e0 = es[0]
            ref = e0["suiteRef"]
            if (worker.SHA.match(ref or "") and sb.get(rid)
                    and subprocess.run(["git", "cat-file", "-e", "%s^{commit}" % ref], cwd=worker._mirror(cfg),
                                       capture_output=True).returncode != 0):
                try:
                    worker.ref_ok(cfg, sb[rid], ref)
                except worker.FetchError:
                    pass
            steps = [e["step"] for e in es]
            lines.append("")
            lines.append("from %s (%s at %s):" % (rid, _printable(e0["branch"]), str(e0["commit"])[:12]))
            for s in steps:
                note = _step_note(cfg, ref, s) if worker.SHA.match(ref or "") else ""
                lines.append("  %-6s %s" % (s, note))
            order = _order(cfg, ref, steps) if worker.SHA.match(ref or "") else steps
            lines.append("  run: sudo auto-tony run --from %s %s" % (rid, " ".join(order)))
            for s in _flag(cfg, ref, order, "approver") if worker.SHA.match(ref or "") else []:
                lines.append("  %s needs you at derm's approver: once the run has begun, in a second terminal: "
                             "sudo auto-tony approver" % s)
            for s in _flag(cfg, ref, order, "ends-signin") if worker.SHA.match(ref or "") else []:
                lines.append("  %s logs out the stored sign-ins every auto step uses: run T4 after it (%s)"
                             % (s, SIGNIN))
    lines.append("")
    lines.append("Each run restores the VM from clean, holds the worker until it ends, and writes its results "
                 "to derm-vm-results like a worker run (id t-...).")
    out.write(("\n".join(lines) + "\n").encode())
    out.flush()
    return 0


# ---- root's half: Tony's terminal and the VM -------------------------------------

class TonyHelper(vmhelper.Helper):
    """The helper's own incus calls, caps, timeouts and process-group kills,
    with DERM_VM_TONY=1 for run-suite.sh. Used only by root_run, in Tony's
    own root process: auto-vm's parse() has no argument that sets it, and its
    serve() builds a plain Helper, so nothing on the socket can."""

    def run_suite(self, steps, timeout):
        try:
            self._call(["exec", self.vm, "--", "rm", "-rf", "/root/derm-src", "/root/derm-suite", "/root/out"],
                       timeout=vmhelper.T_CLEAN)
            self._call(["exec", self.vm, "--", "tar", "-x", "--no-same-owner", "-C", "/root"],
                       timeout=vmhelper.T_TAR_IN, stdin=self.stdin)
            rc = self._call(["exec", self.vm, "--env", "TZ=UTC", "--env", "DERM_VM_TONY=1", "--", "/bin/bash",
                             "/root/derm-suite/tests/vm/run-suite.sh", "--src", "/root/derm-src", "--out",
                             "/root/out", *steps], timeout=timeout, check=False, out_cap=vmhelper.MAX_ERR)
            self.err.write(("auto-tony: run-suite.sh exited %d\n" % rc).encode())
            self._call(["exec", self.vm, "--", "tar", "-c", "--format=gnu", "-C", "/root/out", "."],
                       timeout=vmhelper.T_TAR_OUT, out=self.out)
        finally:
            try:
                self.stop()
            except Exception as e:  # noqa: BLE001 - the run's own result or error stands
                self.err.write(("auto-tony: stop after the suite: %s\n" % e).encode())
        return 0


class Bounded:
    """At most `n` bytes of a stream: the tar derm-auto's half sends."""

    def __init__(self, f, n):
        self.f, self.left = f, n

    def read(self, k=65536):
        if self.left <= 0:
            return b""
        b = self.f.read(min(k, self.left))
        if not b:
            self.left = 0
            return b""
        self.left -= len(b)
        return b

    def drain(self):
        while self.read(1 << 20):
            pass


class Clean:
    """Text from the VM (or from derm-auto's half) to Tony's terminal with no
    escape sequence left in it (the review's M1): ESC sequences, CSI, and the
    string sequences OSC, DCS, SOS, PM and APC (OSC 52 clipboard writes, OSC 0
    titles, OSC 8 links) are dropped whole, in their 7-bit and C1 forms
    (ECMA-48 5.3 to 5.6), even when split across writes; every other control
    character but newline and tab is dropped, carriage return included. An
    unterminated string sequence hides the rest of the output: it fails safe."""

    STRINGS = "\x90\x98\x9d\x9e\x9f"  # DCS, SOS, OSC, PM, APC

    def __init__(self, say):
        self.say = say
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")
        self.state = None

    def write(self, b):
        t = self.dec.decode(b) if isinstance(b, (bytes, bytearray)) else str(b)
        out = []
        for c in t:
            st = self.state
            if st is None:
                if c == "\x1b":
                    self.state = "esc"
                elif c == "\x9b":
                    self.state = "csi"
                elif c in self.STRINGS:
                    self.state = "str"
                elif c in "\n\t" or c.isprintable():
                    out.append(c)
            elif st == "esc":
                if c == "[":
                    self.state = "csi"
                elif c in "]PX^_":
                    self.state = "str"
                elif not ("\x20" <= c <= "\x2f"):  # an intermediate keeps it open; anything else ends it
                    self.state = None
            elif st == "csi":
                if "\x40" <= c <= "\x7e":
                    self.state = None
            elif st == "str":
                if c in "\x07\x9c":
                    self.state = None
                elif c == "\x1b":
                    self.state = "str-esc"
            elif st == "str-esc":
                self.state = None if c == "\\" else "str"
        if out:
            self.say.write("".join(out))
        self.say.flush()


def root_cfg():
    """Root's config: root's own file (vmhelper.load_root_cfg), never one an
    environment variable names, on the defaults."""
    cfg = json.loads(json.dumps(DEFAULTS))
    got = vmhelper.load_root_cfg()
    for k, v in got.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


def session_command(cfg):
    """derm-auto's half: runuser to derm-auto, a fresh environment with the
    deploy key the worker's unit names, this program by absolute path."""
    root = cfg.get("root", "/var/lib/derm-auto")
    user = cfg.get("user", "derm-auto")
    ssh = ("ssh -i %s/.ssh/derm-vm-results -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes "
           "-o UserKnownHostsFile=%s/.ssh/known_hosts" % (root, root))
    cmd = ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/env", "-i", "HOME=" + root, "PATH=" + vmhelper.PATH,
           "LANG=C.UTF-8", "GIT_SSH_COMMAND=" + ssh, str(SELF), "_session"]
    return cmd, {}


def _marker_live(marker):
    """The live run's marker, or None. Live means a run holds the file's
    flock, which it does to its end; a pid that exists means nothing, since a
    reused pid (a later worker run's or anything's) never holds it (the
    review's L3)."""
    try:
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return None  # nobody holds it: a run that ended without its cleanup
        except BlockingIOError:
            pass
        try:
            m = json.loads(os.read(fd, 65536) or b"{}")
        except ValueError:
            m = {}
        return m if isinstance(m, dict) else {}
    finally:
        os.close(fd)


def _take_marker(marker, info):
    """Creates and locks the marker for this run; None while another run
    holds it. The lock must be on the file the path names now, so a run
    that unlinked it between our open and our lock does not count."""
    for _ in range(3):
        fd = os.open(marker, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        try:
            same = os.fstat(fd).st_ino == os.stat(marker, follow_symlinks=False).st_ino
        except FileNotFoundError:
            same = False
        if same:
            os.ftruncate(fd, 0)
            os.write(fd, json.dumps(info, sort_keys=True).encode())
            return fd
        os.close(fd)
    return None


def _drop_marker(marker, fd):
    try:
        os.unlink(marker)
    except FileNotFoundError:
        pass
    os.close(fd)


class _Signals:
    """SIGTERM and SIGHUP (Tony's terminal closed) raise KeyboardInterrupt,
    so every finally runs: the guest command's process group is killed
    (vmhelper.Helper._call), the VM stopped, the marker and the locks dropped
    (the review's L3). Put back as they were on the way out. Main thread
    only, as the signal module requires."""

    def __init__(self, on=True):
        self.on, self.old = on, {}

    @staticmethod
    def _raise(signum, frame):
        raise KeyboardInterrupt("signal %d" % signum)

    def __enter__(self):
        if self.on:
            for sig in (signal.SIGTERM, signal.SIGHUP):
                self.old[sig] = signal.signal(sig, self._raise)
        return self

    def __exit__(self, *a):
        for sig, h in self.old.items():
            signal.signal(sig, h)


def _scratch(cfg):
    """Root's scratch folder for the VM's output: in root's own state folder,
    never TMPDIR (the review's info item), refused unless that folder is
    root's and closed to group and other writes."""
    d = cfg.get("root_state", vmhelper.STATE)
    st = os.stat(d, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise TonyError("%s must be a folder of root's that only root can write" % d)
    return tempfile.mkdtemp(prefix="auto-tony-", dir=d)


def _lock(fd, wait):
    end = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            pass
        if time.monotonic() >= end:
            raise TonyError("the VM is busy (its root lock is held)")
        time.sleep(0.5)


def _summary_line(s):
    """The derm-auto half's summary for Tony's terminal: every field through
    _printable (the review's L1)."""
    if s.get("recorded") and s.get("status") == "done":
        steps = s.get("steps") if isinstance(s.get("steps"), dict) else {}
        return "recorded %s: %s" % (_printable(s.get("id")), ", ".join(
            "%s %s" % (_printable(k), _printable(v)) for k, v in sorted(steps.items(), key=lambda kv: str(kv[0]))))
    if s.get("recorded"):
        return "recorded %s as an error: %s" % (_printable(s.get("id")), _printable(s.get("why")))
    return "not recorded: %s" % _printable(s.get("why") or "no reason given")


def root_run(cfg, argv, session_cmd=None, session_env=None, incus=vmhelper.INCUS, lock=vmhelper.LOCK,
             marker=MARKER, euid=None, tty=None, ask=None, say=None, lock_wait=vmhelper.LOCK_WAIT, signals=True):
    """Tony's run: his own root process at his terminal."""
    say = say or sys.stdout
    euid = os.geteuid() if euid is None else euid
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if tty is None else tty
    ask = ask or input

    def p(s):
        say.write(s + "\n")
        say.flush()
    if euid != 0 or not tty:
        p("auto-tony runs the tony steps only for Tony, as root at his own terminal: sudo auto-tony run <step>...")
        return 2
    other = _marker_live(marker)
    if other:
        p("another auto-tony run (%s, pid %d) has the VM; wait for it to end" % (_printable(other.get("id")),
                                                                                 other["pid"]))
        return 1
    if not Path(cfg.get("net_marker", "/run/derm-auto-net.ok")).exists():
        p("the VM's network rules are not loaded (%s missing): not run" % cfg.get("net_marker",
                                                                              "/run/derm-auto-net.ok"))
        return 1
    try:
        tmpd = _scratch(cfg)
    except (TonyError, OSError) as e:
        p("not run: %s" % _printable(e))
        return 1
    if session_cmd is None:
        session_cmd, session_env = session_command(cfg)
    proc = subprocess.Popen(list(session_cmd) + ["run", *argv[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            env=session_env, start_new_session=True)
    try:
        with _Signals(signals):
            return _root_run(cfg, proc, incus, lock, marker, ask, p, say, lock_wait, Path(tmpd))
    except KeyboardInterrupt:
        p("stopped; nothing recorded")
        return 1
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
        # Both pipes closed first: a half still writing its tar gets a broken
        # pipe and ends, which frees the worker's lock.
        for f in (proc.stdin, proc.stdout):
            try:
                f.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def _tell(proc, outcome, tar=None):
    try:
        proc.stdin.write((json.dumps(outcome) + "\n").encode())
        if tar is not None:
            with open(tar, "rb") as f:
                shutil.copyfileobj(f, proc.stdin, 1 << 20)
        proc.stdin.close()
    except (BrokenPipeError, OSError):
        pass


def _root_run(cfg, proc, incus, lock, marker, ask, p, say, lock_wait, tmpd):
    try:
        h = json.loads(proc.stdout.readline(MAX_HEADER) or b"null")
    except ValueError:
        h = None
    if not isinstance(h, dict):
        p("not run: derm-auto's half ended without a request")
        return 1
    if not h.get("ok"):
        p("not run: %s" % _printable(h.get("why")))
        return 1
    req, n, signin = h.get("req"), h.get("tar"), h.get("signin") is not False
    errs = worker.validate(req, tony=True)
    if errs or not isinstance(n, int) or not 0 < n <= vmhelper.MAX_IN:
        p("refused: derm-auto's half sent a request that is not a tony request (%s); nothing ran"
          % ", ".join(errs or ["no build"]))
        return 1
    tar = Bounded(proc.stdout, n)
    ends = [s for s in h.get("endsSignin") or [] if s in req["steps"]]
    appr = [s for s in h.get("approver") or [] if s in req["steps"]]
    p("auto-tony %s: %s at %s (suite %s at %s), from %s" % (req["id"], req["branch"], req["commit"][:12],
                                                          req["suiteBranch"], req["suiteRef"][:12],
                                                          _printable(req.get("from"))))
    p("steps, in this order: %s" % " ".join(req["steps"]))
    for s in appr:
        p("%s needs you at derm's approver: once the build has started, in a second terminal run "
          "sudo auto-tony approver; %s" % (s, COPY_MODE))
    if ends:
        p("%s logs out the test account's stored sign-ins, which every auto step uses; after this run, sign in "
          "again with T4: %s" % (" ".join(ends), SIGNIN))
    # A typed yes on every run, naming its steps (the review's L2): the
    # headers come from the commit under test and decide nothing alone.
    if (ask("Run %s in the VM now? Type yes: " % " ".join(req["steps"])) or "").strip() != "yes":
        p("not run")
        tar.drain()
        _tell(proc, {"outcome": "none", "why": "Tony did not say yes"})
        return 1
    mfd = _take_marker(marker, {"pid": os.getpid(), "id": req["id"], "started": iso(now())})
    if mfd is None:
        p("another auto-tony run has the VM; not run")
        tar.drain()
        _tell(proc, {"outcome": "none", "why": "another auto-tony run has the VM"})
        return 1
    out_tar = tmpd / "out.tar"
    outcome = {"outcome": "none", "why": "not run"}
    try:
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            _lock(fd, lock_wait)
            timeout = max(60, min(int(cfg.get("run_timeout_s", 4 * 3600)), vmhelper.MAX_TIMEOUT))
            with open(out_tar, "wb") as fo:
                helper = TonyHelper(cfg, incus=incus, out=fo, err=Clean(say), stdin=tar)
                try:
                    helper.restore("clean")
                except (RuntimeError, OSError) as e:
                    p("snapshot clean would not restore (%s); using clean-prev" % _printable(e))
                    helper.restore("clean-prev")
                helper.start(signin=signin)
                p("the VM is up; building derm and running the steps (the log follows)")
                helper.run_suite(req["steps"], timeout)
            outcome = {"outcome": "ran", "bytes": out_tar.stat().st_size}
        finally:
            os.close(fd)
    except KeyboardInterrupt:
        outcome = {"outcome": "none", "why": "stopped by Tony (Ctrl-C)"}
    except (TonyError, RuntimeError, OSError, vmhelper.Refused) as e:
        outcome = {"outcome": "none", "why": str(e)[:300]}
    finally:
        _drop_marker(marker, mfd)
    tar.drain()
    if outcome["outcome"] == "ran" and not 0 < outcome["bytes"] <= worker.MAX_OUT_TAR:
        outcome = {"outcome": "none", "why": "the VM gave no output, or more than %d bytes" % worker.MAX_OUT_TAR}
    if outcome["outcome"] != "ran":
        p("not run to the end: %s" % _printable(outcome["why"]))
    _tell(proc, outcome, out_tar if outcome["outcome"] == "ran" else None)
    # At most MAX_HEADER of summary (the review's info item); past it the
    # half is ended by root_run's cleanup.
    buf = b""
    while len(buf) <= MAX_HEADER:
        b = proc.stdout.read1(1 << 16)
        if not b:
            break
        buf += b
    last = None
    if len(buf) <= MAX_HEADER:
        for line in buf.splitlines():
            try:
                last = json.loads(line)
            except ValueError:
                continue
    if not isinstance(last, dict):
        p("derm-auto's half ended without a summary%s" % (" (over %d bytes)" % MAX_HEADER
                                                          if len(buf) > MAX_HEADER else ""))
        return 1
    p(_summary_line(last))
    if last.get("recorded") and ends:
        p("the stored sign-ins are gone: run T4 again (%s)" % SIGNIN)
    return 0 if last.get("recorded") and last.get("status") == "done" else 1


def root_list(cfg, session_cmd=None, session_env=None, euid=None, say=None):
    say = say or sys.stdout
    euid = os.geteuid() if euid is None else euid
    if euid != 0:
        say.write("run it as root: sudo auto-tony (derm-auto's results are not yours to read)\n")
        return 2
    if session_cmd is None:
        session_cmd, session_env = session_command(cfg)
    p = subprocess.run(list(session_cmd) + ["list"], stdin=subprocess.DEVNULL, capture_output=True, env=session_env,
                       timeout=1800)
    Clean(say).write(p.stdout[:4 * MAX_HEADER])
    if p.returncode != 0:
        say.write(_printable(p.stderr.decode("utf-8", "replace")[-400:]) + "\n")
    say.flush()
    return p.returncode


def _incus_env():
    return {"PATH": vmhelper.PATH, "LANG": "C.UTF-8", "HOME": vmhelper.STATE,
            "INCUS_CONF": os.path.join(vmhelper.STATE, "incus")}


# Tony's sitting, 19 Dec: in tmux copy mode (scrolled back) the keys go to
# tmux, not to the card. The cue is what copy mode shows: tmux's position
# marker "[n/m]" on the pane's top line (window-copy.c), not derm's "N s left",
# which is printed once a card and never ticks (approve.rs prompt()). A q
# typed outside copy mode would turn "y" into "qy", a no (approve.rs is_yes).
COPY_MODE = ("if what you type does not show on the line (tmux copy mode: a [n/m] marker at the top right), "
             "press q first, then answer")

def root_approver(cfg, incus=vmhelper.INCUS, marker=MARKER, euid=None, tty=None, say=None, inp=None, poll=3,
                  wait_s=1800, signals=True):
    """derm's own terminal approver (`derm watch --approve`), as the suite's
    person, inside the VM; only while an auto-tony run holds the VM, so it
    never answers a worker run, and it stops when that run ends.

    Tony's terminal is never handed to the guest (the review's M1): derm gets
    its terminal from script(1) inside the VM (util-linux v2.41:
    lib/pty-session.c:291-293 setsid and TIOCSCTTY on the slave; :745-749 EOF
    on a pipe stdin goes to the child as EOF; script.1.adoc:72-77, -E never
    keeps the slave's ECHO off). incus exec runs with -T (no pseudo-terminal),
    each line Tony types goes in as printable text, and everything that comes
    back passes through Clean. Tony's own terminal echoes what he types."""
    say = say or sys.stdout
    inp = inp if inp is not None else sys.stdin
    euid = os.geteuid() if euid is None else euid
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if tty is None else tty
    env = _incus_env()

    def p(s):
        say.write(s + "\n")
        say.flush()
    if euid != 0 or not tty:
        p("the approver is Tony's, as root at his own terminal: sudo auto-tony approver")
        return 2
    m = _marker_live(marker)
    if m is None:
        p("no auto-tony run holds the VM: the approver answers only a run you started (sudo auto-tony run ...)")
        return 1
    vm = vmhelper.vm_name(cfg)

    def vm_run(*argv):
        return subprocess.run([incus, "exec", "-T", vm, "--", *argv], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=60, env=env)
    end = time.monotonic() + wait_s
    said = False
    while vm_run("/usr/bin/test", "-e", TOKEN).returncode != 0:
        if _marker_live(marker) is None:
            p("the auto-tony run ended")
            return 1
        if time.monotonic() > end:
            p("the test daemon in the VM did not start within %d minutes" % (wait_s // 60))
            return 1
        if not said:
            p("waiting for the test daemon in the VM (the build takes a few minutes)")
            said = True
        time.sleep(poll)
    uid = vm_run("/usr/bin/id", "-u", PERSON).stdout.decode("ascii", "replace").strip()
    if not uid.isdigit():
        p("the suite's person %s has no uid in the VM" % PERSON)
        return 1
    p("derm's approver for %s: answer each card here and press Enter (y allows one call; anything else denies). "
      "Do not type a password here; %s." % (_printable(m.get("id")), COPY_MODE))
    argv = [incus, "exec", "-T", vm, "--", "/usr/sbin/runuser", "-u", PERSON, "--", "/usr/bin/env",
            "HOME=/home/" + PERSON, "XDG_RUNTIME_DIR=/run/user/" + uid, "PATH=/usr/local/bin:/usr/bin:/bin",
            "SHELL=/bin/sh", "/usr/bin/script", "-q", "-f", "-e", "-E", "never", "-c",
            "/usr/local/bin/derm watch --approve", "/dev/null"]
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                            start_new_session=True)
    ended = threading.Event()

    def feed():
        try:
            for line in inp:
                text = "".join(c for c in str(line)[:256] if c.isprintable()) + "\n"
                proc.stdin.write(text.encode())
                proc.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def watch_run():
        while proc.poll() is None:
            if _marker_live(marker) is None:
                ended.set()
                vmhelper._kill_group(proc)
                return
            time.sleep(max(poll, 0.2))
    threading.Thread(target=feed, daemon=True).start()
    threading.Thread(target=watch_run, daemon=True).start()
    clean = Clean(say)
    try:
        with _Signals(signals):
            while True:
                b = proc.stdout.read1(4096)
                if not b:
                    break
                clean.write(b)
    except KeyboardInterrupt:
        p("")
        p("approver stopped")
    finally:
        if proc.poll() is None:
            vmhelper._kill_group(proc)
        proc.wait()
        proc.stdout.close()
    if ended.is_set():
        p("")
        p("the auto-tony run ended; the approver stopped")
        return 1
    return 0


# ---- the command -------------------------------------------------------------------

USAGE = """usage: sudo auto-tony                          the tony steps that wait, with a run line each
       sudo auto-tony run [--from <id>] <step>...
       sudo auto-tony approver                 derm's approver in the VM (a second terminal, for r07)
       auto-tony waiting --repo <clone> [--json]"""


def _waiting_cli(argv):
    if len(argv) < 2 or argv[0] != "--repo":
        print(USAGE, file=sys.stderr)
        return 2
    entries = waiting(load_results(argv[1]))
    if "--json" in argv[2:]:
        print(json.dumps(entries, indent=1, sort_keys=True))
    else:
        for e in entries:
            print("%s %s %s %s" % (e["step"], e["id"], e["branch"], str(e["commit"])[:12]))
        print(alert_line([e["step"] for e in entries]) or "no tony steps wait")
    return 0


def main(argv):
    if argv[:1] == ["_session"]:
        # derm-auto's half, started by root_run through runuser. As root only
        # in the tests (root opens no file derm-auto can write, case 37).
        if os.geteuid() == 0 and not os.environ.get("DERM_AUTO_CONFIG"):
            print("auto-tony _session runs as derm-auto, started by sudo auto-tony", file=sys.stderr)
            return 2
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        return session(load_cfg(), argv[1:], sys.stdin.buffer, sys.stdout.buffer, sys.stderr)
    if argv[:1] == ["waiting"]:
        return _waiting_cli(argv[1:])
    if argv[:1] in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if os.geteuid() != 0:
        print(USAGE, file=sys.stderr)
        return 2
    cfg = root_cfg()
    if not argv or argv == ["list"]:
        return root_list(cfg)
    if argv[0] == "run":
        return root_run(cfg, argv)
    if argv == ["approver"]:
        return root_approver(cfg)
    print(USAGE, file=sys.stderr)
    return 2
