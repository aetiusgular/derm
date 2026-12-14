"""auto-mac (goal G2a, acceptance 1 (a); research note auto_G2a_P1b_rig.md):
the rig's half of the Mac runner. Takes one request from derm-vm-results'
`queue/mac/`, runs each named step on Tony's Mac as
`ssh -4 -T derm-runner@<mac 100.x> <step>` with the host key pinned by root,
and writes `results/m-<time>/`. Run by derm-auto-mac.service under its timer,
with the worker's hardening; the results repository through common's
results_lock, sync (and its wall), commit_push and scrub_tree, as the worker.

Root's pins, written by Tony's rig block (scripts/auto/mac/rig-block.sh) and
read-only to derm-auto under the unit's ProtectSystem=strict. They are
always here, where the unit's ConditionPathExists looks (review round 17);
config key mac_key moves the runner key:
  /etc/derm-auto/mac/known_hosts   one line: <mac 100.x> ssh-ed25519 <key>
  /etc/derm-auto/mac/mac.json      {"addr": ..., "user": "derm-runner", "allowUndo": false}
"""

import contextlib
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

from .common import LinkError, commit_push, ensure_results, iso, journal, known_secrets, load_cfg, now, results_lock, sync
from .scrub import scrub_text, scrub_tree

ROOT = "/var/lib/derm-auto"
KEY = ROOT + "/.ssh/mac-runner"
PINS = "/etc/derm-auto/mac"
QUEUE = "queue/mac"
# mac-run's own name pattern (mac-run, review L-2); \Z so a trailing newline
# never passes (the auto-tony review's L4).
STEP = re.compile(r"^[a-z][a-z0-9-]{0,31}\Z")
# [0-9], not \d, which takes any Unicode digit (review RG-6).
MAC_ID = re.compile(r"^m-[0-9]{8}-[0-9]{4}(-[0-9])?\Z")
B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}\Z")
MAX_STEPS = 10
LOG_MAX = 200000  # as the VM worker keeps a step's log (worker.py write_results)
TRIES = 3
STEP_LIMIT = 900
# Review RG-8: how long a request taken by one auto-mac stays its own since
# its mark was last renewed: after each step (round 15, nit 1), right after
# the write lock is taken and before the commit (RG-9). The longest gap is a
# step or the results lock's longest wait (common.results_lock, 1800 s), with
# 600 s more; past it a mark is taken as left by a run that died.
LOCK_WAIT = 1800
INFLIGHT_MAX = STEP_LIMIT + LOCK_WAIT + 600
BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
# Review RG-1: what an unreachable Mac's log says in place of ssh's own words,
# which name the Mac's address ("ssh: connect to host <addr> port 22: ...").
UNREACHABLE = "ssh could not reach the Mac runner (exit 255); ssh's own words are not kept, as they name the Mac.\n"
# CSI and OSC sequences, then any other C0 control but tab and newline, and
# C1 (as auto-tony's Clean drops them; scripts/auto/README.md).
ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class ConfError(Exception):
    pass


# LinkError is common's: sync's wall and these checks raise the same one.


def tailnet_v4(a):
    """One written-out IPv4 in 100.64.0.0/10, no leading zeros."""
    if not isinstance(a, str) or not re.fullmatch(r"(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}", a):
        return False
    o = [int(x) for x in a.split(".")]
    return o[0] == 100 and 64 <= o[1] <= 127 and all(x <= 255 for x in o)


def _read_grant(path):
    """mac.json's bytes and its grant: the sha256 of those bytes and the
    file's mtime, from one descriptor that follows no link. Not its ctime:
    a chmod or chown by root is no new grant (review round 23)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a plain file")
        data = f.read()
    return data, {"sha256": hashlib.sha256(data).hexdigest(), "mtime_ns": st.st_mtime_ns}


def load_conf(pins=PINS):
    """Root's pins: the Mac's address, the user, the undo flag, and exactly one
    ed25519 host key for that address (sshd.8 SSH_KNOWN_HOSTS FILE FORMAT).
    `grant` names this mac.json: an undo spends it (allowUndo, Tony 13 Dec)."""
    try:
        data, grant = _read_grant(Path(pins, "mac.json"))
        conf = json.loads(data.decode())
        lines = Path(pins, "known_hosts").read_text().splitlines()
    except (OSError, ValueError) as e:
        raise ConfError("the pins in %s cannot be read: %s" % (pins, e)) from None
    if not isinstance(conf, dict) or set(conf) != {"addr", "user", "allowUndo"}:
        raise ConfError("mac.json holds other keys than addr, user and allowUndo")
    if not tailnet_v4(conf["addr"]):
        raise ConfError("mac.json's addr is not one tailnet IPv4 address")
    if conf["user"] != "derm-runner":
        raise ConfError("mac.json's user is not derm-runner")
    if not isinstance(conf["allowUndo"], bool):
        raise ConfError("mac.json's allowUndo is not true or false")
    if len(lines) != 1:
        raise ConfError("known_hosts holds %d lines, not one" % len(lines))
    f = lines[0].split()
    if len(f) != 3 or f[0] != conf["addr"] or f[1] != "ssh-ed25519" or not B64.match(f[2]):
        raise ConfError("known_hosts is not one ssh-ed25519 key for the Mac's address")
    return dict(conf, grant=grant)


def validate(req, conf):
    """A Mac request's faults; none means it may run."""
    if not isinstance(req, dict):
        return ["not an object"]
    errs = []
    if set(req) - {"id", "steps"}:
        errs.append("only id and steps may be given: %s" % ",".join(sorted(set(req) - {"id", "steps"}))[:200])
    if not isinstance(req.get("id"), str) or not MAC_ID.match(req["id"]):
        errs.append("id")
    steps = req.get("steps")
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        errs.append("steps: a list of 1 to %d names" % MAX_STEPS)
    elif not all(isinstance(s, str) and STEP.match(s) for s in steps):
        errs.append("steps: each name as mac-run takes it, ^[a-z][a-z0-9-]{0,31}$")
    elif len(set(steps)) != len(steps):
        errs.append("steps: a name twice")
    elif "undo" in steps and conf.get("allowUndo") is not True:
        errs.append("undo: the runner's undo runs from the queue only while root's mac.json sets allowUndo")
    return errs


def ssh_argv(conf, step, key=KEY, pins=PINS):
    """OpenSSH 10.2p1's options (research note 2.3): no config file, IPv4,
    no pty, the runner key alone, the pinned host key alone."""
    return ["/usr/bin/ssh", "-F", "none", "-4", "-T", "-i", key,
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=%s/known_hosts" % pins,
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
            "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no", "-o", "ConnectTimeout=20",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
            "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "PermitLocalCommand=no",
            "-o", "LogLevel=ERROR",
            "%s@%s" % (conf["user"], conf["addr"]), step]


def verdict(rc, out):
    """mac-run's codes: 64 refused, 75 below the floor, else the step's own
    after `mac-run: step <name> exit <rc>`. ssh's 255 with no mac-run line
    is the connection (ssh.1, EXIT STATUS)."""
    if not isinstance(rc, int):
        return "timeout"
    if rc == 0:
        return "pass"
    if rc == 64:
        return "refused"
    if rc == 75:
        return "floor"
    if rc == 255 and "mac-run: " not in out:
        return "unreachable"
    return "fail"


def clean(text, addr=None):
    """The log as text: escapes and controls dropped, a private key's whole
    block withheld (review RG-5), the Mac's address replaced by "<the Mac>"
    wherever it stands as a number of its own (review RG-1), the last
    LOG_MAX characters."""
    text = CONTROL.sub("", ESCAPES.sub("", text.replace("\r\n", "\n")))
    out, inside = [], False
    for x in text.split("\n"):
        if inside:
            inside = not END.search(x)
            continue
        if BEGIN.search(x):
            out.append("[withheld: a private key's block]")
            inside = not END.search(x[BEGIN.search(x).end():])
            continue
        out.append(x)
    text = "\n".join(out)
    if inside:
        text += "\n"
    if addr:
        text = re.sub(r"(?<![0-9.])%s(?![0-9])" % re.escape(addr), "<the Mac>", text)
    return text[-LOG_MAX:]


def run_ssh(argv, limit=STEP_LIMIT):
    """(exit or "a timeout", output); its own session, killed whole on a timeout."""
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         start_new_session=True)
    try:
        out = p.communicate(timeout=limit)[0]
        return p.returncode, out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        return "a timeout", (p.communicate()[0] or b"").decode("utf-8", "replace")


def _argv(conf, step):
    return ssh_argv(conf, step, key=conf.get("key", KEY), pins=conf.get("pins", PINS))


def run_steps(conf, steps, runner, after=None):
    """Each step in order; once the Mac is lost, the rest are not run.
    `after` is called after each step that ran."""
    runs, lost = [], False
    for s in steps:
        if lost:
            runs.append({"step": s, "result": "not run", "rc": None, "seconds": 0, "log": ""})
            continue
        t = time.monotonic()
        rc, out = runner(_argv(conf, s), STEP_LIMIT)
        v = verdict(rc, out)
        runs.append({"step": s, "result": v, "rc": rc if isinstance(rc, int) else None,
                     "seconds": round(time.monotonic() - t, 1),
                     "log": UNREACHABLE if v == "unreachable" else clean(out, conf["addr"])})
        lost = v == "unreachable"
        if after:
            after()
    return runs


# A kept request's queue file name: a bare *.json name, no folder (AM-4).
QUEUE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.json\Z")


def _save_kept(path, obj):
    """The kept result (review AM-3): written to a new file of its own, 0600,
    never through a link (O_EXCL, O_NOFOLLOW), synced, then put in place by
    rename, so a reader sees the old file or the whole new one."""
    path = Path(path)
    tmp = path.with_name(path.name + ".new")
    if os.path.lexists(tmp):
        os.unlink(tmp)  # a leftover, or a link: the name goes, never its target
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, (json.dumps(obj, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


# Tony, 13 Dec 2026 (confirmed 16:00): "allowUndo only when I set it in root's
# mac.json, and the run that uses it sets it back to false." derm-auto cannot
# write root's mac.json, so the grant is one-shot from its side: the first
# undo under it is recorded here as spent, keyed to mac.json's sha256 and
# mtime, and every later undo is refused until mac.json changes (and says
# true again). Only that request's own retries pass, and only until its steps
# have run: then the record is done, and its id is refused too, even queued
# again with its result deleted (review round 23, AU-1). Then Tony is told.
GRANT = ("sha256", "mtime_ns")
SPENT_KEYS = {"id", "at", *GRANT, "done"}
RESET = "sudo sed -i -E 's/(\"allowUndo\" *: *)true/\\1false/' /etc/derm-auto/mac/mac.json"


def _read_spent(path):
    """The spent record: None when there is none, else the record, or the
    string "bad" when it is a link, not a plain file of ours with mode 0600,
    or not the record's own form. A bad record refuses every undo."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        return "bad"
    try:
        with os.fdopen(fd) as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600:
                return "bad"
            rec = json.loads(f.read())
    except (OSError, ValueError):
        return "bad"
    return rec if isinstance(rec, dict) and set(rec) == SPENT_KEYS else "bad"


def _undo_refused(conf, spent_path, rid):
    """Why an undo under allowUndo may not run now, or None."""
    grant = conf.get("grant")
    if not isinstance(grant, dict):
        return "undo: mac.json's grant cannot be read; no undo runs"
    rec = _read_spent(spent_path)
    if rec == "bad":
        return "undo: the spent record %s is not a plain 0600 file of derm-auto's own form; no undo runs" % spent_path
    if rec and (rec["id"] != rid or rec["done"] is not False) and all(rec[k] == grant.get(k) for k in GRANT):
        return ("undo: this grant of allowUndo was used by %s; set allowUndo to false and then true in root's mac.json "
                "for another" % rec["id"])
    return None


def _spent_done(spent_path, rid):
    """The spent record of request `rid` marked done: its steps have run and
    its result is kept, so nothing runs it again (AU-1, AU-2)."""
    rec = _read_spent(spent_path)
    if isinstance(rec, dict) and rec["id"] == rid and rec["done"] is not True:
        _save_kept(spent_path, dict(rec, done=True))


def _read_outbox(path):
    """The alerts that wait: a list of {key, line, priority}; nothing when
    there is no outbox or it is a link or not its own form."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    try:
        with os.fdopen(fd) as f:
            box = json.loads(f.read())
    except (OSError, ValueError):
        return []
    return [e for e in box if isinstance(e, dict) and {"key", "line", "priority"} <= set(e)] if isinstance(box, list) else []


def _queue(path, alert):
    """An alert put in the outbox (0600, written whole: _save_kept), once per
    key, before what it is about can be lost (review round 25, AU-3)."""
    box = _read_outbox(path)
    if alert["key"] not in {e["key"] for e in box}:
        _save_kept(path, box + [alert])


def _flush(path, alert):
    """Sends what waits in the outbox. An alert leaves it once sent, or once
    the alerter says it was told already (None); one that cannot leave
    (False), or whose send raised (a bad ntfy-topic's SecretError, an
    HTTPException, an OSError: review round 26, AU-4), waits for the next
    run, and blocks nothing. Called only under the results lock (AU-5)."""
    box = _read_outbox(path)
    if alert is None or not box:
        return
    keep = []
    for entry in box:
        try:
            ok = alert(entry["key"], entry["line"], entry["priority"])
        except Exception as err:
            journal("auto-mac: could not send (%s), kept for the next run: %s" % (type(err).__name__, entry["line"]))
            keep.append(entry)
            continue
        if ok is False:
            journal("auto-mac: could not send, kept for the next run: %s" % entry["line"])
            keep.append(entry)
    _save_kept(path, keep)


def _undo_alert(kept):
    """The alert for an undo request whose result is written, or None."""
    if not any(r.get("step") == "undo" for r in kept.get("runs", [])):
        return None
    rid = kept["id"]
    undo = next(r for r in kept["runs"] if r.get("step") == "undo")
    if undo.get("result") in ("unreachable", "not run"):
        # Review round 24: fail-closed, the grant is spent all the same.
        line = "Mac undo %s never reached the Mac; the allowUndo grant is spent anyway. Set it back to false: %s" % (
            rid, RESET)
    elif undo.get("result") in ("refused", "floor"):
        # Review round 25: mac-run refused it (64) or its floor (75) before
        # the step ran, so the undo never ran; the grant is spent all the same.
        line = "Mac undo %s never ran (the Mac refused it); the allowUndo grant is spent anyway. Set it back to false: %s" % (
            rid, RESET)
    else:
        line = "Mac undo %s used the allowUndo grant. Set it back to false: %s" % (rid, RESET)
    return {"key": "mac-undo-spent:" + rid, "line": line, "priority": "high"}


def _own_request(repo, name, rid):
    """Whether queue/mac/<name> is a plain file holding request `rid` itself
    (review AM-4): only then does the kept result remove it."""
    if not isinstance(name, str) or not QUEUE_NAME.match(name):
        print("auto-mac: the kept result's queue name %r is not a bare .json name; no queue file removed" % name,
              file=sys.stderr)
        return False
    _no_links(repo, "queue", QUEUE, "%s/%s" % (QUEUE, name))
    qp = Path(repo) / QUEUE / name
    try:
        if not stat.S_ISREG(os.lstat(qp).st_mode):
            return False
        fd = os.open(qp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd) as f:
            req = json.loads(f.read())
    except (OSError, ValueError):
        return False
    return isinstance(req, dict) and req.get("id") == rid


def _write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n")
    os.replace(tmp, path)


def link_on_the_way(repo, rel):
    """The first part of `rel`, from the repository's root down, that is a
    symbolic link, by lstat; None when there is none (review RG-2). A part
    that is not there ends the walk: nothing below it is there either."""
    p = Path(repo)
    for part in Path(rel).parts:
        p = p / part
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            return None
        except NotADirectoryError:
            # Review RG-7: a plain file where a folder belongs, as
            # core.symlinks=false checks a committed link out.
            return "%s (not a folder)" % p.parent
        if stat.S_ISLNK(st.st_mode):
            return str(p)
    return None


def _folders(repo, *rels):
    """Each of `rels` that is there must be a folder, not a link or a plain
    file (review RG-7)."""
    for rel in rels:
        p = Path(repo) / rel
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            raise LinkError("%s (not a folder)" % p)


def _no_links(repo, *rels):
    for rel in rels:
        bad = link_on_the_way(repo, rel)
        if bad:
            raise LinkError(bad)


def write_result(repo, rid, status, at, runs=(), why=None, secrets=None):
    """results/<id>/, made new: never into a folder that is there already
    (review RG-4), never through a link (RG-2)."""
    _no_links(repo, "results")
    _folders(repo, "results")
    (Path(repo) / "results").mkdir(exist_ok=True)
    rd = Path(repo) / "results" / rid
    os.mkdir(rd)
    result = {"id": rid, "kind": "mac", "status": status, "at": at}
    if why is not None:
        result["why"] = why
    if runs:
        result["steps"] = {r["step"]: {"result": r["result"], "rc": r["rc"], "seconds": r["seconds"]} for r in runs}
        for r in runs:
            if r["result"] != "not run":
                (rd / "steps").mkdir(exist_ok=True)
                (rd / "steps" / (r["step"] + ".log")).write_text(r["log"])
    _write_json(rd / "result.json", result)
    if secrets is not None:
        # The worker's own scrub, with every secret this loop holds.
        scrub_tree(rd, secrets)
    return result


def take(repo):
    """The first request in queue/mac/ by name: (path, request) or None.
    Refuses a link at queue, queue/mac or the request file (review RG-2)."""
    _no_links(repo, "queue", QUEUE)
    _folders(repo, "queue", QUEUE)
    q = Path(repo) / QUEUE
    if not q.is_dir():
        return None
    names = sorted(n for n in os.listdir(q) if n.endswith(".json"))
    if not names:
        return None
    qp = q / names[0]
    _no_links(repo, "%s/%s" % (QUEUE, names[0]))
    try:
        fd = os.open(qp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd) as f:
            req = json.loads(f.read())
    except (OSError, ValueError):
        req = None
    return qp, req


@contextlib.contextmanager
def _nolock(phase):
    yield


def _mark(mark, rid):
    _write_json(mark, {"id": rid, "since": time.time()})


def handle(repo, conf, runner, tries_path, at, locked=_nolock, alert=None):
    """One request: ("done" | "held" | "unreachable" | "refused" | "busy", id),
    or None. `locked(phase)` holds the results lock for "take" (read the
    queue, refuse), "write" (write the result) and "clear"; never while a step
    runs (review RG-3).

    Review AM-1: once the steps have run, their result is kept outside the
    repository (mac-pending.json) before the write hold. If anything fails
    from there to the commit, the next run commits that kept result and runs
    no Mac step again."""
    mark = Path(tries_path).with_name("mac-inflight.json")
    pending = Path(tries_path).with_name("mac-pending.json")
    spent = Path(tries_path).with_name("mac-undo-spent.json")
    outbox = Path(tries_path).with_name("mac-outbox.json")
    with locked("take"):
        try:
            busy = json.loads(mark.read_text())
        except (OSError, ValueError):
            busy = None
        try:
            fresh = isinstance(busy, dict) and time.time() - float(busy.get("since", 0)) < INFLIGHT_MAX
        except (TypeError, ValueError):
            fresh = False  # round 15, nit 2: a malformed mark is stale
        if fresh:
            return "busy", busy.get("id")
        # What an earlier run could not send, or died sending: under the lock,
        # by the run that may own the Mac runner (AU-5).
        _flush(outbox, alert)
        try:
            kept = json.loads(pending.read_text())
        except (OSError, ValueError):
            kept = None
        if isinstance(kept, dict) and isinstance(kept.get("id"), str) and MAC_ID.match(kept["id"]):
            _mark(mark, kept["id"])
            _spent_done(spent, kept["id"])
        else:
            kept = None
            try:
                got = take(repo)
            except LinkError as e:
                print("auto-mac: a link in the results repository: %s; nothing touched" % e, file=sys.stderr)
                return "refused", None
            if got is None:
                return None
            qp, req = got
            rid = req.get("id") if isinstance(req, dict) and isinstance(req.get("id"), str) \
                and MAC_ID.match(req["id"]) else None
            errs = validate(req, conf)
            undo = not errs and "undo" in req["steps"]
            if undo:
                why = _undo_refused(conf, spent, rid)
                if why:
                    errs.append(why)
            if rid:
                try:
                    _no_links(repo, "results", "results/" + rid)
                    _folders(repo, "results")
                except LinkError as e:
                    print("auto-mac: a link in the results repository: %s; nothing touched" % e, file=sys.stderr)
                    return "refused", rid
                if os.path.lexists(Path(repo) / "results" / rid):
                    qp.unlink()
                    return "refused", rid
            if errs:
                qp.unlink()
                if rid:
                    # Round 16 nit: scrubbed as any other result.
                    write_result(repo, rid, "refused", at, why=errs, secrets=conf.get("secrets"))
                return "refused", rid
            if undo:
                # Spent before any step runs: a run that dies cannot leave
                # the grant to be used again. Its own retries keep it.
                _save_kept(spent, {"id": rid, "at": at, "done": False, **{k: conf["grant"][k] for k in GRANT}})
            # Review RG-8: this request is this run's until its result is written.
            _mark(mark, rid)
    try:
        if kept is None:
            kept = _run(conf, runner, tries_path, at, qp, req, rid, mark)
            if kept is None:
                return "held", rid
            # The kept result first, then the done mark (AU-2): a run that dies
            # between them leaves the kept result, whose path marks it done.
            _save_kept(pending, kept)
            if "undo" in req["steps"]:
                _spent_done(spent, rid)
        said = _undo_alert(kept) if alert is not None else None
        return _write(repo, conf, locked, kept, mark, pending,
                      on_written=(lambda: _queue(outbox, said)) if said else None)
    finally:
        with locked("clear"):
            mark.unlink(missing_ok=True)
            # The undo alert this run queued (AU-3), still under the lock, so no
            # other run's flush rewrites the outbox meanwhile (AU-5); after the
            # mark, so a run that dies sending leaves no stale mark behind.
            _flush(outbox, alert)


def _run(conf, runner, tries_path, at, qp, req, rid, mark):
    """The steps, outside any lock: what is to be written, or None when an
    unreachable Mac holds the request for another try."""
    runs = run_steps(conf, req["steps"], runner, after=lambda: _mark(mark, rid))
    tries = json.loads(Path(tries_path).read_text()) if Path(tries_path).exists() else {}
    if runs[0]["result"] == "unreachable":
        tries[rid] = tries.get(rid, 0) + 1
        if tries[rid] < TRIES:
            _write_json(Path(tries_path), tries)
            return None
        status = "unreachable"
    else:
        status = "done"
    tries.pop(rid, None)
    _write_json(Path(tries_path), tries)
    # Review AM-3: scrubbed with every secret this loop holds before it is
    # saved anywhere, as write_result scrubs the result's tree.
    secrets = conf.get("secrets") or []
    for r in runs:
        r["log"] = scrub_text(r["log"], secrets)[0]
    return {"id": rid, "status": status, "at": at, "queue": qp.name, "runs": runs}


def _write(repo, conf, locked, kept, mark, pending, on_written=None):
    """The write hold: the kept result into results/<id>, the request out of
    the queue; the kept file goes only once the hold (and its commit and push)
    has ended without an error (review AM-1). `on_written` runs after the
    hold and before the kept file goes (AU-3)."""
    rid = kept["id"]
    name = kept.get("queue")
    with locked("write"):
        _mark(mark, rid)  # review RG-9: renewed once the lock is ours
        # A link raises LinkError, and the kept result waits for the next run.
        _no_links(repo, "queue", QUEUE, "results", "results/" + rid)
        _folders(repo, "queue", QUEUE, "results")
        if not os.path.lexists(Path(repo) / "results" / rid):
            write_result(repo, rid, kept["status"], kept["at"], kept["runs"], secrets=conf.get("secrets"))
        # Review AM-4: only the request's own file, by its own id.
        if _own_request(repo, name, rid):
            (Path(repo) / QUEUE / name).unlink()
        _mark(mark, rid)  # review RG-9: and again before the commit and push
    if on_written:
        on_written()
    pending.unlink(missing_ok=True)
    return kept["status"], rid


def run(cfg, runner=run_ssh):
    """One request, with the results lock held only to take it and to write
    it (review RG-3); each hold syncs first, so sync's wall stands before any
    file of the clone is read (W-1, A-1), and pushes after."""
    root = Path(cfg["root"])
    repo = Path(cfg["results"])
    pins = PINS  # always where the unit's conditions look (review round 17)
    conf = dict(load_conf(pins), key=cfg.get("mac_key", str(root / ".ssh" / "mac-runner")), pins=pins,
                secrets=known_secrets(cfg))
    at = iso(now())

    @contextlib.contextmanager
    def locked(phase):
        with results_lock(cfg):
            if phase != "clear":
                ensure_results(cfg)
                sync(repo, cfg)
            yield
            if phase != "clear":
                commit_push(repo, cfg, "mac: %s, %s" % (phase, at))

    try:
        from .alert import send
        return handle(repo, conf, runner, root / "mac-tries.json", at, locked=locked,
                      alert=lambda key, line, priority: send(key, line, priority))
    except LinkError as e:
        journal("auto-mac: %s; nothing run" % e)
        return None


def main(argv):
    cfg = load_cfg()
    try:
        what = run(cfg)
    except ConfError as e:
        print("auto-mac: %s; nothing run" % e, file=sys.stderr)
        return 2
    if what is not None:
        journal("auto-mac: %s %s" % (what[0], what[1] or "(no good id)"))
    return 0
