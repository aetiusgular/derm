"""auto-worker (plan 3.4): takes one request from the results repository's
queue, checks that its commit is on a branch of aetiusgular/derm (never a
pull request ref, R8), restores the VM's clean snapshot, pushes the build and
the suite in, runs the suite as root inside the VM, pulls the output, scrubs
it, triages each failed step, and pushes the results. Code of the commit
under test never runs on the host: the host only runs `git archive` on it.

A usage limit in a step holds the request unchanged (3.10); a run cut off is
redone from its start. A step's exit code 77 is a `tony` step not run, 78 a
feature not in the build, 79 a Qwen step that found llama-swap down: none is a
failure or goes to triage; 79's steps wait in queue/held/ as a new request
until llama-swap answers (tests/vm/README.md; 3.8 row 7)."""

import fcntl
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path, PurePosixPath

from . import labels, limits, ramgate, state, triage, vmhelper
from .budget import Budget
from .common import (bin_path, commit_push, ensure_results, git, iso, journal, known_secrets, load_cfg,  # noqa: F401
                     now, read_json, results_lock, run, sync, write_json)
from .common import LinkError, PushError, wall  # noqa: F401 - LinkError is worker's too
from .scrub import scrub_tree

# \Z, not $: $ also matches before a trailing newline, so "main\n" passed
# (the auto-tony review's L4).
# [0-9], not \d, which takes any Unicode digit (the Mac runner review's RG-6).
ID = re.compile(r"^r-[0-9]{8}-[0-9]{4}(-[rq][0-9]){0,3}\Z")
SHA = re.compile(r"^[0-9a-f]{40}\Z")
BRANCH = re.compile(r"^(?!-)(?!.*\.\.)(?!refs/)(?!pull/)[A-Za-z0-9][A-Za-z0-9._/-]{0,100}\Z")
STEP = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}\Z")
HARNESS = {"claude-code", "codex", "pi", "none", "qwen"}
CODES = {0: "pass", 77: "tony", 78: "needs", 79: "waiting"}


def suite_order(text):
    """The step ids of tests/vm/steps/ORDER, in order; comments, blanks and
    anything that is not a step id are skipped."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and STEP.match(line):
            out.append(line)
    return out


def qwen_up(cfg):
    """llama-swap as the VM reaches it: the bridge address, not the host's
    loopback (the review's finding 9)."""
    url = cfg["vm_llama_url"]
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/running", timeout=5) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001 - down is down, whatever the reason
        return False


def release_qwen(cfg):
    """Moves held requests that wait only on Qwen back to the queue when
    llama-swap answers; returns their ids. Requests also held by a usage
    limit stay held (limits.release skips them)."""
    repo = Path(cfg["results"])
    # Review W-1: main calls this before any sync this run, on the clone the
    # last run left.
    wall(repo)
    if not any("qwen" in (read_json(p, {}) or {}).get("harnesses", []) for p in (repo / "queue" / "held").glob("*.json")):
        return []
    if not qwen_up(cfg):
        return []
    from .health import gpu_watchdog
    if not gpu_watchdog(cfg)[0]:
        return []  # 3.8 row 10: Qwen waits while the GPU watchdog warns
    store = limits.Store(Path(cfg["root"]) / "limits.json")
    back = limits.release(repo, "qwen", still_open=store.kinds())
    if back:
        commit_push(repo, cfg, "worker: llama-swap is up, released %s" % ",".join(back))
    return back


TONY_ID = re.compile(r"^t-[0-9]{8}-[0-9]{4}(-[0-9])?\Z")


def validate(r, tony=False):
    """A queue request, or with `tony` auto-tony's own request (tony.py).
    A queue request may never carry `tony`: the results repository is written
    by cloud sessions, and only Tony's own command on the rig runs a `tony`
    step (tests/vm/README.md; C2 (a))."""
    errs = []
    if not isinstance(r, dict):
        return ["not an object"]
    if not isinstance(r.get("id"), str) or not (TONY_ID if tony else ID).match(r["id"]):
        errs.append("id")
    if tony and r.get("tony") is not True:
        errs.append("tony")
    if not tony and "tony" in r:
        errs.append("tony: only auto-tony, Tony's own command on the rig, runs tony steps")
    for k in ("commit", "suiteRef"):
        if not isinstance(r.get(k), str) or not SHA.match(r[k]):
            errs.append(k)
    for k in ("branch", "suiteBranch"):
        if not isinstance(r.get(k), str) or not BRANCH.match(r[k]):
            errs.append(k)
    steps = r.get("steps")
    if steps != "all" and (not isinstance(steps, list) or not steps
                           or not all(isinstance(s, str) and STEP.match(s) for s in steps)):
        errs.append("steps")
    hs = r.get("harnesses", [])
    if not isinstance(hs, list) or not all(h in HARNESS for h in hs):
        errs.append("harnesses")
    return errs


def _mirror(cfg):
    m = Path(cfg["root"]) / "mirror.git"
    if not m.exists():
        subprocess.run(["git", "init", "-q", "--bare", str(m)], check=True)
    return m


def ref_ok(cfg, branch, commit):
    """True only when `commit` is reachable from refs/heads/<branch> of the
    derm repository as the remote serves it now."""
    if not BRANCH.match(branch or "") or not SHA.match(commit or ""):
        return False
    m = _mirror(cfg)
    local = "refs/check/" + branch
    p = subprocess.run(["git", "fetch", "-q", "--no-tags", cfg["derm_url"], "+refs/heads/%s:%s" % (branch, local)],
                       cwd=m, capture_output=True, text=True, timeout=600)
    if p.returncode != 0:
        # No such branch is a refusal; a fetch that could not reach the
        # repository is a wait (the review's finding 14).
        q = subprocess.run(["git", "ls-remote", "--heads", cfg["derm_url"], "refs/heads/" + branch], cwd=m,
                           capture_output=True, text=True, timeout=120)
        if q.returncode == 0 and not q.stdout.strip():
            return False
        raise FetchError("fetch of %s failed: %s" % (branch, (p.stderr or q.stderr).strip()[:200]))
    p = subprocess.run(["git", "merge-base", "--is-ancestor", commit, local], cwd=m, capture_output=True)
    return p.returncode == 0


def _export(cfg, commit, dest, paths=()):
    m = _mirror(cfg)
    dest.mkdir(parents=True, exist_ok=True)
    arch = subprocess.run(["git", "archive", "--format=tar", commit, *paths], cwd=m, capture_output=True, check=True)
    tf = dest.parent / (dest.name + ".tar")
    tf.write_bytes(arch.stdout)
    with tarfile.open(tf) as t:
        t.extractall(dest, filter="data")
    tf.unlink()


class Lock:
    def __init__(self, cfg):
        self.f = open(Path(cfg["root"]) / "vm.lock", "a")

    def __enter__(self):
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False

    def __exit__(self, *a):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


VM_SOCKET = "/run/derm-auto-vm.sock"
MAX_OUT_TAR = 4 * 1024 ** 3
MAX_OUT_MEMBERS = 100_000
MAX_OUT_BYTES = 8 * 1024 ** 3


class HelperVm:
    """The test VM through the root helper `auto-vm` (vmhelper.py), over its
    socket: derm-auto is not in incus-admin (Tony's call of 3 Dec 13:39). The
    build and the suite go in as one tar, made here as derm-auto without
    following a link; the VM's output comes back as a tar, extracted here with
    no links and tarfile's data filter."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.path = cfg.get("vm_socket", VM_SOCKET)
        self.pending = {}

    def _helper(self, *args, timeout=None, stdin=None, stdout=None):
        if timeout is None:
            # The helper's own worst case, and a minute for the socket.
            timeout = vmhelper.budget(args[0]) + 60
        out = stdout if stdout is not None else io.BytesIO()
        err = vmhelper.Capped(io.BytesIO(), 256 * 1024)
        deadline = time.monotonic() + timeout
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(self.path)
            try:
                s.sendall(json.dumps({"argv": list(args)}).encode() + b"\n")
            except BrokenPipeError:
                # The helper refused before reading (a wrong peer): its
                # frames still wait to be read.
                stdin = None

            def send():
                # In a thread: the helper's log frames are read while the
                # tar goes in, so neither side waits on a full buffer.
                try:
                    while stdin is not None:
                        b = stdin.read(1 << 20)
                        if not b:
                            break
                        s.sendall(b)
                    s.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            th = threading.Thread(target=send, daemon=True)
            th.start()
            rc = vmhelper.read_frames(s, vmhelper.Capped(out, MAX_OUT_TAR), err, deadline)
            th.join(timeout=30)
        if rc != 0:
            text = err.sink.getvalue().decode("utf-8", "replace").strip()[-300:]
            raise RuntimeError("auto-vm %s exited %d: %s" % (args[0], rc, text))
        return out

    def status(self):
        return self._helper("status").getvalue().decode("utf-8", "replace").strip()

    def restore(self, snap):
        self._helper("restore", snap)

    def start(self, signin=True):
        self._helper("start", *([] if signin else ["--no-signin"]))

    def stop(self):
        try:
            self._helper("stop")
        except (RuntimeError, OSError) as e:
            journal("stop: %s" % e)

    def push_tree(self, src, dest):
        """Recorded; sent with run_suite. dest is /root/derm-src or
        /root/derm-suite, the two names the helper extracts."""
        self.pending[dest] = Path(src)

    def _tar(self, trees):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t:
            for dest, src in trees.items():
                name = PurePosixPath(dest).name
                if name not in ("derm-src", "derm-suite"):
                    raise ValueError("push to %s: only /root/derm-src and /root/derm-suite" % dest)
                t.add(str(src), arcname=name)  # tarfile stores links as links (dereference=False)
        return b.getvalue()

    def run_suite(self, steps, out_dir, timeout):
        data = self._tar(self.pending)
        self.pending = {}
        with tempfile.TemporaryDirectory() as d:
            tout = Path(d) / "out.tar"
            with open(tout, "wb") as fo:
                # Never more than the helper allows (vmhelper.MAX_TIMEOUT); the
                # client's deadline is the helper's own worst case.
                timeout = max(60, min(int(timeout), vmhelper.MAX_TIMEOUT))
                self._helper("run-suite", *steps, "--timeout", str(timeout),
                             timeout=vmhelper.budget("run-suite", timeout) + 60, stdin=io.BytesIO(data), stdout=fo)
            extract_output(tout, out_dir)

    def exec_probe(self, kind):
        try:
            out = self._helper("probe", kind)
            return 0, out.getvalue().decode("utf-8", "replace")
        except RuntimeError as e:
            return 1, str(e)


MAX_EXT_HEADER = 1 << 20


LONG_TYPES = (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)


def _check_headers(tar_path):
    """Walk the tar's headers as tarfile will, without reading any data. The
    VM writes GNU format (vmhelper.run_suite), so a pax header of any kind
    (x, g, Solaris X) and a sparse member are refused: nothing can then move
    a size or carry a sparse map. A GNU long name or link is at most
    MAX_EXT_HEADER, and at most two in a row. Data is skipped by tarfile's own
    rule: only for regular files and unknown types (CPython Lib/tarfile.py,
    TarInfo._proc_builtin), so no entry can hide a header in its size (the
    re-review's finding 1 and the third review's finding 1)."""
    refused = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_SPARSE)
    with open(tar_path, "rb") as f:
        run = 0
        while True:
            h = f.read(512)
            if len(h) < 512 or h == bytes(512):
                return
            try:
                size = tarfile.nti(h[124:136])
            except tarfile.TarError:
                raise RuntimeError("the VM's output tar has a bad header") from None
            kind = h[156:157]
            if kind in refused:
                raise RuntimeError("the VM's output has a pax or sparse header (type %r)" % kind)
            if size < 0:
                raise RuntimeError("the VM's output tar has a bad header")
            if kind in LONG_TYPES:
                run += 1
                if size > MAX_EXT_HEADER or run > 2:
                    raise RuntimeError("the VM's output has a long name over %d bytes or in a chain" % MAX_EXT_HEADER)
                f.seek((size + 511) // 512 * 512, 1)
                continue
            run = 0
            if kind in tarfile.REGULAR_TYPES or kind not in tarfile.SUPPORTED_TYPES:
                f.seek((size + 511) // 512 * 512, 1)


def extract_output(tar_path, out_dir):
    """The VM's output tar, which the guest wrote: uncompressed only, no
    links, no sparse files, no extended header over 1 MiB, tarfile's data
    filter, and at most MAX_OUT_MEMBERS members and MAX_OUT_BYTES in all (the
    helper review's finding 10 and the re-review's finding 1)."""
    _check_headers(tar_path)

    def members(t):
        n = total = 0
        for m in t:
            n += 1
            total += m.size
            if m.issparse():
                raise RuntimeError("the VM's output has a sparse file: %r" % m.name[:80])
            if n > MAX_OUT_MEMBERS or total > MAX_OUT_BYTES:
                raise RuntimeError("the VM's output is over %d files or %d bytes" % (MAX_OUT_MEMBERS, MAX_OUT_BYTES))
            yield m
    try:
        with tarfile.open(tar_path, "r:") as t:
            t.extractall(out_dir, members=members(t), filter=_no_links)
    except tarfile.TarError as e:
        raise RuntimeError("the VM's output tar: %s" % e) from None


def _no_links(member, path):
    """tarfile's data filter, and no link of any kind from the VM."""
    if member.issym() or member.islnk():
        return None
    return tarfile.data_filter(member, path)


IncusVm = HelperVm  # the name the rest of this file and the CLIs use


def keep_traces(cfg, rid, out):
    """auto-traces (3.7 row 19): Pi-on-Qwen traces the suite wrote, already
    scrubbed, kept on the rig for Tony's own fine-tuning; never pushed (R35:
    only Pi on Qwen; Claude Code transcripts never)."""
    src = Path(out) / "pi-traces"
    if not src.is_dir():
        return
    dest = Path(cfg["root"]) / "traces" / now().strftime("%Y-%m-%d") / rid
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest, symlinks=False)
    shutil.rmtree(src)


def _link_on_the_way(repo, rel):
    """The first part of `rel`, from the repository's root down, that is a
    symbolic link (lstat), or None. A part that is not there ends the walk."""
    p = Path(repo)
    for part in PurePosixPath(rel).parts:
        p = p / part
        try:
            if p.lstat().st_mode & 0o170000 == 0o120000:
                return str(p)
        except FileNotFoundError:
            return None
        except NotADirectoryError:
            return "%s (not a folder)" % p.parent  # review W-2
    return None


def _refuse_non_folders(repo, *rels):
    """Review W-2: a plain file where a folder belongs (what core.symlinks=
    false makes of a committed link) is refused, not passed over."""
    for rel in rels:
        p = Path(repo) / rel
        if os.path.lexists(p) and not p.is_dir():
            raise LinkError("%s (not a folder)" % p)


def _refuse_links(repo, *rels):
    for rel in rels:
        bad = _link_on_the_way(repo, rel)
        if bad:
            raise LinkError(bad)


def _write_result(repo, rid, result):
    _refuse_links(repo, "results", "results/" + rid)
    _refuse_non_folders(repo, "results")
    d = Path(repo) / "results" / rid
    d.mkdir(parents=True, exist_ok=True)
    write_json(d / "result.json", result)


class FetchError(Exception):
    """aetiusgular/derm could not be reached: the request waits, it is not
    refused (the review's finding 14)."""


def _step_header(cfg, ref, step, key):
    """A step's own header line `# <key>: <value>`, read at the suite's
    commit; None when the step has none."""
    p = subprocess.run(["git", "show", "%s:tests/vm/steps/%s.sh" % (ref, step)], cwd=_mirror(cfg),
                       capture_output=True, text=True, errors="replace")
    for line in p.stdout.splitlines()[:12]:
        m = re.match(r"#\s*%s:\s*(.+)$" % re.escape(key), line)
        if m:
            return m.group(1).strip()
    return None


def _suite_harnesses(cfg, ref, steps):
    """The harnesses the steps' own headers name (`# harness: ...`), read at
    the suite's commit, so a request that lists none is still held by the
    right limits (the review's finding 6a)."""
    out = set()
    for st in steps:
        v = _step_header(cfg, ref, st, "harness") or ""
        out |= {h.strip() for h in v.split(",") if h.strip() in HARNESS}
        if (_step_header(cfg, ref, st, "qwen") or "no").lower() == "yes":
            out.add("qwen")  # a step that turns on Qwen (tests/vm/README.md)
    return out


def needs_signin(cfg, ref, steps):
    """Whether the VM gets the sign-in volume: not when every step's header
    says `# signin: no`. A step that does not say keeps it."""
    return any((_step_header(cfg, ref, st, "signin") or "yes").lower() != "no" for st in steps)


def _kernel_steps(cfg, ref, steps):
    """The steps that depend on the kernel: all but those whose header says
    `# kernel: no`."""
    return [st for st in steps if (_step_header(cfg, ref, st, "kernel") or "yes").lower() != "no"]


def _int(v):
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


TRIES = 3
TRIAGE_TIME = 1800  # Jev and Qwen questions per run; past it, signatures only
MACHINE_WAIT = 15 * 60


class MachineError(RuntimeError):
    """The VM itself would not restore or start: no request is at fault, so
    the queue waits, nothing is counted against a request, and Tony is told
    once (the second re-review's R3-4)."""


def _alert(key, line, priority="default", clear=False):
    from . import alert
    return alert.send(key, line, priority, clear)


def _ram_ok(cfg, what):
    """The RAM gate (ramgate.py): no VM start while it refuses. The request
    waits in the queue, nothing is counted, and Tony is told once; told again
    when it clears."""
    why = ramgate.refusal(cfg)
    held = Path(cfg["root"]) / "ram-gate.json"
    if why:
        journal("held %s: %s" % (what, why))
        write_json(held, {"why": why, "at": iso(now())})
        _alert("vm-ram", "derm test VM not started: %s" % why)
        return False
    if held.exists():
        _alert("vm-ram", "derm test VM: the RAM gate lets it start again", clear=True)
        held.unlink()
    return True


def _restore(vm, root):
    """`clean`, else `clean-prev` (3.8 row 8): told once when `clean` fails
    and once when it works again; both failing is the machine's error."""
    mark = root / "clean-failed.json"
    try:
        vm.restore("clean")
    except Exception as e:  # noqa: BLE001 - the machine's, not the request's
        journal("restore clean failed: %s; trying clean-prev" % e)
        vm.restore("clean-prev")  # its failure is the caller's MachineError
        if not mark.exists():
            write_json(mark, {"since": iso(now()), "why": str(e)[:300]})
            try:
                _alert("vm-clean", "derm test VM: snapshot clean would not restore; running on clean-prev")
            except Exception as ae:  # noqa: BLE001
                journal("alert failed: %s" % ae)
        return
    if mark.exists():
        mark.unlink()
        try:
            _alert("vm-clean", "derm test VM: snapshot clean restores again", clear=True)
        except Exception as ae:  # noqa: BLE001
            journal("alert failed: %s" % ae)


def _permanent(e):
    """An error the same request meets on every try: a commit whose archive
    the tar filter refuses, or a request that cannot be read."""
    return isinstance(e, (tarfile.FilterError, tarfile.ReadError, ValueError, KeyError, TypeError))


def run_once(cfg, vm=None, jev_mode=None):
    """Takes at most one request. Returns its id, or None. An error of the
    machine (Incus, the VM, a lock) leaves the request queued for another
    try; on its third, or on an error that repeats on every try, it is
    parked with an `error` result and Tony told (the reviews' 11 and RR-1). A
    push that fails keeps its commit for the next sync (RR-2)."""
    try:
        with results_lock(cfg):
            got = _take(cfg, jev_mode)
    except LinkError as e:
        # Nothing is read, deleted or written through it; the queue waits
        # until the link is gone from derm-vm-results.
        journal("a link in the results repository: %s; the queue waits" % e)
        try:
            _alert("results-link", "derm: a symbolic link in derm-vm-results (%s); the worker waits until it is removed"
                   % Path(str(e)).name[:60], priority="high")
        except Exception as ae:  # noqa: BLE001
            journal("alert failed: %s" % ae)
        return None
    if got is None or isinstance(got, str):
        return got
    req, qp, orig = got
    rid = req["id"]
    root = Path(cfg["root"])
    # The try is counted before the run, so a run that is killed (out of
    # memory, its unit's timeout) still counts; one more than TRIES means
    # every run was killed: parked without another (the third review's
    # finding 2).
    tries = read_json(root / "tries.json", {}) or {}
    n = int(tries.get(rid, 0)) + 1
    tries[rid] = n
    write_json(root / "tries.json", tries)
    if n > TRIES:
        return _park(cfg, root, rid, qp, "every run was killed (%d tries)" % (n - 1), n - 1)
    try:
        out = _run(cfg, vm, req, qp, orig)
        _clear_tries(root, rid)
        return out
    except (KeyboardInterrupt, SystemExit):
        raise
    except LinkError as e:
        # Review W-1: the request waits; this run does nothing else.
        journal("a link in the results repository: %s; %s waits" % (e, rid))
        _uncount(root, rid)
        _done_inflight(root)
        return None
    except PushError as e:
        journal("push later %s: %s" % (rid, e))
        _clear_tries(root, rid)
        _done_inflight(root)
        return rid
    except MachineError as e:
        _uncount(root, rid)  # the queue waits; the request did not fail
        m = read_json(root / "machine.json", {}) or {}
        first = not m
        write_json(root / "machine.json", {"since": m.get("since", iso(now())), "last": iso(now()), "why": str(e)[:300]})
        journal("machine %s: %s; the queue waits" % (rid, e))
        if first:
            try:
                _alert("machine-vm", "derm test VM will not restore or start: %s; the queue waits" % str(e)[:100])
            except Exception as ae:  # noqa: BLE001
                journal("alert failed: %s" % ae)
        _done_inflight(root)
        return None
    except Exception as e:  # noqa: BLE001 - every other error is counted and said
        journal("error %s (try %d): %s" % (rid, n, e))
        if n < TRIES and not _permanent(e):
            _done_inflight(root)
            return None
        return _park(cfg, root, rid, qp, str(e), n)


def _uncount(root, rid):
    tries = read_json(Path(root) / "tries.json", {}) or {}
    if tries.get(rid):
        tries[rid] = int(tries[rid]) - 1
        if tries[rid] <= 0:
            tries.pop(rid)
        write_json(Path(root) / "tries.json", tries)


def _park(cfg, root, rid, qp, why, n):
    """An `error` result for the request, its queue file gone, Tony told."""
    e = why
    repo = Path(cfg["results"])
    try:
        with results_lock(cfg):
            sync(repo, cfg)
            res = read_json(repo / "results" / rid / "result.json") or {}
            if res.get("status") != "done":
                _write_result(repo, rid, {"id": rid, "status": "error", "why": str(e)[:500], "tries": n,
                                          "at": iso(now())})
                if qp.exists():
                    qp.unlink()
                try:
                    commit_push(repo, cfg, "worker: error %s" % rid)
                except PushError as pe:
                    journal("push later %s: %s" % (rid, pe))
        # The count goes only once the error result is committed (R3-3).
        _clear_tries(root, rid)
    except Exception as fe:  # noqa: BLE001
        journal("could not park %s yet: %s" % (rid, fe))
    finally:
        try:
            _alert("error-" + rid, "derm VM run %s parked after %d tries: %s" % (rid, n, str(e)[:100]))
        except Exception as ae:  # noqa: BLE001
            journal("alert failed: %s" % ae)
        _done_inflight(root)
    return rid


def _clear_tries(root, rid):
    tries = read_json(Path(root) / "tries.json", {}) or {}
    if rid in tries:
        tries.pop(rid)
        write_json(Path(root) / "tries.json", tries)


def _done_inflight(root):
    p = Path(root) / "inflight.json"
    if p.exists():
        p.unlink()


def _take(cfg, jev_mode):
    """Under the results lock: picks the first request, refuses or holds it,
    or returns (request, path) to run."""
    repo = Path(cfg["results"])
    root = Path(cfg["root"])
    ensure_results(cfg)
    sync(repo, cfg)
    if jev_mode:
        labels.set_mode(repo, jev_mode)
    # Never through a link: a committed queue -> /var/lib/derm-auto made
    # each run delete one of derm-auto's state files (RG-2).
    _refuse_links(repo, "queue")
    _refuse_non_folders(repo, "queue")
    if not (repo / "queue").is_dir():
        return None
    queue = sorted(n for n in os.listdir(repo / "queue") if n.endswith(".json"))
    if not queue:
        return None
    qp = repo / "queue" / queue[0]
    _refuse_links(repo, "queue/" + queue[0])
    try:
        fd = os.open(qp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd) as f:
            req = json.loads(f.read())
    except (ValueError, OSError):
        req = {"id": qp.stem}
    if not isinstance(req, dict):
        req = {"id": qp.stem}
    rid = req.get("id") if isinstance(req.get("id"), str) and ID.match(req.get("id", "")) else None
    errs = validate(req)
    if not errs:
        try:
            if not ref_ok(cfg, req["branch"], req["commit"]):
                errs.append("commit %s is not on refs/heads/%s" % (req["commit"][:12], req["branch"]))
            elif not ref_ok(cfg, req["suiteBranch"], req["suiteRef"]):
                errs.append("suite %s is not on refs/heads/%s" % (req["suiteRef"][:12], req["suiteBranch"]))
        except FetchError as e:
            journal("waiting %s: %s" % (rid, e))
            return None
    if errs:
        qp.unlink()
        if rid:
            _write_result(repo, rid, {"id": rid, "status": "refused", "why": errs, "at": iso(now())})
        commit_push(repo, cfg, "worker: refused %s" % (rid or qp.name))
        journal("refused %s: %s" % (rid or qp.name, "; ".join(errs)))
        return rid

    if req["steps"] == "all":
        p = subprocess.run(["git", "show", "%s:tests/vm/steps/ORDER" % req["suiteRef"]], cwd=_mirror(cfg),
                           capture_output=True, text=True)
        req["steps"] = suite_order(p.stdout) if p.returncode == 0 else []
        if not req["steps"]:
            qp.unlink()
            _write_result(repo, rid, {"id": rid, "status": "refused", "why": ["no tests/vm/steps/ORDER at suiteRef"],
                                      "at": iso(now())})
            commit_push(repo, cfg, "worker: refused %s" % rid)
            return rid
    # What the request names, and what its steps' headers name.
    req["harnesses"] = sorted(set(req.get("harnesses", [])) | _suite_harnesses(cfg, req["suiteRef"], req["steps"]))

    # 3.8 row 10: while Tony's GPU watchdog warns, Qwen's turns wait; derm
    # never restarts llama-swap. release_qwen moves the request back.
    from .health import gpu_watchdog
    if "qwen" in req["harnesses"]:
        clear, why = gpu_watchdog(cfg)
        if not clear:
            write_json(qp, req)
            limits.hold(repo, "qwen")
            journal("held %s: the GPU watchdog is not clear (%s)" % (rid, why[:80]))
            commit_push(repo, cfg, "worker: held %s (GPU watchdog)" % rid)
            return rid
    store = limits.Store(root / "limits.json")
    blocked = [h for h in req["harnesses"] if h in store.kinds()]
    if blocked:
        write_json(qp, req)
        for h in blocked:
            limits.hold(repo, h)
        commit_push(repo, cfg, "worker: held %s (%s limited)" % (rid, ",".join(blocked)))
        return rid
    # The VM's kernel must be the rig's for any step that depends on it; the
    # request waits in the queue, and the watcher has said so once (Tony,
    # 3 Dec 16:15).
    from .health import kernel_mismatch
    mm = kernel_mismatch(cfg)
    if mm:
        dep = _kernel_steps(cfg, req["suiteRef"], req["steps"])
        if dep:
            journal("held %s: the VM's kernel is %s, the rig's %s (%s); sudo bash scripts/auto/rig-setup.sh "
                    "--rebuild-vm" % (rid, mm[1], mm[0], ",".join(dep[:5])))
            return None
    if not Budget(cfg).allow("test_turns", len(req["steps"])):
        journal("held %s: test turns cap" % rid)
        return None
    # The VM's network rules (net-up.sh's marker): a VM is never started
    # without them (the review's finding 8).
    m = read_json(root / "machine.json")
    if m and (now() - limits.parse_iso(m["last"])).total_seconds() < MACHINE_WAIT:
        return None  # the VM failed lately: wait, then try again (R3-4)
    marker = Path(cfg.get("net_marker", "/run/derm-auto-net.ok"))
    if not marker.exists():
        journal("held %s: the VM's network rules are not loaded (%s missing)" % (rid, marker))
        return None
    if not _ram_ok(cfg, rid):
        return None
    write_json(root / "inflight.json", {"id": rid, "at": iso(now())})
    return req, qp, qp.read_text()


def _run(cfg, vm, req, qp, orig):
    repo = Path(cfg["results"])
    root = Path(cfg["root"])
    vm = vm or IncusVm(cfg)
    started = iso(now())
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        _export(cfg, req["commit"], work / "src")
        _export(cfg, req["suiteRef"], work / "suite", ("tests/vm",))
        out = work / "out"
        out.mkdir()
        try:
            _restore(vm, root)
            if needs_signin(cfg, req["suiteRef"], req["steps"]):
                vm.start()
            else:
                vm.start(signin=False)
        except Exception as e:  # noqa: BLE001 - the machine's, not the request's
            raise MachineError(str(e)) from e
        mp = root / "machine.json"
        if mp.exists():
            mp.unlink()
        vm.push_tree(work / "src", "/root/derm-src")
        vm.push_tree(work / "suite", "/root/derm-suite")
        try:
            vm.run_suite(req["steps"], out, cfg.get("run_timeout_s", 4 * 3600))
        finally:
            vm.stop()
        steps, logs = collect(cfg, req, out)
        attempt = _int(req.get("attempt", 1)) or 1
        tri, rows = triage_all(cfg, req, steps, logs, repo, attempt)
        with results_lock(cfg):
            sync(repo, cfg)
            # Jev's rows go in after the sync, which discards anything not
            # committed (the second re-review's R3-1).
            for row in rows:
                labels.record(repo, row)
            return _finish(cfg, req, qp, steps, logs, tri, attempt, started, out, orig)


def collect(cfg, req, out):
    """The suite's output, scrubbed: each step's rc, turns and tag, and its
    log; Pi's traces kept on the rig; the turns counted (AC-7)."""
    scrub_tree(out, known_secrets(cfg))
    keep_traces(cfg, req["id"], out)
    res = read_json(out / "result.json", {"steps": {}}) or {"steps": {}}
    steps = res.get("steps", {}) if isinstance(res, dict) else {}
    if not isinstance(steps, dict):
        steps = {}
    steps = {k: (v if isinstance(v, dict) else {}) for k, v in steps.items()}
    for v in steps.values():
        v["turns"] = _int(v.get("turns"))
        if not isinstance(v.get("rc"), int):
            v["rc"] = 1
    Budget(cfg).add("test_turns", sum(v["turns"] for v in steps.values()))
    logs = {}
    for s in req["steps"]:
        f = out / "steps" / (s + ".log")
        logs[s] = f.read_text(errors="replace") if f.exists() else ""
    return steps, logs


def triage_all(cfg, req, steps, logs, repo, attempt):
    """Triage of every step that failed; Jev's rows in a list for the
    caller to record under its lock after its sync (R3-1)."""
    tri = {}
    rows = []
    # Model questions only for TRIAGE_TIME; after it, signatures only, so
    # the run fits its unit (the third review's finding 5).
    ask_until = time.monotonic() + TRIAGE_TIME
    for s in req["steps"]:
        if steps.get(s, {}).get("rc", 1) not in CODES:
            tri[s] = triage.triage_step(cfg, step=s, text=logs[s], screen="", attempt=attempt,
                                        harnesses=req.get("harnesses", []), repo=repo, sink=rows,
                                        ask=time.monotonic() < ask_until)
    return tri, rows


def write_results(repo, req, steps, logs, tri, out, started, extra=None):
    """results/<id>/: result.json, each step's log, the screens and the
    triage, in the one format the driver and auto-tony read."""
    rid = req["id"]
    _refuse_links(repo, "results", "results/" + rid)
    _refuse_non_folders(repo, "results")
    rd = Path(repo) / "results" / rid
    if rd.exists():
        shutil.rmtree(rd)
    (rd / "steps").mkdir(parents=True)
    for s, text in logs.items():
        (rd / "steps" / (s + ".log")).write_text(text[-200000:])
    if (out / "screens").is_dir():
        shutil.copytree(out / "screens", rd / "screens")
    for s, t in tri.items():
        write_json(rd / "triage" / (s + ".json"), t)
    result = {"id": rid, "status": "done", "commit": req["commit"], "branch": req["branch"],
              "suiteRef": req["suiteRef"], "suiteBranch": req.get("suiteBranch"), "started": started,
              "finished": iso(now()),
              "steps": {s: {"result": CODES.get(steps.get(s, {}).get("rc", 1), "fail"),
                            "rc": steps.get(s, {}).get("rc"), "turns": steps.get(s, {}).get("turns", 0),
                            "tag": steps.get(s, {}).get("tag")} for s in req["steps"]}}
    result.update(extra or {})
    write_json(rd / "result.json", result)
    return result


def _finish(cfg, req, qp, steps, logs, tri, attempt, started, out, orig):
    repo = Path(cfg["results"])
    root = Path(cfg["root"])
    rid = req["id"]
    # The driver may have cancelled or changed the request during the run: its
    # queue file is then left as the driver left it (the re-review's RR-12).
    ours = qp.exists() and qp.read_text() in (orig, json.dumps(req, indent=1, sort_keys=True) + "\n")
    store = limits.Store(root / "limits.json")
    held = [t for t in tri.values() if t["verdict"] == "limit"]
    if held:
        # This request is held whatever its own list says, with the limited
        # kinds added, so it cannot run again into the same limit (6a).
        kinds = sorted({t["kind"] for t in held})
        req["harnesses"] = sorted(set(req.get("harnesses", [])) | set(kinds))
        if ours:
            write_json(qp, req)
        for t in held:
            store.open(t["kind"], limits.parse_iso(t["reset"]) if t.get("reset") else None, now())
        for k in kinds:
            limits.hold(repo, k)
        commit_push(repo, cfg, "worker: %s held by a usage limit" % rid)
        state.update_waits(repo, add=store.wait_items(), remove=[], message="limit seen by the worker")
        (root / "inflight.json").unlink()
        journal("held %s: usage limit %s" % (rid, ",".join(kinds)))
        return rid
    write_results(repo, req, steps, logs, tri, out, started)
    waiting = [s for s in req["steps"] if steps.get(s, {}).get("rc") == 79]
    if waiting:
        later = dict(req, id="%s-q%d" % (rid, attempt + 1), steps=waiting, attempt=attempt + 1,
                     harnesses=sorted(set(req.get("harnesses", [])) | {"qwen"}))
        (repo / "queue" / "held").mkdir(parents=True, exist_ok=True)
        write_json(repo / "queue" / "held" / (later["id"] + ".json"), later)
    reruns = [s for s, t in tri.items() if t.get("action") == "rerun"]
    if reruns:
        again = dict(req, id=rid + "-r2", steps=reruns, attempt=attempt + 1)
        write_json(repo / "queue" / (again["id"] + ".json"), again)
    if ours:
        qp.unlink()
    commit_push(repo, cfg, "worker: results %s" % rid)
    (root / "inflight.json").unlink()
    journal("done %s" % rid)
    return rid


PROBE_OK = "derm-probe-ok"


def probe(cfg, kind, vm=None):
    """One fixed one-line turn as the test account (tests/vm/probe.sh).
    Passes on the fixed reply; a limit message or anything else fails."""
    vm = vm or IncusVm(cfg)
    with Lock(cfg) as got:
        if not got:
            return None  # the worker is running: not probed, not failed
        if not _ram_ok(cfg, "probe " + kind):
            return None  # no VM start now: not probed, not failed
        try:
            _restore(vm, Path(cfg["root"]))
            vm.start()
            rc, out = vm.exec_probe(kind)  # the helper pushes its own root-owned probe.sh
        except RuntimeError as e:
            journal("probe %s: %s" % (kind, e))
            return False
        finally:
            vm.stop()
    return rc == 0 and PROBE_OK in out and limits.detect(kind, out, now()) is None


def main(argv):
    cfg = load_cfg()
    if argv[:1] == ["probe"] and len(argv) == 2:
        print("pass" if probe(cfg, argv[1]) else "held")
        return 0
    with Lock(cfg) as got:
        if not got:
            journal("the VM is busy")
            return 0
        try:
            with results_lock(cfg):
                release_qwen(cfg)
        except LinkError as e:
            journal("a link in the results repository: %s; nothing else this run" % e)
            return 0
        run_once(cfg)
    return 0
