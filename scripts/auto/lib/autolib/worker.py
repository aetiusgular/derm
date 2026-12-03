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
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from . import labels, limits, state, triage
from .budget import Budget
from .common import (bin_path, commit_push, ensure_results, git, iso, journal, known_secrets, load_cfg,  # noqa: F401
                     now, read_json, run, sync, write_json)
from .scrub import scrub_tree

ID = re.compile(r"^r-\d{8}-\d{4}(-[rq]\d){0,3}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
BRANCH = re.compile(r"^(?!-)(?!.*\.\.)(?!refs/)(?!pull/)[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$")
STEP = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")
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
    try:
        with urllib.request.urlopen(cfg["llama_url"].rstrip("/") + "/running", timeout=5) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001 - down is down, whatever the reason
        return False


def release_qwen(cfg):
    """Moves held requests that wait only on Qwen back to the queue when
    llama-swap answers; returns their ids. Requests also held by a usage
    limit stay held (limits.release skips them)."""
    repo = Path(cfg["results"])
    if not any("qwen" in (read_json(p, {}) or {}).get("harnesses", []) for p in (repo / "queue" / "held").glob("*.json")):
        return []
    if not qwen_up(cfg):
        return []
    store = limits.Store(Path(cfg["root"]) / "limits.json")
    back = limits.release(repo, "qwen", still_open=store.kinds())
    if back:
        commit_push(repo, cfg, "worker: llama-swap is up, released %s" % ",".join(back))
    return back


def validate(r):
    errs = []
    if not isinstance(r, dict):
        return ["not an object"]
    if not isinstance(r.get("id"), str) or not ID.match(r["id"]):
        errs.append("id")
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
        return False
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


class IncusVm:
    """The test VM through the Incus CLI (6.0.5; note CI F18 to F21)."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.name = cfg["vm"]
        self.incus = bin_path(cfg, "incus")

    def _run(self, *args, timeout=600):
        rc, out, err = run([self.incus, *args], timeout=timeout)
        if rc != 0:
            raise RuntimeError("incus %s: %s" % (args[0], err.strip()[:300]))
        return out

    def restore(self, snap):
        run([self.incus, "stop", self.name, "--force"], timeout=120)
        self._run("snapshot", "restore", self.name, snap)

    def start(self):
        self._run("start", self.name)
        import time
        for _ in range(90):
            rc, _, _ = run([self.incus, "exec", self.name, "--", "true"], timeout=10)
            if rc == 0:
                return
            time.sleep(2)
        raise RuntimeError("the VM's agent did not answer")

    def push_tree(self, src, dest):
        with tempfile.TemporaryDirectory() as d:
            tf = Path(d) / "t.tar"
            with tarfile.open(tf, "w") as t:
                t.add(src, arcname=".")
            self._run("exec", self.name, "--", "rm", "-rf", dest)
            self._run("exec", self.name, "--", "mkdir", "-p", dest)
            self._run("file", "push", str(tf), "%s/root/push.tar" % self.name)
            self._run("exec", self.name, "--", "tar", "-C", dest, "-xf", "/root/push.tar")
            self._run("exec", self.name, "--", "rm", "-f", "/root/push.tar")

    def run_suite(self, steps, out_dir, timeout):
        run([self.incus, "exec", self.name, "--env", "TZ=UTC", "--", "/bin/bash",
             "/root/derm-suite/tests/vm/run-suite.sh", "--src", "/root/derm-src", "--out", "/root/out", *steps],
            timeout=timeout)
        self._run("exec", self.name, "--", "tar", "-C", "/root/out", "-cf", "/root/out.tar", ".")
        with tempfile.TemporaryDirectory() as d:
            tf = Path(d) / "out.tar"
            self._run("file", "pull", "%s/root/out.tar" % self.name, str(tf))
            with tarfile.open(tf) as t:
                t.extractall(out_dir, filter="data")

    def exec_probe(self, kind, timeout=300):
        rc, out, err = run([self.incus, "exec", self.name, "--env", "TZ=UTC", "--", "/bin/bash",
                            "/root/derm-suite/tests/vm/probe.sh", kind], timeout=timeout)
        return rc, out + err

    def stop(self):
        run([self.incus, "stop", self.name, "--force"], timeout=120)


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


def _write_result(repo, rid, result):
    d = Path(repo) / "results" / rid
    d.mkdir(parents=True, exist_ok=True)
    write_json(d / "result.json", result)


def run_once(cfg, vm=None, jev_mode=None):
    """Takes at most one request. Returns its id, or None."""
    repo = Path(cfg["results"])
    root = Path(cfg["root"])
    ensure_results(cfg)
    sync(repo, cfg)
    if jev_mode:
        labels.set_mode(repo, jev_mode)
    queue = sorted((repo / "queue").glob("*.json"))
    if not queue:
        return None
    qp = queue[0]
    try:
        req = json.loads(qp.read_text())
    except ValueError:
        req = {"id": qp.stem}
    rid = req.get("id") if isinstance(req.get("id"), str) and ID.match(req.get("id", "")) else None
    errs = validate(req)
    if not errs:
        if not ref_ok(cfg, req["branch"], req["commit"]):
            errs.append("commit %s is not on refs/heads/%s" % (req["commit"][:12], req["branch"]))
        elif not ref_ok(cfg, req["suiteBranch"], req["suiteRef"]):
            errs.append("suite %s is not on refs/heads/%s" % (req["suiteRef"][:12], req["suiteBranch"]))
    if errs:
        qp.unlink()
        if rid:
            _write_result(repo, rid, {"id": rid, "status": "refused", "why": errs, "at": iso(now())})
        commit_push(repo, cfg, "worker: refused %s" % (rid or qp.name))
        journal("refused %s: %s" % (rid or qp.name, "; ".join(errs)))
        return rid

    store = limits.Store(root / "limits.json")
    blocked = [h for h in req.get("harnesses", []) if h in store.kinds()]
    if blocked:
        for h in blocked:
            limits.hold(repo, h)
        commit_push(repo, cfg, "worker: held %s (%s limited)" % (rid, ",".join(blocked)))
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
    b = Budget(cfg)
    turns = len(req["steps"])
    if not b.allow("test_turns", turns):
        journal("held %s: test turns cap" % rid)
        return None

    write_json(root / "inflight.json", {"id": rid, "at": iso(now())})
    vm = vm or IncusVm(cfg)
    started = iso(now())
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        _export(cfg, req["commit"], work / "src")
        _export(cfg, req["suiteRef"], work / "suite", ("tests/vm",))
        out = work / "out"
        out.mkdir()
        vm.restore("clean")
        vm.start()
        vm.push_tree(work / "src", "/root/derm-src")
        vm.push_tree(work / "suite", "/root/derm-suite")
        try:
            vm.run_suite(req["steps"], out, cfg.get("run_timeout_s", 4 * 3600))
        finally:
            vm.stop()
        scrub_tree(out, known_secrets(cfg))
        keep_traces(cfg, rid, out)
        res = read_json(out / "result.json", {"steps": {}}) or {"steps": {}}
        steps = res.get("steps", {})
        b.add("test_turns", sum(int(v.get("turns", 0)) for v in steps.values()))
        logs = {s: (out / "steps" / (s + ".log")).read_text() if (out / "steps" / (s + ".log")).exists() else ""
                for s in req["steps"]}
        attempt = int(req.get("attempt", 1))
        tri = {}
        for s in req["steps"]:
            if steps.get(s, {}).get("rc", 1) not in CODES:
                tri[s] = triage.triage_step(cfg, step=s, text=logs[s], screen="", attempt=attempt,
                                            harnesses=req.get("harnesses", []), repo=repo)
        held = [t for t in tri.values() if t["verdict"] == "limit"]
        if held:
            for t in held:
                store.open(t["kind"], limits.parse_iso(t["reset"]) if t.get("reset") else None, now())
                limits.hold(repo, t["kind"])
            commit_push(repo, cfg, "worker: %s held by a usage limit" % rid)
            state.update_waits(repo, add=store.wait_items(), remove=[], message="limit seen by the worker")
            (root / "inflight.json").unlink()
            journal("held %s: usage limit %s" % (rid, ",".join(t["kind"] for t in held)))
            return rid
        rd = repo / "results" / rid
        if rd.exists():
            shutil.rmtree(rd)
        (rd / "steps").mkdir(parents=True)
        for s, text in logs.items():
            (rd / "steps" / (s + ".log")).write_text(text[-200000:])
        if (out / "screens").is_dir():
            shutil.copytree(out / "screens", rd / "screens")
        for s, t in tri.items():
            write_json(rd / "triage" / (s + ".json"), t)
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
        result = {"id": rid, "status": "done", "commit": req["commit"], "branch": req["branch"],
                  "suiteRef": req["suiteRef"], "started": started, "finished": iso(now()),
                  "steps": {s: {"result": CODES.get(steps.get(s, {}).get("rc", 1), "fail"),
                                "rc": steps.get(s, {}).get("rc"), "turns": steps.get(s, {}).get("turns", 0),
                                "tag": steps.get(s, {}).get("tag")} for s in req["steps"]}}
        write_json(rd / "result.json", result)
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
            return False
        try:
            vm.restore("clean")
            vm.start()
            suite = Path(cfg.get("suite_dir", "/usr/local/lib/derm-auto/vm"))
            vm.push_tree(suite, "/root/derm-suite/tests/vm")
            rc, out = vm.exec_probe(kind)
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
        release_qwen(cfg)
        run_once(cfg)
    return 0
