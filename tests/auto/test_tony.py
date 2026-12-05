"""auto-tony (plan 3.4's `tony` tag, 3.6, 3.7 rows 20 and 21, 3.8 rows 9
and 11; Tony's call C2 (a)): Tony's own command on the rig that runs the
`tony` steps that wait, and the one ntfy line that lists them.

Stand-ins: the results and requests in standins/tony are the rig's own
(standins/tony/README.md). The derm repository here is a local stand-in with
the same branch and pull request refs as test_worker's."""

import fcntl
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from helpers import AutoCase, HERE, REPO, git
from autolib import alert, limits, tony, vmhelper, watch, worker
from standins.http import NtfyServer

AUTO = REPO / "scripts" / "auto"
BIN = AUTO / "bin" / "auto-tony"
STANDINS = HERE / "standins" / "tony"
REAL = ("r-20261205-0452", "r-20261205-0453", "r-20261205-0531")
WAITING_REAL = ["ba02", "n01", "n02", "r05", "r07", "r08", "r09", "r11"]


def real_results():
    return {r: json.loads((STANDINS / "results" / r / "result.json").read_text()) for r in REAL}


class Waiting(unittest.TestCase):
    """Which `tony` steps wait: the newest result that has the step recorded
    `tony` (exit 77), unless auto-tony already ran it on that commit."""

    def test_the_rigs_results_list_the_tony_steps_recorded_77(self):
        w = tony.waiting(real_results())
        self.assertEqual([e["step"] for e in w], WAITING_REAL)
        by = {e["step"]: e for e in w}
        # The newest result wins: 0531 (lane/acct-A4, c9197fd).
        self.assertEqual(by["r07"]["id"], "r-20261205-0531")
        self.assertEqual(by["r07"]["commit"], "c9197fd5a984f0b83dad13e66d127632630be253")
        self.assertEqual(by["r07"]["branch"], "lane/acct-A4")
        self.assertEqual(by["r07"]["suiteRef"], "e7e743fadb67ec83d2a7490b833e20c451e56c21")

    def test_a_tony_step_recorded_needs_does_not_wait(self):
        only = {"r-20261205-0452": real_results()["r-20261205-0452"]}
        steps = [e["step"] for e in tony.waiting(only)]
        self.assertNotIn("ba02", steps)  # 78: needs acct-A4, not Tony
        self.assertIn("r07", steps)

    def test_an_auto_tony_run_on_the_same_commit_ends_the_wait_even_after_a_later_worker_run(self):
        res = real_results()
        base = res["r-20261205-0531"]
        res["t-20261205-1800"] = {"id": "t-20261205-1800", "status": "done", "tony": True,
                                  "commit": base["commit"], "branch": base["branch"],
                                  "suiteRef": base["suiteRef"], "finished": "2026-12-05T18:10:00Z",
                                  "steps": {"r07": {"result": "fail", "rc": 1, "tag": "tony", "turns": 1}}}
        later = json.loads(json.dumps(base))
        later["id"], later["finished"] = "r-20261205-1900", "2026-12-05T19:05:00Z"
        res["r-20261205-1900"] = later
        steps = [e["step"] for e in tony.waiting(res)]
        self.assertNotIn("r07", steps)
        self.assertIn("r11", steps)

    def test_an_auto_tony_run_on_another_commit_does_not_end_it(self):
        res = real_results()
        res["t-20261205-1800"] = {"id": "t-20261205-1800", "status": "done", "tony": True,
                                  "commit": "f" * 40, "branch": "lane/acct-A4", "suiteRef": "f" * 40,
                                  "finished": "2026-12-05T18:10:00Z",
                                  "steps": {"r07": {"result": "pass", "rc": 0, "tag": "tony", "turns": 1}}}
        self.assertIn("r07", [e["step"] for e in tony.waiting(res)])

    def test_only_done_results_and_step_ids_count(self):
        res = {"r-20261205-0001": {"id": "r-20261205-0001", "status": "refused", "commit": "a" * 40,
                                   "steps": {"r07": {"result": "tony"}}},
               "r-20261205-0002": {"id": "r-20261205-0002", "status": "done", "commit": "a" * 40,
                                   "branch": "x", "suiteRef": "a" * 40, "finished": "2026-12-05T01:00:00Z",
                                   "steps": {"../x": {"result": "tony"}, "R07;id": {"result": "tony"},
                                             "r11": {"result": "tony"}, "r09": "junk"}}}
        self.assertEqual([e["step"] for e in tony.waiting(res)], ["r11"])


class AlertLine(unittest.TestCase):
    """3.8 row 11 and 3.7 row 20: one line, the step ids and the command, no
    repository text, no secret."""

    def test_the_line_has_only_the_step_ids_and_the_command(self):
        self.assertEqual(tony.alert_line(["r07", "r11"]),
                         "derm: 2 tony steps wait: r07 r11. Start them on the rig: sudo /usr/local/bin/auto-tony")
        self.assertIsNone(tony.alert_line([]))

    def test_anything_that_is_not_a_step_id_is_left_out(self):
        line = tony.alert_line(["r07", "evil; rm -rf /", "x\ny", "r11"])
        self.assertIn("r07 r11.", line)
        self.assertNotIn("evil", line)
        self.assertNotIn("rm -rf", line)
        self.assertNotIn("\n", line)

    def test_a_long_list_stays_one_line_of_at_most_200(self):
        ids = ["s%02d" % i for i in range(80)]
        line = tony.alert_line(ids)
        self.assertLessEqual(len(line), 200)
        self.assertIn("more", line)
        self.assertTrue(line.endswith("sudo /usr/local/bin/auto-tony"))
        alert.Alerter._check(line, "default")


class TonyBase(AutoCase):
    """A derm stand-in with `tony` steps at the suite's commit, and the rig's
    own results in the results repository."""

    def setUp(self):
        super().setUp()
        self.derm = self.tmp / "derm.git"
        git(self.tmp, "init", "-q", "--bare", "-b", "main", str(self.derm))
        src = self.tmp / "dermsrc"
        git(self.tmp, "init", "-q", "-b", "main", str(src))
        for k, v in (("user.name", "t"), ("user.email", "t@example.invalid")):
            git(src, "config", k, v)
        steps = src / "tests" / "vm" / "steps"
        steps.mkdir(parents=True)
        (src / "tests" / "vm" / "run-suite.sh").write_text("#!/bin/sh\n")
        (steps / "ORDER").write_text("r02\nr07\nr09\nr10\nr11\n")
        (steps / "r02.sh").write_text("# tag: auto\n# harness: claude-code\n")
        (steps / "r07.sh").write_text("# tag: tony\n# harness: claude-code\n# approver: yes\n"
                                      'tony_only "a renewal card a person answers No to"\n')
        (steps / "r09.sh").write_text("# tag: tony\n# harness: none\n# after: r11\n")
        (steps / "r11.sh").write_text("# tag: tony\n# harness: claude-code,codex\n# ends-signin: yes\n")
        (src / "a").write_text("1")
        git(src, "add", "-A")
        git(src, "commit", "-qm", "one")
        git(src, "checkout", "-qb", "lane/acct-A4")
        (src / "a").write_text("2")
        git(src, "commit", "-qam", "two")
        self.c2 = git(src, "rev-parse", "HEAD").strip()
        git(src, "checkout", "-qb", "fork-pr")
        (src / "a").write_text("evil")
        git(src, "commit", "-qam", "pr")
        self.cpr = git(src, "rev-parse", "HEAD").strip()
        git(src, "remote", "add", "origin", str(self.derm))
        git(src, "push", "-q", "origin", "main", "lane/acct-A4")
        git(src, "push", "-q", "origin", "fork-pr:refs/pull/7/head")
        self.write_cfg(derm_url=str(self.derm))

    def add_result(self, rid, commit=None, branch="lane/acct-A4", steps=None, suite_branch="lane/acct-A4",
                   queue_history=True, finished="2026-12-05T05:37:23Z", keep_suite_branch=False):
        """A result in the rig's format (standins/tony), its commit and suite
        set to the stand-in's, and its request added then removed in the
        results history as the worker does."""
        r = json.loads((STANDINS / "results" / "r-20261205-0531" / "result.json").read_text())
        r.update(id=rid, commit=commit or self.c2, branch=branch, suiteRef=self.c2, finished=finished)
        if steps is not None:
            r["steps"] = steps
        if keep_suite_branch:
            r["suiteBranch"] = suite_branch
        q = self.results / "queue" / (rid + ".json")
        if queue_history:
            # The rig's own request (standins/tony/queue), on this stand-in's commits.
            req = json.loads((STANDINS / "queue" / "r-20261205-0531.json").read_text())
            req.update(id=rid, commit=r["commit"], branch=branch, suiteRef=self.c2, suiteBranch=suite_branch)
            q.write_text(json.dumps(req, indent=1))
            git(self.results, "add", "-A")
            git(self.results, "commit", "-qm", "queue " + rid)
            q.unlink()
        d = self.results / "results" / rid
        d.mkdir(parents=True)
        (d / "result.json").write_text(json.dumps(r, indent=1))
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "results " + rid)
        git(self.results, "push", "-q")
        return r


def vm_output(step_rcs, logs=None):
    """An output tar as the VM's run-suite.sh writes it (tests/vm/run-suite.sh:
    result.json and steps/<step>.log), in GNU format as the helper asks."""
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        res = {"steps": {s: {"rc": rc, "turns": 1, "tag": "tony"} for s, rc in step_rcs.items()}}
        add("./result.json", json.dumps(res).encode())
        for s in step_rcs:
            add("./steps/%s.log" % s, ((logs or {}).get(s, "PASS " + s)).encode())
    return b.getvalue()


class Session(TonyBase):
    """derm-auto's half: resolves the request, checks the refs, sends the
    build and records what comes back."""

    def start(self, argv, lock_wait=0):
        """The session in a thread, with pipes as root's process has them."""
        r_in, w_in = os.pipe()
        r_out, w_out = os.pipe()
        inp, to_session = os.fdopen(r_in, "rb"), os.fdopen(w_in, "wb")
        from_session, out = os.fdopen(r_out, "rb"), os.fdopen(w_out, "wb")
        err = io.StringIO()
        box = {}

        def go():
            try:
                box["rc"] = tony.session(tony.load_cfg(), argv, inp, out, err, lock_wait=lock_wait)
            finally:
                out.close()
        th = threading.Thread(target=go, daemon=True)
        th.start()
        for f in (inp, to_session, from_session):
            self.addCleanup(f.close)
        return th, to_session, from_session, err, box

    def header(self, from_session):
        h = json.loads(from_session.readline())
        tar = from_session.read(h["tar"]) if h.get("ok") else b""
        return h, tar

    def finish(self, th, to_session, from_session, outcome, data=b""):
        to_session.write((json.dumps(outcome) + "\n").encode())
        to_session.write(data)
        to_session.close()
        rest = from_session.read()
        th.join(timeout=60)
        return [json.loads(x) for x in rest.decode().splitlines() if x.strip()]

    def test_the_request_carries_tony_true_and_validates_only_as_a_tony_request(self):
        self.add_result("r-20261205-0531")
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, tar = self.header(from_s)
        self.assertTrue(h["ok"], h)
        req = h["req"]
        self.assertIs(req["tony"], True)
        self.assertRegex(req["id"], r"^t-\d{8}-\d{4}$")
        self.assertEqual((req["branch"], req["commit"], req["suiteRef"]), ("lane/acct-A4", self.c2, self.c2))
        self.assertEqual(req["steps"], ["r07"])
        self.assertEqual(worker.validate(req, tony=True), [])
        self.assertNotEqual(worker.validate(req), [])  # never a queue request
        self.assertEqual(h["approver"], ["r07"])
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            names = t.getnames()
        self.assertIn("derm-suite/tests/vm/steps/r07.sh", names)
        self.assertIn("derm-src/a", names)
        self.finish(th, to_s, from_s, {"outcome": "none", "why": "test"})

    def test_a_queue_request_carrying_tony_is_refused_and_runs_nothing(self):
        from test_worker import FakeVm
        rid = "r-20261205-0600"
        q = {"id": rid, "commit": self.c2, "branch": "lane/acct-A4", "suiteRef": self.c2,
             "suiteBranch": "lane/acct-A4", "steps": ["r07"], "tony": True}
        (self.results / "queue" / (rid + ".json")).write_text(json.dumps(q))
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "req")
        git(self.results, "push", "-q")
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [])
        res = json.loads(self.remote_file("results/%s/result.json" % rid))
        self.assertEqual(res["status"], "refused")
        self.assertTrue(any(w.startswith("tony") for w in res["why"]), res["why"])

    def test_a_commit_that_is_not_on_a_branch_is_refused_before_anything_is_sent(self):
        self.add_result("r-20261205-0531", commit=self.cpr, branch="lane/acct-A4")
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, tar = self.header(from_s)
        self.assertFalse(h["ok"])
        self.assertIn("refs/heads/lane/acct-A4", h["why"])
        self.assertEqual(tar, b"")
        th.join(timeout=60)
        self.assertNotEqual(box["rc"], 0)

    def test_a_pull_request_ref_as_the_branch_is_refused(self):
        self.add_result("r-20261205-0531", commit=self.cpr, branch="pull/7/head")
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, _ = self.header(from_s)
        self.assertFalse(h["ok"])
        th.join(timeout=60)

    def test_one_run_at_a_time_with_the_worker(self):
        self.add_result("r-20261205-0531")
        # The worker is running a suite: the session does not start.
        held = worker.Lock(tony.load_cfg())
        self.assertTrue(held.__enter__())
        try:
            th, to_s, from_s, err, box = self.start(["run", "r07"], lock_wait=0)
            h, _ = self.header(from_s)
            self.assertFalse(h["ok"])
            self.assertIn("worker", h["why"])
            th.join(timeout=60)
        finally:
            held.__exit__()
        # A session that runs holds the worker's lock until it ends: the
        # worker and the watcher's limit probe find the VM busy.
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, _ = self.header(from_s)
        self.assertTrue(h["ok"])
        lk = worker.Lock(tony.load_cfg())
        self.assertFalse(lk.__enter__())
        lk.f.close()
        self.assertIsNone(worker.probe(tony.load_cfg(), "codex", vm=object()))
        self.finish(th, to_s, from_s, {"outcome": "none", "why": "test"})
        lk = worker.Lock(tony.load_cfg())
        self.assertTrue(lk.__enter__())
        lk.__exit__()

    def test_steps_named_after_another_run_after_it_and_a_sign_in_ender_is_named(self):
        self.add_result("r-20261205-0531")
        th, to_s, from_s, err, box = self.start(["run", "r09", "r11"])
        h, _ = self.header(from_s)
        self.assertEqual(h["req"]["steps"], ["r11", "r09"])
        self.assertEqual(h["endsSignin"], ["r11"])
        self.finish(th, to_s, from_s, {"outcome": "none", "why": "test"})

    def test_a_step_that_does_not_wait_needs_a_named_result(self):
        self.add_result("r-20261205-0531")
        th, to_s, from_s, err, box = self.start(["run", "r02"])
        h, _ = self.header(from_s)
        self.assertFalse(h["ok"])
        self.assertIn("--from", h["why"])
        th.join(timeout=60)
        th, to_s, from_s, err, box = self.start(["run", "--from", "r-20261205-0531", "r02"])
        h, _ = self.header(from_s)
        self.assertTrue(h["ok"], h)
        self.assertEqual(h["req"]["from"], "r-20261205-0531")
        self.finish(th, to_s, from_s, {"outcome": "none", "why": "test"})

    def test_steps_waiting_on_two_commits_need_a_named_result(self):
        self.add_result("r-20261205-0453", steps={"r07": {"rc": 77, "result": "tony", "tag": "tony", "turns": 0}},
                        finished="2026-12-05T05:00:00Z")
        git(self.tmp / "dermsrc", "checkout", "-q", "lane/acct-A4")
        (self.tmp / "dermsrc" / "a").write_text("3")
        git(self.tmp / "dermsrc", "commit", "-qam", "three")
        c3 = git(self.tmp / "dermsrc", "rev-parse", "HEAD").strip()
        git(self.tmp / "dermsrc", "push", "-q", "origin", "lane/acct-A4")
        self.add_result("r-20261205-0531", commit=c3,
                        steps={"r11": {"rc": 77, "result": "tony", "tag": "tony", "turns": 0}})
        th, to_s, from_s, err, box = self.start(["run", "r07", "r11"])
        h, _ = self.header(from_s)
        self.assertFalse(h["ok"])
        self.assertIn("--from", h["why"])
        th.join(timeout=60)

    def test_the_suite_branch_comes_from_the_result_or_else_its_request_in_the_history(self):
        self.add_result("r-20261205-0531", suite_branch="lane/acct-A4")
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, _ = self.header(from_s)
        self.assertEqual(h["req"]["suiteBranch"], "lane/acct-A4")
        self.finish(th, to_s, from_s, {"outcome": "none", "why": "test"})

    def test_no_suite_branch_anywhere_is_refused(self):
        self.add_result("r-20261205-0531", queue_history=False)
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, _ = self.header(from_s)
        self.assertFalse(h["ok"])
        self.assertIn("suite branch", h["why"])
        th.join(timeout=60)

    def test_a_run_is_recorded_like_a_worker_run_and_ends_the_wait(self):
        self.add_result("r-20261205-0531")
        self.secret("ntfy-topic", "derm-topicsecretvalue123")
        th, to_s, from_s, err, box = self.start(["run", "r07", "r11"])
        h, _ = self.header(from_s)
        rid = h["req"]["id"]
        out = vm_output({"r07": 0, "r11": 1},
                        {"r11": "FAIL: codex logout: No space left on device derm-topicsecretvalue123"})
        summary = self.finish(th, to_s, from_s, {"outcome": "ran", "bytes": len(out)}, out)
        self.assertTrue(summary[-1]["recorded"], summary)
        res = json.loads(self.remote_file("results/%s/result.json" % rid))
        self.assertEqual(res["status"], "done")
        self.assertIs(res["tony"], True)
        self.assertEqual(res["from"], "r-20261205-0531")
        self.assertEqual(res["suiteBranch"], "lane/acct-A4")
        self.assertEqual(res["steps"]["r07"]["result"], "pass")
        self.assertEqual(res["steps"]["r11"]["result"], "fail")
        log = self.remote_file("results/%s/steps/r11.log" % rid)
        self.assertNotIn("derm-topicsecretvalue123", log)
        tri = json.loads(self.remote_file("results/%s/triage/r11.json" % rid))
        self.assertEqual(tri["verdict"], "env")
        self.assertEqual(tri["action"], "rerun")
        # No rerun is queued for a tony step: the worker would only record 77.
        self.assertEqual([p.name for p in (self.results / "queue").glob("*.json")], [])
        self.assertNotIn("r07", [e["step"] for e in tony.waiting(tony.load_results(self.results))])
        self.assertNotIn("r11", [e["step"] for e in tony.waiting(tony.load_results(self.results))])

    def test_a_usage_limit_in_a_tony_run_writes_no_result_and_holds_the_kind(self):
        from helpers import LIMITS
        self.add_result("r-20261205-0531")
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, _ = self.header(from_s)
        out = vm_output({"r07": 1}, {"r07": (LIMITS / "claude-code-5h.txt").read_text()})
        summary = self.finish(th, to_s, from_s, {"outcome": "ran", "bytes": len(out)}, out)
        self.assertFalse(summary[-1]["recorded"])
        self.assertEqual(summary[-1]["held"], ["claude-code"])
        self.assertIsNone(self.remote_file("results/%s/result.json" % h["req"]["id"]))
        self.assertEqual(limits.Store(Path(self.cfg["root"]) / "limits.json").kinds(), ["claude-code"])
        self.assertIn("r07", [e["step"] for e in tony.waiting(tony.load_results(self.results))])

    def test_a_run_that_did_not_happen_records_nothing(self):
        self.add_result("r-20261205-0531")
        th, to_s, from_s, err, box = self.start(["run", "r07"])
        h, _ = self.header(from_s)
        summary = self.finish(th, to_s, from_s, {"outcome": "none", "why": "the VM would not start"})
        self.assertFalse(summary[-1]["recorded"])
        self.assertIsNone(self.remote_file("results/%s/result.json" % h["req"]["id"]))

    def test_the_list_names_each_waiting_step_and_the_command(self):
        self.add_result("r-20261205-0531")
        th, to_s, from_s, err, box = self.start(["list"])
        text = from_s.read().decode()
        th.join(timeout=60)
        self.assertIn("r07", text)
        self.assertIn("a renewal card a person answers No to", text)
        self.assertIn("sudo auto-tony run", text)
        self.assertIn("sudo auto-tony approver", text)


INCUS_STUB = r'''#!/usr/bin/python3
import fcntl, json, os, sys, io, tarfile
log, lock, out = %(log)r, %(lock)r, %(out)r
args = sys.argv[1:]
data = b""
if "-x" in args:
    data = sys.stdin.buffer.read()
held = None
try:
    fd = os.open(lock, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        held = False
        fcntl.flock(fd, fcntl.LOCK_UN)
    except BlockingIOError:
        held = True
    os.close(fd)
except FileNotFoundError:
    pass
with open(log, "a") as f:
    f.write(json.dumps({"args": args, "stdin": len(data), "lockHeld": held}) + "\n")
if args[:1] == ["list"]:
    print(json.dumps([{"name": "derm-vm", "status": "Running"}]))
elif "run-suite.sh" in " ".join(args):
    print("[10:00:00] step r07 (tony)\x1b]0;title\x07")
elif args[-3:] == ["-C", "/root/out", "."]:
    sys.stdout.buffer.write(open(out, "rb").read())
'''


class Root(TonyBase):
    """Root's half: Tony's terminal, the VM, the lock and the marker."""

    def setUp(self):
        super().setUp()
        self.add_result("r-20261205-0531")
        self.log = self.tmp / "incus.log"
        self.lock = self.tmp / "vm.lock"
        self.marker = self.tmp / "tony.json"
        self.out_tar = self.tmp / "out.tar"
        self.out_tar.write_bytes(vm_output({"r07": 0}))
        self.incus = self.tmp / "incus"
        self.incus.write_text(INCUS_STUB % {"log": str(self.log), "lock": str(self.lock), "out": str(self.out_tar)})
        self.incus.chmod(0o755)
        self.said = io.StringIO()

    def session_cmd(self):
        return [sys.executable, "-I", str(BIN), "_session"]

    def session_env(self):
        return {"DERM_AUTO_CONFIG": str(self.cfg_path), "DERM_AUTO_NOW": os.environ["DERM_AUTO_NOW"],
                "PATH": os.environ["PATH"], "HOME": str(self.tmp)}

    def run_root(self, argv, euid=0, tty=True, answer="yes", **kw):
        return tony.root_run(self.cfg, argv, session_cmd=self.session_cmd(), session_env=self.session_env(),
                             incus=str(self.incus), lock=str(self.lock), marker=str(self.marker), euid=euid,
                             tty=tty, ask=lambda q: answer, say=self.said, **kw)

    def calls(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_only_root_at_a_terminal_starts_a_run(self):
        self.assertEqual(self.run_root(["run", "r07"], euid=1000), 2)
        self.assertEqual(self.run_root(["run", "r07"], tty=False), 2)
        self.assertEqual(self.calls(), [])
        self.assertIn("terminal", self.said.getvalue())

    def test_a_run_restores_clean_runs_the_suite_with_tony_set_and_records_it(self):
        rc = self.run_root(["run", "r07"])
        self.assertEqual(rc, 0, self.said.getvalue())
        args = [c["args"] for c in self.calls()]
        self.assertEqual(args[0], ["stop", "derm-vm", "--force"])
        self.assertEqual(args[1], ["snapshot", "restore", "derm-vm", "clean"])
        run = [a for a in args if "run-suite.sh" in " ".join(a)][0]
        self.assertIn("DERM_VM_TONY=1", run)
        self.assertEqual(run[run.index("DERM_VM_TONY=1") - 1], "--env")
        self.assertEqual(run[-1], "r07")
        x = [c for c in self.calls() if "-x" in c["args"]][0]
        self.assertGreater(x["stdin"], 0)
        # The VM's lock is held for every incus call of the run.
        self.assertTrue(all(c["lockHeld"] for c in self.calls()), self.calls())
        self.assertFalse(self.marker.exists())
        results = tony.load_results(self.results)
        t = [r for r in results.values() if r.get("tony")]
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0]["steps"]["r07"]["result"], "pass")
        # The VM's control characters never reach Tony's terminal.
        self.assertNotIn("\x1b", self.said.getvalue())
        self.assertIn("step r07", self.said.getvalue())

    def test_r07_names_the_approver_for_a_second_terminal(self):
        self.run_root(["run", "r07"])
        self.assertIn("sudo auto-tony approver", self.said.getvalue())

    def test_a_header_that_is_not_a_tony_request_is_refused_before_incus_runs(self):
        fake = self.tmp / "fake-session"
        req = {"id": "r-20261205-0700", "commit": self.c2, "branch": "lane/acct-A4", "suiteRef": self.c2,
               "suiteBranch": "lane/acct-A4", "steps": ["r07"]}
        fake.write_text("#!/bin/sh\nprintf '%%s\\n' '%s'\ncat >/dev/null\n" %
                        json.dumps({"ok": True, "req": req, "tar": 0, "endsSignin": [], "approver": []}))
        fake.chmod(0o755)
        rc = tony.root_run(self.cfg, ["run", "r07"], session_cmd=[str(fake)], session_env=self.session_env(),
                           incus=str(self.incus), lock=str(self.lock), marker=str(self.marker), euid=0, tty=True,
                           ask=lambda q: "yes", say=self.said)
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn("refused", self.said.getvalue())

    def test_a_second_run_while_one_holds_the_marker_is_refused(self):
        self.marker.write_text(json.dumps({"pid": os.getpid(), "id": "t-20261205-0700"}))
        self.assertEqual(self.run_root(["run", "r07"]), 1)
        self.assertEqual(self.calls(), [])
        self.assertIn("another auto-tony run", self.said.getvalue())

    def test_a_stale_marker_of_a_dead_process_does_not_block(self):
        p = subprocess.Popen(["true"])
        p.wait()
        self.marker.write_text(json.dumps({"pid": p.pid, "id": "t-20261205-0700"}))
        self.assertEqual(self.run_root(["run", "r07"]), 0, self.said.getvalue())

    def test_the_vm_busy_under_its_root_lock_refuses_without_running(self):
        fd = os.open(self.lock, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            self.assertEqual(self.run_root(["run", "r07"], lock_wait=0), 1)
        finally:
            os.close(fd)
        self.assertEqual(self.calls(), [])

    def test_no_vm_network_rules_no_run(self):
        os.unlink(self.cfg["net_marker"])
        self.assertEqual(self.run_root(["run", "r07"]), 1)
        self.assertEqual(self.calls(), [])
        self.assertIn("network rules", self.said.getvalue())

    def test_a_sign_in_ender_runs_only_on_a_typed_yes(self):
        self.assertEqual(self.run_root(["run", "r11"], answer="y"), 1)
        self.assertEqual(self.calls(), [])
        self.assertEqual([r for r in tony.load_results(self.results).values() if r.get("tony")], [])
        self.out_tar.write_bytes(vm_output({"r11": 0}))
        self.assertEqual(self.run_root(["run", "r11"], answer="yes"), 0, self.said.getvalue())
        self.assertIn("T4", self.said.getvalue())

    def test_the_list_runs_as_derm_auto_and_prints_it(self):
        rc = tony.root_list(self.cfg, session_cmd=self.session_cmd(), session_env=self.session_env(), euid=0,
                            say=self.said)
        self.assertEqual(rc, 0)
        self.assertIn("r07", self.said.getvalue())

    def test_the_session_runs_as_derm_auto_with_its_deploy_key_and_nothing_else(self):
        cmd, env = tony.session_command({"root": "/var/lib/derm-auto", "user": "derm-auto"})
        self.assertEqual(cmd[:4], ["/usr/sbin/runuser", "-u", "derm-auto", "--"])
        self.assertEqual(cmd[4:6], ["/usr/bin/env", "-i"])
        self.assertEqual(cmd[-2:], [str(Path(tony.__file__).resolve().parents[2] / "bin" / "auto-tony"), "_session"])
        unit = (AUTO / "units" / "derm-auto-worker.service").read_text()
        ssh = [x for x in cmd if x.startswith("GIT_SSH_COMMAND=")][0]
        self.assertIn('Environment="%s"' % ssh, unit)
        self.assertEqual(env, {})

    def test_roots_config_is_never_taken_from_the_environment(self):
        seen = []

        def spy(path=vmhelper.ROOT_CONFIG):
            seen.append(path)
            return {"vm": "derm-vm"}
        with mock.patch.object(vmhelper, "load_root_cfg", spy), \
                mock.patch.dict(os.environ, {"DERM_AUTO_CONFIG": "/tmp/evil.json"}):
            cfg = tony.root_cfg()
        self.assertEqual(seen, [vmhelper.ROOT_CONFIG])
        self.assertEqual(cfg["results"], "/var/lib/derm-auto/results")


class Approver(TonyBase):
    def setUp(self):
        super().setUp()
        self.marker = self.tmp / "tony.json"
        self.log = self.tmp / "incus.log"
        self.incus = self.tmp / "incus"
        self.incus.write_text("#!/bin/sh\necho \"$*\" >>%s\nif [ \"$4\" = /usr/bin/id ]; then echo 1001; fi\nexit 0\n"
                              % self.log)
        self.incus.chmod(0o755)
        self.said = io.StringIO()

    def run_approver(self, **kw):
        got = []
        rc = tony.root_approver(self.cfg, incus=str(self.incus), marker=str(self.marker), euid=0, tty=True,
                                say=self.said, execv=lambda p, a: got.append((p, a)) or 0, poll=0, **kw)
        return rc, got

    def test_no_auto_tony_run_no_approver(self):
        rc, got = self.run_approver()
        self.assertEqual(rc, 1)
        self.assertEqual(got, [])
        self.assertIn("no auto-tony run", self.said.getvalue())

    def test_the_approver_is_derms_own_in_the_vm_as_the_person_at_a_terminal(self):
        self.marker.write_text(json.dumps({"pid": os.getpid(), "id": "t-20261205-0700"}))
        rc, got = self.run_approver()
        self.assertEqual(rc, 0, self.said.getvalue())
        path, argv = got[0]
        self.assertEqual(path, str(self.incus))
        self.assertEqual(argv[1:5], ["exec", "-t", "derm-vm", "--"])
        self.assertEqual(argv[5:9], ["/usr/sbin/runuser", "-u", "tester", "--"])
        self.assertIn("XDG_RUNTIME_DIR=/run/user/1001", argv)
        self.assertEqual(argv[-3:], ["/usr/local/bin/derm", "watch", "--approve"])

    def test_only_root_at_a_terminal(self):
        self.marker.write_text(json.dumps({"pid": os.getpid(), "id": "t-20261205-0700"}))
        got = []
        rc = tony.root_approver(self.cfg, incus=str(self.incus), marker=str(self.marker), euid=0, tty=False,
                                say=self.said, execv=lambda p, a: got.append(a), poll=0)
        self.assertEqual((rc, got), (2, []))


class WatcherAlert(TonyBase):
    """3.8 row 11: one ntfy alert listing the waiting steps and the command,
    at most once per 6 hours, one when none wait."""

    def setUp(self):
        super().setUp()
        self.secret("ntfy-topic", "derm-" + "Qx7" * 13)

    def test_the_watcher_asks_for_the_line_with_the_waiting_steps(self):
        self.add_result("r-20261205-0531")
        sent = []
        watch.run_check(watch.load_cfg(), health=lambda cfg: [], probe=lambda k: False,
                        alert=lambda key, line, **kw: sent.append((key, line, kw)))
        t = [s for s in sent if s[0] == "tony-steps"]
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0][1], tony.alert_line(WAITING_REAL))
        self.assertNotEqual(t[0][2].get("priority"), "urgent")

    def test_sent_once_per_6_hours_and_cleared_once_when_none_wait(self):
        self.add_result("r-20261205-0531")
        with NtfyServer() as srv:
            self.write_cfg(ntfy_base=srv.url, ci_api="")
            for _ in range(3):
                self.set_now(self.now + timedelta(minutes=5))
                tony.alert_waiting(tony.load_cfg(), self.results, watch._default_alert)
            self.assertEqual(len(srv.messages()), 1)
            self.set_now(self.now + timedelta(hours=6))
            tony.alert_waiting(tony.load_cfg(), self.results, watch._default_alert)
            self.assertEqual(len(srv.messages()), 2)
            m = srv.messages()[0]
            self.assertEqual(m["message"], tony.alert_line(WAITING_REAL))
            self.assertEqual(m["priority"], "default")
            # Tony ran every step: one clearing line, then nothing.
            shutil.rmtree(self.results / "results" / "r-20261205-0531")
            for _ in range(2):
                tony.alert_waiting(tony.load_cfg(), self.results, watch._default_alert)
            self.assertEqual([x["message"] for x in srv.messages()][2:], ["derm: no tony steps wait"])


class Install(unittest.TestCase):
    def test_setup_links_auto_tony_and_undo_removes_the_link(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(["bash", str(AUTO / "rig-setup.sh"), "--no-system", "--prefix=" + d, "--only", "host"],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            link = Path(d) / "usr/local/bin/auto-tony"
            self.assertEqual(os.readlink(link), "/usr/local/lib/derm-auto/bin/auto-tony")
            self.assertTrue((Path(d) / "usr/local/lib/derm-auto/bin/auto-tony").exists())
            p = subprocess.run(["bash", str(AUTO / "rig-undo.sh"), "--no-system", "--prefix=" + d],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertFalse(os.path.lexists(link))

    def test_the_root_helper_never_sets_tony(self):
        """auto-vm's verbs are unchanged: no verb or argument turns on the
        tony steps (only auto-tony's own root run does)."""
        for bad in (["run-suite", "r07", "--tony"], ["run-suite", "r07", "DERM_VM_TONY=1"]):
            with self.assertRaises(vmhelper.Refused):
                vmhelper.parse(bad)
        self.assertNotIn("DERM_VM_TONY", (AUTO / "lib" / "autolib" / "vmhelper.py").read_text())
        self.assertNotIn("DERM_VM_TONY", (AUTO / "lib" / "autolib" / "worker.py").read_text())


if __name__ == "__main__":
    unittest.main()
