"""auto-worker (plan 3.4, 3.7 rows 2, 4, 5, 6, 10, 11, 23): pull, the ref check
(R8), restore, run, scrub, triage, hold on a limit; never a pull request ref,
never repository code on the host."""

import json
import unittest
from pathlib import Path

from helpers import AutoCase, LIMITS, git
from autolib import worker, limits


class FakeVm:
    """Records what the worker asks of Incus; `outcomes` maps a step to
    (rc, log text)."""

    def __init__(self, outcomes=None):
        self.calls = []
        self.outcomes = outcomes or {}
        self.out_dir = None

    def restore(self, snap):
        self.calls.append(("restore", snap))

    def start(self):
        self.calls.append(("start",))

    def push_tree(self, src, dest):
        self.calls.append(("push", str(src), dest))

    def run_suite(self, steps, out_dir, timeout):
        self.calls.append(("run", tuple(steps)))
        out = Path(out_dir)
        res = {}
        for s in steps:
            rc, log = self.outcomes.get(s, (0, "PASS " + s))
            (out / "steps").mkdir(parents=True, exist_ok=True)
            (out / "steps" / (s + ".log")).write_text(log)
            res[s] = {"rc": rc, "turns": 1}
        (out / "result.json").write_text(json.dumps({"steps": res}))

    def stop(self):
        self.calls.append(("stop",))


class WorkerBase(AutoCase):
    def setUp(self):
        super().setUp()
        # A stand-in of aetiusgular/derm: two branches and a pull request ref.
        self.derm = self.tmp / "derm.git"
        git(self.tmp, "init", "-q", "--bare", "-b", "main", str(self.derm))
        src = self.tmp / "dermsrc"
        git(self.tmp, "init", "-q", "-b", "main", str(src))
        for k, v in (("user.name", "t"), ("user.email", "t@example.invalid")):
            git(src, "config", k, v)
        (src / "tests" / "vm").mkdir(parents=True)
        (src / "tests" / "vm" / "run-suite.sh").write_text("#!/bin/sh\n")
        (src / "a").write_text("1")
        git(src, "add", "-A")
        git(src, "commit", "-qm", "one")
        self.c1 = git(src, "rev-parse", "HEAD").strip()
        git(src, "checkout", "-qb", "integration/acct-p2")
        (src / "a").write_text("2")
        git(src, "commit", "-qam", "two")
        self.c2 = git(src, "rev-parse", "HEAD").strip()
        git(src, "checkout", "-qb", "fork-pr")
        (src / "a").write_text("evil")
        git(src, "commit", "-qam", "pr")
        self.cpr = git(src, "rev-parse", "HEAD").strip()
        git(src, "remote", "add", "origin", str(self.derm))
        git(src, "push", "-q", "origin", "main", "integration/acct-p2")
        git(src, "push", "-q", "origin", "fork-pr:refs/pull/7/head")
        self.write_cfg(derm_url=str(self.derm))

    def req(self, rid, commit=None, branch="integration/acct-p2", steps=("r02",), harnesses=("claude-code",)):
        r = {"id": rid, "commit": commit or self.c2, "branch": branch, "suiteRef": self.c2,
             "suiteBranch": "integration/acct-p2", "steps": list(steps), "harnesses": list(harnesses)}
        (self.results / "queue" / (rid + ".json")).write_text(json.dumps(r))
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "req")
        git(self.results, "push", "-q")
        return r


class Worker(WorkerBase):
    def test_a_commit_on_a_branch_passes_the_ref_check(self):
        self.assertTrue(worker.ref_ok(worker.load_cfg(), "integration/acct-p2", self.c2))
        self.assertTrue(worker.ref_ok(worker.load_cfg(), "integration/acct-p2", self.c1))

    def test_a_pull_request_ref_or_an_unreachable_commit_is_refused(self):
        cfg = worker.load_cfg()
        self.assertFalse(worker.ref_ok(cfg, "integration/acct-p2", self.cpr))
        self.assertFalse(worker.ref_ok(cfg, "refs/pull/7/head", self.cpr))
        self.assertFalse(worker.ref_ok(cfg, "pull/7/head", self.cpr))
        self.assertFalse(worker.ref_ok(cfg, "main", self.c2))

    def test_a_malformed_request_is_refused(self):
        for bad in [{"id": "../x"}, {"id": "r1", "commit": "HEAD", "branch": "main", "steps": ["r02"]},
                    {"id": "r1", "commit": "a" * 40, "branch": "-oops", "steps": ["r02"]},
                    {"id": "r1", "commit": "a" * 40, "branch": "main", "steps": ["../../etc/x"]}]:
            self.assertNotEqual(worker.validate(bad), [], json.dumps(bad))

    def test_a_refused_request_runs_nothing_and_says_why(self):
        self.req("r-20261204-0001", commit=self.cpr)
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [])
        res = json.loads(self.remote_file("results/r-20261204-0001/result.json"))
        self.assertEqual(res["status"], "refused")

    def test_a_passing_run_restores_first_and_pushes_scrubbed_results(self):
        self.req("r-20261204-0002")
        vm = FakeVm({"r02": (0, "PASS r02 token=supersecret")})
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls[0], ("restore", "clean"))
        res = json.loads(self.remote_file("results/r-20261204-0002/result.json"))
        self.assertEqual(res["status"], "done")
        self.assertEqual(res["steps"]["r02"]["result"], "pass")
        log = self.remote_file("results/r-20261204-0002/steps/r02.log")
        self.assertNotIn("supersecret", log)
        self.assertIsNone(self.remote_file("queue/r-20261204-0002.json"))

    def test_a_failed_step_gets_its_triage(self):
        self.req("r-20261204-0003")
        vm = FakeVm({"r02": (1, "FAIL r02: No space left on device")})
        worker.run_once(worker.load_cfg(), vm, jev_mode="shadow")
        tri = json.loads(self.remote_file("results/r-20261204-0003/triage/r02.json"))
        self.assertEqual(tri["verdict"], "env")

    def test_a_usage_limit_holds_the_request_unchanged_and_is_no_failure(self):
        r = self.req("r-20261204-0004")
        vm = FakeVm({"r02": (1, (LIMITS / "claude-code-5h.txt").read_text())})
        worker.run_once(worker.load_cfg(), vm)
        held = self.remote_file("queue/held/r-20261204-0004.json")
        self.assertEqual(json.loads(held), r)
        self.assertIsNone(self.remote_file("results/r-20261204-0004/result.json"))
        store = limits.Store(Path(self.cfg["root"]) / "limits.json")
        self.assertEqual(store.kinds(), ["claude-code"])
        self.assertEqual(json.loads(self.remote_file("state.json"))["waitsFor"],
                         ["limit:claude-code:2026-12-04T15:00:00Z"])

    def test_a_request_needing_a_limited_harness_is_held_before_it_runs(self):
        limits.Store(Path(self.cfg["root"]) / "limits.json").open("claude-code", None, self.now)
        self.req("r-20261204-0005")
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [])
        self.assertIsNotNone(self.remote_file("queue/held/r-20261204-0005.json"))

    def test_a_pi_only_request_runs_while_claude_code_is_limited(self):
        limits.Store(Path(self.cfg["root"]) / "limits.json").open("claude-code", None, self.now)
        self.req("r-20261204-0006", harnesses=("pi",))
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertIn(("run", ("r02",)), vm.calls)

    def test_the_daily_test_turn_cap_holds_a_run_in_the_queue(self):
        self.write_cfg(budget={"test_turns_per_day": 0})
        self.req("r-20261204-0007")
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [])
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0007.json"))

    def test_a_run_cut_off_mid_way_is_redone_from_its_start(self):
        self.req("r-20261204-0008")

        class Dies(FakeVm):
            def run_suite(self, *a, **k):
                raise KeyboardInterrupt  # the reboot, as far as this process sees

        with self.assertRaises(KeyboardInterrupt):
            worker.run_once(worker.load_cfg(), Dies())
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0008.json"))
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls[0], ("restore", "clean"))
        self.assertEqual(json.loads(self.remote_file("results/r-20261204-0008/result.json"))["status"], "done")

    def test_the_suite_is_taken_from_the_named_commit_and_runs_in_the_vm_not_here(self):
        self.req("r-20261204-0009")
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        pushes = [c for c in vm.calls if c[0] == "push"]
        self.assertEqual({p[2] for p in pushes}, {"/root/derm-src", "/root/derm-suite"})


if __name__ == "__main__":
    unittest.main()


class Traces(WorkerBase):
    """auto-traces (3.7 row 19, AC-9 on, R35): Pi-on-Qwen traces kept on the
    rig, scrubbed, never pushed."""

    def test_pi_traces_are_kept_scrubbed_on_the_rig_and_not_pushed(self):
        self.req("r-20261204-0010", harnesses=("pi",))

        class WithTraces(FakeVm):
            def run_suite(self, steps, out_dir, timeout):
                super().run_suite(steps, out_dir, timeout)
                (Path(out_dir) / "pi-traces").mkdir()
                (Path(out_dir) / "pi-traces" / "r02.jsonl").write_text('{"m":"hi","key":"token=abc123"}\n')

        worker.run_once(worker.load_cfg(), WithTraces())
        kept = list((Path(self.cfg["root"]) / "traces").rglob("r02.jsonl"))
        self.assertEqual(len(kept), 1)
        self.assertNotIn("abc123", kept[0].read_text())
        self.assertIsNone(self.remote_file("results/r-20261204-0010/pi-traces/r02.jsonl"))
