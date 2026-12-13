"""auto-worker (plan 3.4, 3.7 rows 2, 4, 5, 6, 10, 11, 23): pull, the ref check
(R8), restore, run, scrub, triage, hold on a limit; never a pull request ref,
never repository code on the host."""

import json
import os
import unittest
from pathlib import Path
from unittest import mock

from helpers import AutoCase, LIMITS, git
from autolib import worker, limits
from standins.http import LlamaServer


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
        (src / "tests" / "vm" / "steps").mkdir()
        (src / "tests" / "vm" / "steps" / "ORDER").write_text("# order\nr02\nr03\n")
        (src / "tests" / "vm" / "steps" / "r02.sh").write_text("# tag: auto\n# harness: claude-code\n")
        (src / "tests" / "vm" / "steps" / "r05.sh").write_text("# tag: auto\n# harness: pi\n")
        (src / "tests" / "vm" / "steps" / "r05q.sh").write_text("# tag: auto\n# harness: pi\n# qwen: yes\n")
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
             "suiteBranch": "integration/acct-p2", "steps": steps if isinstance(steps, str) else list(steps),
             "harnesses": list(harnesses)}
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
        # The step's own header names its harness (the review's finding 6a).
        self.req("r-20261204-0006", steps=("r05",), harnesses=("pi",))
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertIn(("run", ("r05",)), vm.calls)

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


class Links(WorkerBase):
    """A symbolic link committed to the results repository (anyone who can
    push to it) must not make the worker read, delete or write outside it;
    and ids take ASCII digits only."""

    def push_link(self, path, target):
        """A pusher replaces `path` in the remote with a link to `target`."""
        c = self.tmp / "pusher"
        if not c.exists():
            git(self.tmp, "clone", "-q", str(self.remote), str(c))
            for k, v in (("user.name", "p"), ("user.email", "p@example.invalid")):
                git(c, "config", k, v)
        git(c, "pull", "-q")
        dest = c / path
        if dest.is_dir() and not dest.is_symlink():
            git(c, "rm", "-rq", path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.symlink_to(target)
        git(c, "add", "-A")
        git(c, "commit", "-qm", "a link")
        git(c, "push", "-q")

    def state(self):
        var = self.tmp / "var"
        for n in ("budget.json", "limits.json", "machine.json"):
            (var / n).write_text("{}")
        return sorted(p.name for p in var.iterdir() if p.is_file())

    def test_a_linked_queue_deletes_nothing_outside_the_repository(self):
        before = self.state()
        self.push_link("queue", str(self.tmp / "var"))
        for _ in range(3):
            vm = FakeVm()
            try:
                worker.run_once(worker.load_cfg(), vm)
            except Exception:  # noqa: BLE001 - a refusal may end the run; nothing may be deleted
                pass
            self.assertEqual(vm.calls, [])
        # The state files; the run's own results.lock is not one.
        self.assertEqual(sorted(p.name for p in (self.tmp / "var").glob("*.json")), [n for n in before if n.endswith(".json")])

    def test_the_rig_clone_checks_links_out_as_plain_files(self):
        self.push_link("queue/r-20261204-0009.json", str(self.tmp / "var" / "budget.json"))
        self.state()
        worker.run_once(worker.load_cfg(), FakeVm())
        self.assertEqual(git(self.results, "config", "core.symlinks").strip(), "false")
        self.assertTrue((self.tmp / "var" / "budget.json").exists())

    def test_a_link_checked_out_before_the_fix_is_still_refused(self):
        # The clone took the link while core.symlinks was still true.
        self.push_link("queue", str(self.tmp / "var"))
        git(self.results, "pull", "-q")
        self.assertTrue((self.results / "queue").is_symlink())
        before = self.state()
        with mock.patch.object(worker, "sync"):
            with self.assertRaises(worker.LinkError):
                worker._take(worker.load_cfg(), None)
        self.assertEqual(sorted(p.name for p in (self.tmp / "var").iterdir() if p.is_file()), before)

    def test_a_linked_request_file_is_refused_unread_and_kept(self):
        target = self.tmp / "var" / "budget.json"
        self.state()
        (self.results / "queue" / "r-20261204-0010.json").symlink_to(target)
        with mock.patch.object(worker, "sync"):
            with self.assertRaises(worker.LinkError):
                worker._take(worker.load_cfg(), None)
        self.assertTrue(target.exists())

    def test_a_linked_results_folder_is_not_written_through(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (self.results / "results").mkdir(exist_ok=True)
        (self.results / "results" / "r-20261204-0011").symlink_to(outside)
        with self.assertRaises(worker.LinkError):
            worker._write_result(self.results, "r-20261204-0011", {"id": "r-20261204-0011", "status": "refused"})
        self.assertEqual(list(outside.iterdir()), [])
        (self.results / "results" / "r-20261204-0011").unlink()
        os.rmdir(self.results / "results")
        (self.results / "results").symlink_to(outside)
        with self.assertRaises(worker.LinkError):
            worker._write_result(self.results, "r-20261204-0012", {"id": "r-20261204-0012", "status": "refused"})
        self.assertEqual(list(outside.iterdir()), [])

    def test_ids_take_ascii_digits_only(self):
        arabic = "".join(chr(0x0660 + int(c)) for c in "20261204")
        self.assertFalse(worker.ID.match("r-%s-0001" % arabic))
        self.assertFalse(worker.TONY_ID.match("t-%s-0001" % arabic))
        self.assertTrue(worker.ID.match("r-20261204-0001-r1"))
        self.assertTrue(worker.TONY_ID.match("t-20261204-0001-2"))


class Wall(WorkerBase):
    """Review W-1: one wall right after every sync, before any file
    operation: a committed link anywhere (git ls-files mode 120000), or a
    link or wrong kind under the paths the rig touches, refuses the clone.
    The per-call checks stay as a second wall. W-2: a plain file where a
    folder belongs is a LinkError too."""

    push_link = Links.push_link

    def outside(self):
        d = self.tmp / "outside"
        d.mkdir(exist_ok=True)
        (d / "inflight.json").write_text(json.dumps(self.req_body("r-20261204-0020")))
        (d / "known_hosts").write_text("github.com ssh-ed25519 AAAA\n")
        return d

    def req_body(self, rid):
        return {"id": rid, "commit": self.c2, "branch": "integration/acct-p2", "suiteRef": self.c2,
                "suiteBranch": "integration/acct-p2", "steps": ["r02"], "harnesses": ["claude-code"]}

    def snapshot(self, d):
        return sorted((str(x.relative_to(d)), x.read_bytes()) for x in Path(d).rglob("*") if x.is_file())

    def refused_run(self, **kw):
        vm = FakeVm()
        self.assertIsNone(worker.run_once(worker.load_cfg(), vm, **kw))
        self.assertEqual(vm.calls, [])

    def test_w1_a_linked_queue_held_moves_nothing_either_way(self):
        out = self.outside()
        before = self.snapshot(out)
        self.req("r-20261204-0021")
        self.push_link("queue/held", str(out))
        self.refused_run()
        self.assertEqual(self.snapshot(out), before)

    def test_w1_release_qwen_checks_the_wall_before_it_reads_queue_held(self):
        out = self.outside()
        before = self.snapshot(out)
        self.push_link("queue/held", str(out))
        git(self.results, "pull", "-q")  # the clone took the link before any wall
        with self.assertRaises(worker.LinkError):
            worker.release_qwen(worker.load_cfg())
        self.assertEqual(self.snapshot(out), before)

    def test_w1_a_linked_labels_folder_is_not_written(self):
        out = self.outside()
        before = self.snapshot(out)
        self.push_link("labels", str(out))
        self.refused_run(jev_mode="shadow")
        self.assertEqual(self.snapshot(out), before)

    def test_w1_a_linked_decisions_jsonl_is_not_appended_to(self):
        out = self.outside()
        before = self.snapshot(out)
        self.req("r-20261204-0022")
        self.push_link("decisions.jsonl", str(out / "known_hosts"))
        self.refused_run()
        self.assertEqual(self.snapshot(out), before)

    def test_w1_any_committed_link_refuses_the_clone(self):
        self.req("r-20261204-0023")
        self.push_link("notes/anything", "/etc/passwd")
        self.refused_run()
        with self.assertRaises(worker.LinkError) as e:
            worker.wall(self.results)
        self.assertIn("notes/anything", str(e.exception))

    def test_w1_a_wrong_kind_where_the_rig_reads_or_writes_refuses_the_clone(self):
        for path, make in (
            ("decisions.jsonl", lambda p: p.mkdir()),
            ("labels", lambda p: p.write_text("x")),
            ("queue/held", lambda p: (p.rmdir() if p.is_dir() else None, p.write_text("x"))),
        ):
            with self.subTest(path=path):
                target = self.results / path
                if target.is_dir() and path != "queue/held":
                    continue
                if target.exists() and target.is_file():
                    target.unlink()
                if path == "queue/held":
                    for f in target.iterdir():
                        f.unlink()
                make(target)
                with self.assertRaises(worker.LinkError):
                    worker.wall(self.results)
                if target.is_dir():
                    target.rmdir()
                else:
                    target.unlink()
                if path == "queue/held":
                    target.mkdir()

    def test_w2_a_plain_file_where_a_folder_belongs_is_a_link_error_not_silence(self):
        q = self.results / "queue"
        for f in sorted(q.rglob("*"), reverse=True):
            f.rmdir() if f.is_dir() else f.unlink()
        q.rmdir()
        q.write_text("/var/lib/derm-auto\n")
        with mock.patch.object(worker, "sync"):
            with self.assertRaises(worker.LinkError):
                worker._take(worker.load_cfg(), None)
        r = self.results / "results"
        r.write_text("/var/lib/derm-auto\n")
        with self.assertRaises(worker.LinkError):
            worker._write_result(self.results, "r-20261204-0024", {"id": "r-20261204-0024"})

    def test_w1_auto_tony_records_nothing_through_a_linked_results(self):
        from autolib import tony
        out = self.outside()
        before = self.snapshot(out)
        self.push_link("results/t-20261204-0001", str(out))
        got = tony.record(worker.load_cfg(), {"id": "t-20261204-0001", "from": "r-20261204-0001"},
                          self.tmp / "no-such.tar", "2026-12-04T10:00:00Z")
        self.assertFalse(got["recorded"])
        self.assertIn("link", got["why"])
        self.assertEqual(self.snapshot(out), before)

    def test_w1_auto_tony_lists_nothing_through_a_link(self):
        from autolib import tony
        import io
        out = self.outside()
        (out / "result.json").write_text(json.dumps({"id": "r-20261204-0030", "status": "done", "steps": {}}))
        self.push_link("results/r-20261204-0030", str(out))
        buf = io.BytesIO()
        self.assertEqual(tony.list_text(worker.load_cfg(), buf), 1)
        self.assertIn(b"link", buf.getvalue())

    def test_w1_the_watcher_does_nothing_with_the_repository_past_the_wall(self):
        from autolib import watch
        out = self.outside()
        before = self.snapshot(out)
        self.push_link("heartbeat", str(out))
        self.assertIsNone(watch.run_check(watch.load_cfg(), health=lambda cfg: [], probe=lambda k: False))
        self.assertEqual(self.snapshot(out), before)


class WallFirst(WorkerBase):
    """Review A-1: the wall also stands before ensure_results' first look at
    the clone, and a watcher whose sync failed for any other reason does no
    repository work on the tree the last run left."""

    def test_a1_ensure_results_walls_the_rig_clone_before_it_looks(self):
        from autolib import common
        outside = self.tmp / "outside"
        outside.mkdir()
        (self.results / "state.json").unlink()
        for f in (self.results / "queue" / "held").iterdir():
            f.unlink()
        (self.results / "queue" / "held").rmdir()
        (self.results / "queue" / "held").symlink_to(outside)
        with self.assertRaises(common.LinkError):
            common.ensure_results(worker.load_cfg())
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((self.results / "state.json").exists())

    def test_a1_a_watcher_whose_sync_failed_does_no_repository_work(self):
        from autolib import watch

        def never(*a, **k):
            raise AssertionError("repository work after a failed sync")

        with mock.patch.object(watch, "sync", side_effect=RuntimeError("fetch failed")), \
                mock.patch.object(watch.state, "read", never), \
                mock.patch.object(watch.limits, "check", never), \
                mock.patch.object(watch, "_vm_results", never), \
                mock.patch.object(watch, "fire", never):
            sent = []
            watch.run_check(watch.load_cfg(), health=lambda cfg: [], probe=lambda k: False,
                            alert=lambda key, line, *a, **k: sent.append(key))
        self.assertNotIn("state-bad", sent)
        self.assertFalse((self.results / "heartbeat" / "rig.json").exists())


class FreshClone(WorkerBase):
    """Review W16-2: a fresh clone takes links as plain files and is walled
    before any seeding; and the manual CLIs wall the tree before they read."""

    def test_w16_2_a_fresh_clone_is_walled_before_it_seeds(self):
        from autolib import common
        outside = self.tmp / "outside"
        outside.mkdir()
        c = self.tmp / "pusher"
        git(self.tmp, "clone", "-q", str(self.remote), str(c))
        for k, v in (("user.name", "p"), ("user.email", "p@example.invalid")):
            git(c, "config", k, v)
        git(c, "rm", "-q", "state.json")
        git(c, "rm", "-rq", "queue")
        (c / "queue").symlink_to(outside)
        git(c, "add", "-A")
        git(c, "commit", "-qm", "no state, a linked queue")
        git(c, "push", "-q")
        fresh = self.tmp / "var" / "results-fresh"
        # The stand-in remote, never the default on GitHub.
        self.write_cfg(results=str(fresh), results_remote=str(self.remote))
        with self.assertRaises(common.LinkError):
            common.ensure_results(worker.load_cfg())
        self.assertEqual(git(fresh, "config", "core.symlinks").strip(), "false")
        self.assertFalse((fresh / "queue").is_symlink())
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((fresh / "state.json").exists())

    def test_nit_the_manual_clis_wall_the_tree_before_they_read(self):
        from autolib import labels, state
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "mode.json").write_text(json.dumps({"mode": "on"}))
        for f in (self.results / "labels").iterdir() if (self.results / "labels").exists() else []:
            f.unlink()
        if (self.results / "labels").exists():
            (self.results / "labels").rmdir()
        (self.results / "labels").symlink_to(outside)
        with self.assertRaises(worker.LinkError):
            labels.main(["mode"])
        for cmd in (["check"], ["write", str(outside / "mode.json")]):
            with self.subTest(cmd=cmd):
                with self.assertRaises(worker.LinkError):
                    state.main(["--repo", str(self.results), *cmd])
        self.assertEqual(sorted(p.name for p in outside.iterdir()), ["mode.json"])


class StepCodes(WorkerBase):
    """tests/vm/README.md: 77 tony, 78 needs, 79 waiting for Qwen. None of them
    is a failure, and none goes to triage."""

    def _run(self, rid, outcomes, steps, harnesses=("claude-code",)):
        self.req(rid, steps=steps, harnesses=harnesses)
        worker.run_once(worker.load_cfg(), FakeVm(outcomes), jev_mode="shadow")
        return json.loads(self.remote_file("results/%s/result.json" % rid))

    def test_a_tony_step_is_recorded_tony_and_not_triaged(self):
        res = self._run("r-20261204-0101", {"r07": (77, "TONY: a card a person answers")}, ("r07",))
        self.assertEqual(res["steps"]["r07"]["result"], "tony")
        self.assertIsNone(self.remote_file("results/r-20261204-0101/triage/r07.json"))

    def test_a_step_whose_feature_is_not_built_is_recorded_needs_and_not_triaged(self):
        res = self._run("r-20261204-0102", {"ba03": (78, "NEEDS: acct-A4")}, ("ba03",))
        self.assertEqual(res["steps"]["ba03"]["result"], "needs")
        self.assertIsNone(self.remote_file("results/r-20261204-0102/triage/ba03.json"))

    def test_a_qwen_step_that_found_llama_swap_down_waits_held_and_is_not_triaged(self):
        res = self._run("r-20261204-0103", {"r05q": (79, "WAITING: llama-swap is down")}, ("r02", "r05q"),
                        harnesses=("claude-code", "pi"))
        self.assertEqual(res["steps"]["r05q"]["result"], "waiting")
        self.assertEqual(res["steps"]["r02"]["result"], "pass")
        self.assertIsNone(self.remote_file("results/r-20261204-0103/triage/r05q.json"))
        again = json.loads(self.remote_file("queue/held/r-20261204-0103-q2.json"))
        self.assertEqual(again["steps"], ["r05q"])
        self.assertIn("qwen", again["harnesses"])
        self.assertIsNone(self.remote_file("queue/r-20261204-0103-q2.json"))

    def test_a_held_qwen_request_goes_back_to_the_queue_only_when_llama_swap_answers(self):
        with LlamaServer() as llama:
            self.write_cfg(derm_url=str(self.derm), vm_llama_url=llama.url)
            self._run("r-20261204-0104", {"r05q": (79, "WAITING")}, ("r05q",), harnesses=("pi",))
            llama.replies.append((503, {}, {}))
            self.assertEqual(worker.release_qwen(worker.load_cfg()), [])
            self.assertIsNotNone(self.remote_file("queue/held/r-20261204-0104-q2.json"))
            self.assertEqual(worker.release_qwen(worker.load_cfg()), ["r-20261204-0104-q2"])
            self.assertIsNotNone(self.remote_file("queue/r-20261204-0104-q2.json"))

    def test_the_order_file_gives_ids_and_skips_comments(self):
        order = worker.suite_order("r01\n# a comment\n\nr02\nba05\n../x\n")
        self.assertEqual(order, ["r01", "r02", "ba05"])

    def test_a_request_for_all_steps_runs_the_suites_order_at_its_suite_ref(self):
        self.req("r-20261204-0105", steps="all")
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertIn(("run", ("r02", "r03")), vm.calls)
        res = json.loads(self.remote_file("results/r-20261204-0105/result.json"))
        self.assertEqual(sorted(res["steps"]), ["r02", "r03"])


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


if __name__ == "__main__":
    unittest.main()


class CleanPrev(WorkerBase):
    """3.8 row 8: the VM's `clean` will not restore: the run takes
    `clean-prev`, Tony is told once, and once when `clean` works again; with
    both gone the queue waits (MachineError). Found reading the code for the
    `clean`-deleted drill: the worker never tried `clean-prev`."""

    class NoClean(FakeVm):
        def restore(self, snap):
            self.calls.append(("restore", snap))
            if snap == "clean":
                raise RuntimeError("snapshot clean not found")

    def test_a_missing_clean_runs_on_clean_prev_and_alerts_once_then_clears(self):
        from unittest import mock
        sent = []
        with mock.patch.object(worker, "_alert", lambda k, line, priority="default", clear=False:
                               sent.append((k, clear)) or True):
            for rid in ("r-20261204-0101", "r-20261204-0102"):
                self.req(rid)
                vm = self.NoClean()
                worker.run_once(worker.load_cfg(), vm)
                self.assertEqual(vm.calls[:2], [("restore", "clean"), ("restore", "clean-prev")])
                self.assertEqual(json.loads(self.remote_file("results/%s/result.json" % rid))["status"], "done")
            self.assertEqual(sent, [("vm-clean", False)])
            self.req("r-20261204-0103")
            worker.run_once(worker.load_cfg(), FakeVm())
            self.assertEqual(sent, [("vm-clean", False), ("vm-clean", True)])

    def test_both_snapshots_gone_the_queue_waits(self):
        class NoSnaps(FakeVm):
            def restore(self, snap):
                self.calls.append(("restore", snap))
                raise RuntimeError("snapshot %s not found" % snap)
        from unittest import mock
        with mock.patch.object(worker, "_alert", lambda *a, **k: True):
            self.req("r-20261204-0104")
            vm = NoSnaps()
            worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [("restore", "clean"), ("restore", "clean-prev")])
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0104.json"))


class GpuWatchdog(WorkerBase):
    """3.8 row 10: while Tony's GPU watchdog warns (its log's last line says
    WARN, KILL or read-fail), derm's Qwen turns stop until it is clear; derm
    never restarts llama-swap. Found reading the code for the GPU-warning
    drill (4 Dec 01:40): the watchdog's state was read by auto-health only,
    and nothing held a Qwen step."""

    def log(self, line):
        p = self.tmp / "vram-watchdog.log"
        p.write_text("2026-12-04T01:00:00-08:00 vram=40 core,power=30,100.0\n" + line + "\n")
        self.write_cfg(vram_log=str(p))

    def test_a_qwen_step_is_held_while_the_watchdog_warns(self):
        self.log("2026-12-04T01:00:15-08:00 vram=96 WARN core,power=80,280.0")
        self.req("r-20261204-0201", steps=("r05q",), harnesses=())
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [])
        self.assertIsNotNone(self.remote_file("queue/held/r-20261204-0201.json"))

    def test_a_step_without_qwen_still_runs(self):
        self.log("2026-12-04T01:00:15-08:00 vram=96 WARN core,power=80,280.0")
        self.req("r-20261204-0202", steps=("r02",))
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls[0], ("restore", "clean"))

    def test_held_qwen_work_waits_for_the_watchdog_to_clear(self):
        from unittest import mock
        self.log("2026-12-04T01:00:15-08:00 vram=96 WARN core,power=80,280.0")
        self.req("r-20261204-0203", steps=("r05q",), harnesses=())
        worker.run_once(worker.load_cfg(), FakeVm())
        git(self.results, "pull", "-q")
        with mock.patch.object(worker, "qwen_up", lambda cfg: True):
            self.assertEqual(worker.release_qwen(worker.load_cfg()), [])
            self.log("2026-12-04T01:01:00-08:00 vram=60 core,power=40,150.0")
            self.assertEqual(worker.release_qwen(worker.load_cfg()), ["r-20261204-0203"])
