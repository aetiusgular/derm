"""The separate code review of auto/setup (3 Dec; plans/parallel/auto_setup.md,
"Review"): one red test per finding fixed, named by the finding. Each failed
on 1af7228 before its fix."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from helpers import AutoCase, LIMITS, REPO, git
from autolib import alert, budget, common, limits, pause, recover, watch, worker
from test_worker import FakeVm, WorkerBase

SETUP = REPO / "scripts" / "auto" / "rig-setup.sh"


class F1ResultsTree(AutoCase):
    def test_f1_a_tree_left_dirty_by_a_cut_off_run_does_not_wedge_sync(self):
        (self.results / "state.json").write_text("{}\n")  # a modified tracked file
        (self.results / "queue" / ".keep").unlink()        # a deleted one
        common.sync(self.results, common.load_cfg())       # raised "cannot rebase" before
        self.assertEqual(git(self.results, "status", "--porcelain").strip(), "")

    def test_f1_one_lock_serialises_every_writer_of_the_results_tree(self):
        cfg = common.load_cfg()
        code = ("import sys,time; sys.path.insert(0,%r); from autolib import common;"
                "cm=common.results_lock(common.load_cfg()); cm.__enter__(); print('held',flush=True); time.sleep(5)"
                % str(REPO / "scripts" / "auto" / "lib"))
        p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, env=os.environ.copy())
        try:
            self.assertEqual(p.stdout.readline().strip(), "held")
            with self.assertRaises(RuntimeError):
                with common.results_lock(cfg, timeout=1):
                    pass
        finally:
            p.kill()
            p.wait()
        with common.results_lock(cfg, timeout=5):
            with common.results_lock(cfg, timeout=1):  # re-entrant in one process
                pass


class F4RootWrites(AutoCase):
    def test_f4a_a_link_at_the_temp_name_is_never_written_through(self):
        target = self.tmp / "victim"
        target.write_text("tony's\n")
        d = self.tmp / "var"
        os.symlink(target, d / ".alerts.json.tmp")
        common.write_json(d / "alerts.json", {"k": 1})
        self.assertEqual(target.read_text(), "tony's\n")

    def test_f4a_roots_alert_state_lives_in_roots_own_folder(self):
        self.write_cfg(root_state=str(self.tmp / "rootstate"))
        with mock.patch.object(alert.os, "geteuid", return_value=0):
            a = alert.Alerter(alert.load_cfg())
        self.assertEqual(a.path, self.tmp / "rootstate" / "alerts.json")

    def test_f4b_the_prune_never_follows_a_linked_folder(self):
        tony = self.tmp / "tony"
        old = tony / "projects"
        old.mkdir(parents=True)
        t = time.time() - 30 * 86400
        os.utime(old, (t, t))
        os.symlink(tony, self.tmp / "var" / "traces")
        recover._prune(recover.load_cfg())
        self.assertTrue(old.exists())

    def test_f4b_the_prune_still_removes_derms_own_old_runs(self):
        d = self.tmp / "var" / "runs" / "r-old"
        d.mkdir(parents=True)
        t = time.time() - 30 * 86400
        os.utime(d, (t, t))
        recover._prune(recover.load_cfg())
        self.assertFalse(d.exists())


class F2SetupSnapshots(unittest.TestCase):
    def test_f2_a_dry_run_on_a_rig_whose_vm_exists_changes_no_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "incus.log"
            stub = Path(d) / "incus"
            stub.write_text("#!/bin/sh\necho \"$*\" >> %s\nexit 0\n" % log)
            stub.chmod(0o755)
            env = dict(os.environ, DERM_AUTO_TEST_INCUS=str(stub))
            p = subprocess.run(["bash", str(SETUP), "--dry-run", "--only", "vm", "--prefix=" + d], env=env,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            calls = log.read_text().splitlines() if log.exists() else []
            acted = [c for c in calls if not c.startswith(("info", "snapshot show", "storage show", "network show",
                                                           "network acl show", "storage volume show"))]
            self.assertEqual(acted, [])


class F6Holds(WorkerBase):
    def test_f6a_a_request_that_lists_no_harness_is_still_held_by_its_limit(self):
        self.req("r-20261204-0201", harnesses=())
        worker.run_once(worker.load_cfg(), FakeVm({"r02": (1, (LIMITS / "claude-code-5h.txt").read_text())}))
        self.assertIsNone(self.remote_file("queue/r-20261204-0201.json"))
        held = json.loads(self.remote_file("queue/held/r-20261204-0201.json"))
        self.assertIn("claude-code", held["harnesses"])

    def test_f6a_a_requests_harnesses_come_from_its_steps_headers_too(self):
        limits.Store(Path(self.cfg["root"]) / "limits.json").open("claude-code", None, self.now)
        self.req("r-20261204-0202", harnesses=())
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [])
        self.assertIsNotNone(self.remote_file("queue/held/r-20261204-0202.json"))

    def test_f6b_a_reset_further_out_than_a_month_is_read_as_unknown(self):
        hit = limits.detect("claude-code", "You've hit your weekly limit · resets Dec 5, 2099, 3pm (UTC)", self.now)
        self.assertIsNotNone(hit)
        self.assertIsNone(hit.reset)
        hit = limits.detect("codex", '{"type":"usage_limit_reached","resets_at":4102444800}', self.now)
        self.assertIsNone(hit.reset)


class F7Gpu(AutoCase):
    def _proc(self, comms):
        proc = self.tmp / "proc"
        for pid, comm, dev in comms:
            fd = proc / str(pid) / "fd"
            fd.mkdir(parents=True)
            (proc / str(pid) / "comm").write_text(comm + "\n")
            os.symlink(dev, fd / "3")
        return proc

    def test_f7_a_gpu_user_is_read_from_proc_and_display_servers_do_not_count(self):
        # CUDA's device marks a compute job (the re-review's RR-8).
        proc = self._proc([(10, "Xorg", "/dev/nvidia0"), (11, "llama-server", "/dev/nvidia-uvm"),
                           (12, "bash", "/dev/null")])
        self.assertFalse(recover.foreign_gpu_job([], "", recover.gpu_users(proc)))
        proc2 = self._proc([(20, "python3", "/dev/nvidia-uvm")])
        self.assertTrue(recover.foreign_gpu_job([], "", recover.gpu_users(proc2)))

    def test_f7_a_hung_gpu_still_reads_tonys_gpu_job(self):
        bins = REPO / "tests" / "auto" / "standins" / "bin"
        self.write_cfg(bins={"nvidia-smi": str(bins / "nvidia-smi"), "tailscale": str(bins / "tailscale"),
                             "loginctl": "/nonexistent", "nmcli": "/nonexistent", "journalctl": "/nonexistent"},
                       proc=str(self._proc([(30, "python3", "/dev/nvidia-uvm")])), pause_dir=str(self.tmp / "p"),
                       root_state=str(self.tmp / "rs"))
        with mock.patch.dict(os.environ, {"STANDIN_NVSMI": "lost"}):
            o = recover.observe(recover.load_cfg())
        self.assertFalse(o["gpu_ok"])
        self.assertTrue(o["foreign_gpu_job"])

    def test_f7_a_session_with_no_terminal_holds_a_reboot(self):
        self.assertTrue(recover.active_login([{"class": "user", "type": "tty", "no_tty": True}], None))


class F10Resume(AutoCase):
    def test_f10_auto_resume_rig_clears_the_guard_where_root_keeps_it(self):
        rs = self.tmp / "rs"
        rs.mkdir()
        (rs / "bootloop").write_text("x\n")
        self.write_cfg(root_state=str(rs), pause_dir=str(self.tmp / "p"))
        (self.tmp / "p").mkdir()
        pause.main(["rig"], resume_cmd=True)
        self.assertFalse((rs / "bootloop").exists())


class F11Robust(WorkerBase):
    def test_f11_a_bad_turn_count_from_the_vm_still_finishes_the_request(self):
        self.req("r-20261204-0203")

        class Bad(FakeVm):
            def run_suite(self, steps, out_dir, timeout):
                super().run_suite(steps, out_dir, timeout)
                (Path(out_dir) / "result.json").write_text(json.dumps({"steps": {"r02": {"rc": 0, "turns": "x"}}}))

        worker.run_once(worker.load_cfg(), Bad())
        self.assertIsNone(self.remote_file("queue/r-20261204-0203.json"))
        self.assertIsNotNone(self.remote_file("results/r-20261204-0203/result.json"))

    def test_f11_a_request_whose_handling_raises_is_parked_with_an_error(self):
        self.req("r-20261204-0204")
        with mock.patch.object(worker, "_export", side_effect=ValueError("absolute link")):
            worker.run_once(worker.load_cfg(), FakeVm())
        self.assertIsNone(self.remote_file("queue/r-20261204-0204.json"))
        res = json.loads(self.remote_file("results/r-20261204-0204/result.json"))
        self.assertEqual(res["status"], "error")


class F12State(AutoCase):
    def test_f12_a_malformed_state_still_gets_a_heartbeat(self):
        (self.results / "state.json").write_text(json.dumps({"step": "A0"}) + "\n")
        git(self.results, "commit", "-qam", "bad")
        git(self.results, "push", "-q")
        alerts = []
        watch.run_check(watch.load_cfg(), health=lambda c: [], alert=lambda *a, **k: alerts.append(a),
                        probe=lambda k: False)
        self.assertIsNotNone(self.remote_file("heartbeat/rig.json"))
        self.assertTrue(any("state.json" in a[1] for a in alerts), alerts)


class F13Merge(AutoCase):
    def test_f13_two_budget_writers_lose_no_count(self):
        cfg = budget.load_cfg()
        a, b = budget.Budget(cfg), budget.Budget(cfg)
        a.add("fires")
        b.add("fires")
        self.assertEqual(budget.Budget(cfg).used("fires"), 2)

    def test_f13_two_limit_store_writers_lose_no_limit(self):
        p = Path(self.cfg["root"]) / "limits.json"
        a, b = limits.Store(p), limits.Store(p)
        a.open("driver", None, self.now)
        b.open("claude-code", None, self.now)
        self.assertEqual(limits.Store(p).kinds(), ["claude-code", "driver"])


class F14Fetch(WorkerBase):
    def test_f14_a_fetch_that_fails_leaves_the_request_queued(self):
        self.req("r-20261204-0205")
        self.write_cfg(derm_url=str(self.tmp / "gone.git"))
        worker.run_once(worker.load_cfg(), FakeVm())
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0205.json"))
        self.assertIsNone(self.remote_file("results/r-20261204-0205/result.json"))


class F16Refire(unittest.TestCase):
    def _ctx(self, fired, last_fire, hb):
        from datetime import datetime, timezone
        t = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
        st = {"step": "A0", "status": "done", "next": "A1", "waitsFor": [], "updated": "2026-12-04T10:00:00Z"}
        key = watch._key("done", st)
        return t, key, {"now": common.iso(t), "state": st, "driver_hb": hb, "vm_results": {}, "ci": {},
                        "open_limits": [], "cleared_limits": [], "paused": [], "budget_ok": True,
                        "fired": fired(key), "last_fire": last_fire(key, t)}

    def test_f16_a_fire_that_started_no_session_is_fired_once_more(self):
        t, key, c = self._ctx(lambda k: [k], lambda k, t: {"key": k, "at": common.iso(t - timedelta(minutes=40))},
                              {"updated": "2026-12-04T09:00:00Z"})
        d = watch.decide(c)
        self.assertTrue(d.fire)
        self.assertNotEqual(d.key, key)
        c["fired"].append(d.key)
        self.assertFalse(watch.decide(c).fire)

    def test_f16_a_fire_whose_session_wrote_its_heartbeat_is_not_repeated(self):
        t, key, c = self._ctx(lambda k: [k], lambda k, t: {"key": k, "at": common.iso(t - timedelta(minutes=40))},
                              {"updated": "2026-12-04T11:40:00Z"})
        self.assertFalse(watch.decide(c).fire)


class F15ProbeBudget(AutoCase):
    def test_f15_a_driver_probe_fire_counts_against_the_days_fires(self):
        from standins.http import FireServer
        with FireServer() as srv:
            self.secret("fire-token", srv.token)
            self.write_cfg(fire_url=srv.url + "/v1/claude_code/routines/{trigger}/fire")
            cfg = watch.load_cfg()
            store = limits.Store(Path(cfg["root"]) / "limits.json")
            store.open("driver", None, self.now)
            watch._make_probe(cfg, store, self.results / "heartbeat" / "driver.json")("driver")
            self.assertEqual(budget.Budget(cfg).used("fires"), 1)

    def test_f15_no_probe_fire_past_the_days_cap(self):
        from standins.http import FireServer
        with FireServer() as srv:
            self.secret("fire-token", srv.token)
            self.write_cfg(fire_url=srv.url + "/v1/claude_code/routines/{trigger}/fire", budget={"fires_per_day": 0})
            cfg = watch.load_cfg()
            store = limits.Store(Path(cfg["root"]) / "limits.json")
            store.open("driver", None, self.now)
            watch._make_probe(cfg, store, self.results / "heartbeat" / "driver.json")("driver")
            self.assertEqual(srv.requests, [])


class F19Network(unittest.TestCase):
    def _obs(self, **kw):
        base = {"net_ok": True, "gpu_ok": True, "disk_pct": 50, "paused": False, "active_login": False,
                "foreign_gpu_job": False, "upgrade_running": False, "bootloop": False, "inet_ok": True}
        base.update(kw)
        return base

    def test_f19_tailscale_down_with_the_internet_up_restarts_tailscaled_and_never_reboots(self):
        from datetime import datetime, timezone
        t0 = datetime(2026, 12, 4, 3, 0, tzinfo=timezone.utc)
        st, acts = {}, []
        for m in range(0, 120, 5):
            acts += recover.decide(self._obs(net_ok=False, inet_ok=True), st, t0 + timedelta(minutes=m))
        self.assertIn("restart:tailscaled", acts)
        self.assertNotIn("restart:NetworkManager", acts)
        self.assertFalse(any(a.startswith("reboot") for a in acts), acts)
        self.assertIn("alert:tailscale-down", acts)


class F8NetRules(AutoCase):
    def test_f8_missing_vm_network_rules_are_loaded_again_and_said(self):
        nft = self.tmp / "nft"
        nft.write_text("#!/bin/sh\nexit 1\n")
        nft.chmod(0o755)
        sysd = self.tmp / "systemctl"
        sysd.write_text("#!/bin/sh\necho \"$*\" >> %s\n" % (self.tmp / "sysd.log"))
        sysd.chmod(0o755)
        self.write_cfg(bins={"nft": str(nft), "systemctl": str(sysd)})
        acts = recover.net_rules(recover.load_cfg())
        self.assertEqual(acts, ["alert:vm-net-reloaded"])
        self.assertIn("restart derm-auto-net.service", (self.tmp / "sysd.log").read_text())

    def test_f8_the_net_unit_follows_nftables(self):
        unit = (REPO / "scripts/auto/units/derm-auto-net.service").read_text()
        self.assertIn("PartOf=nftables.service", unit)
        self.assertIn("ReloadPropagatedFrom=nftables.service", unit)
        up = (REPO / "scripts/auto/net/net-up.sh").read_text()
        self.assertIn("/run/derm-auto-net.ok", up)


class F19Scrub(AutoCase):
    def test_f19_a_log_with_a_bad_byte_or_too_long_keeps_its_scrubbed_tail(self):
        from autolib import scrub
        d = self.tmp / "out"
        d.mkdir()
        (d / "a.log").write_bytes(b"line one\n\xff bad byte\nFAIL: the reason sk-ant-oat01-" + b"x" * 40 + b"\n")
        (d / "b.log").write_bytes(b"y" * 400 + b"\nthe last line\n")
        scrub.scrub_tree(d, [], max_bytes=200)
        a = (d / "a.log").read_text()
        self.assertIn("FAIL: the reason", a)
        self.assertNotIn("x" * 40, a)
        self.assertIn("the last line", (d / "b.log").read_text())


class F18Steps(unittest.TestCase):
    def test_f18_an_uninstall_step_stops_if_a_store_is_still_mounted(self):
        for s in ("r10", "ba10"):
            text = (REPO / "tests/vm/steps" / (s + ".sh")).read_text()
            self.assertIn("still mounted", text, s)

    def test_f18_ba10_refuses_with_no_account_uid(self):
        text = (REPO / "tests/vm/steps/ba10.sh").read_text()
        self.assertIn('[ -n "$uid" ]', text)


class F5Signin(unittest.TestCase):
    def test_f5_signin_runs_git_as_derm_auto_and_opens_no_lock_of_derm_autos(self):
        text = (REPO / "tests/vm/signin.sh").read_text()
        self.assertNotIn("vm.lock", text)
        for line in text.splitlines():
            if "git -C" in line and not line.lstrip().startswith("#"):
                self.assertIn("sudo -u derm-auto", line, line)


class F9Acl(unittest.TestCase):
    def test_f9_the_incus_acl_rejects_no_range_that_holds_the_bridge(self):
        text = (REPO / "scripts/auto/rig-setup.sh").read_text()
        self.assertNotIn("destination=10.0.0.0/8,", text)


# ---- The re-review of the fix pass (RR-n, 3 Dec) ---------------------------

class RR1Errors(WorkerBase):
    def test_rr1_an_infrastructure_error_keeps_the_request_queued_until_its_third_try(self):
        self.req("r-20261204-0301")
        alerts = []
        with mock.patch.object(worker, "_alert", side_effect=lambda *a, **k: alerts.append(a)):
            for n in range(1, 4):
                with mock.patch.object(worker, "_export", side_effect=RuntimeError("incus: not answering")):
                    worker.run_once(worker.load_cfg(), FakeVm())
                queued = self.remote_file("queue/r-20261204-0301.json")
                if n < 3:
                    self.assertIsNotNone(queued, n)
        self.assertIsNone(queued)
        self.assertEqual(json.loads(self.remote_file("results/r-20261204-0301/result.json"))["status"], "error")
        self.assertEqual(len(alerts), 1)

    def test_rr1_an_error_that_repeats_on_every_try_is_parked_at_once(self):
        import tarfile
        self.req("r-20261204-0302")
        with mock.patch.object(worker, "_alert"):
            with mock.patch.object(worker, "_export", side_effect=tarfile.AbsoluteLinkError(mock.Mock(name="x"))):
                worker.run_once(worker.load_cfg(), FakeVm())
        self.assertEqual(json.loads(self.remote_file("results/r-20261204-0302/result.json"))["status"], "error")

    def test_rr1_an_error_result_counts_as_finished_for_the_watcher(self):
        (self.results / "results" / "r-x").mkdir(parents=True)
        (self.results / "results" / "r-x" / "result.json").write_text(json.dumps({"status": "error"}))
        self.assertTrue(watch._vm_results(self.results, ["vm:r-x"])["r-x"]["done"])


class RR2Push(WorkerBase):
    def test_rr2_a_push_that_fails_never_turns_a_finished_run_into_an_error(self):
        self.write_cfg(derm_url=str(self.derm), push_backoff=[0, 0, 0])
        self.req("r-20261204-0303")
        real = common.subprocess.run
        fails = {"n": 6}

        def flaky(argv, *a, **k):
            if argv[:2] == ["git", "push"] and fails["n"] > 0:
                fails["n"] -= 1
                return subprocess.CompletedProcess(argv, 1, "", "rejected")
            return real(argv, *a, **k)

        with mock.patch.object(common.subprocess, "run", side_effect=flaky), mock.patch.object(worker, "_alert"):
            worker.run_once(worker.load_cfg(), FakeVm())
        common.sync(self.results, common.load_cfg())  # the next run pushes what waited
        self.assertEqual(json.loads(self.remote_file("results/r-20261204-0303/result.json"))["status"], "done")


class RR3Conflict(AutoCase):
    def test_rr3_a_local_commit_that_conflicts_is_set_aside_and_sync_goes_on(self):
        cfg = common.load_cfg()
        (self.results / "state.json").write_text('{"local": 1}\n')
        git(self.results, "commit", "-qam", "local")
        other = self.tmp / "other"
        git(self.tmp, "clone", "-q", str(self.remote), str(other))
        for k, v in (("user.name", "t"), ("user.email", "t@example.invalid")):
            git(other, "config", k, v)
        (other / "state.json").write_text('{"remote": 1}\n')
        git(other, "commit", "-qam", "remote")
        git(other, "push", "-q")
        common.sync(self.results, cfg)
        self.assertIn('"remote"', (self.results / "state.json").read_text())
        self.assertTrue(git(self.results, "for-each-ref", "refs/stuck/").strip())
        self.assertTrue((self.tmp / "var" / "stuck.json").exists())


class RR6Repair(AutoCase):
    def test_rr6_leftovers_of_a_cut_off_run_are_discarded_not_committed(self):
        (self.results / ".state.json.abc123.tmp").write_text("{")
        (self.results / "state.json").write_text("{\"half\": ")
        common.sync(self.results, common.load_cfg())
        self.assertFalse((self.results / ".state.json.abc123.tmp").exists())
        self.assertIsNone(self.remote_file(".state.json.abc123.tmp"))
        json.loads((self.results / "state.json").read_text())


class RR8GpuUvm(AutoCase):
    def test_rr8_only_cudas_device_marks_a_gpu_job(self):
        proc = self.tmp / "proc"
        for pid, comm, dev in ((40, "firefox", "/dev/nvidiactl"), (41, "kitty", "/dev/nvidia0"),
                               (42, "python3", "/dev/nvidia-uvm")):
            fd = proc / str(pid) / "fd"
            fd.mkdir(parents=True)
            (proc / str(pid) / "comm").write_text(comm + "\n")
            os.symlink(dev, fd / "3")
        self.assertEqual(recover.gpu_users(proc), ["python3"])


class RR9ScrubCut(AutoCase):
    def test_rr9_a_cut_through_a_token_with_no_newline_keeps_none_of_it(self):
        from autolib import scrub
        d = self.tmp / "o"
        d.mkdir()
        tok = "sk-ant-oat01-" + "Q" * 80
        (d / "a.log").write_text("head\n" + "z" * 50 + " " + tok)
        scrub.scrub_tree(d, [], max_bytes=60)
        self.assertNotIn("Q" * 8, (d / "a.log").read_text())

    def test_rr9_a_known_secret_cut_in_half_is_still_removed(self):
        from autolib import scrub
        d = self.tmp / "o2"
        d.mkdir()
        secret = "topic-" + "k" * 40
        (d / "a.log").write_text("x" * 100 + "\n" + secret[20:] + " then the end\n")
        scrub.scrub_tree(d, [secret], max_bytes=60)
        out = (d / "a.log").read_text()
        self.assertNotIn(secret[20:], out)
        self.assertIn("then the end", out)

    def test_rr9_a_tail_whose_only_newline_is_last_keeps_its_line(self):
        from autolib import scrub
        d = self.tmp / "o3"
        d.mkdir()
        (d / "a.log").write_text("y" * 100 + " FAIL: the reason\n")
        scrub.scrub_tree(d, [], max_bytes=40)
        self.assertIn("FAIL: the reason", (d / "a.log").read_text())


class RR12Queue(WorkerBase):
    def test_rr12_a_request_the_driver_cancelled_during_the_run_stays_cancelled(self):
        self.req("r-20261204-0304")

        class Cancels(FakeVm):
            def run_suite(inner, steps, out_dir, timeout):
                other = self.tmp / "drv"
                git(self.tmp, "clone", "-q", str(self.remote), str(other))
                for k, v in (("user.name", "t"), ("user.email", "t@example.invalid")):
                    git(other, "config", k, v)
                git(other, "rm", "-q", "queue/r-20261204-0304.json")
                git(other, "commit", "-qm", "cancel")
                git(other, "push", "-q")
                FakeVm.run_suite(inner, steps, out_dir, timeout)

        # The run hits a limit, which would hold the request: a cancelled one
        # is not brought back.
        worker.run_once(worker.load_cfg(), Cancels({"r02": (1, (LIMITS / "claude-code-5h.txt").read_text())}))
        self.assertIsNone(self.remote_file("queue/r-20261204-0304.json"))
        self.assertIsNone(self.remote_file("queue/held/r-20261204-0304.json"))


class RR14Malformed(AutoCase):
    def test_rr14_a_malformed_queue_file_does_not_stop_a_hold_or_a_release(self):
        (self.results / "queue" / "r-20261204-0000.json").write_text("{not json")
        (self.results / "queue" / "r-20261204-0001.json").write_text(json.dumps({"id": "r-20261204-0001",
                                                                                 "harnesses": ["codex"]}))
        self.assertEqual(limits.hold(self.results, "codex"), ["r-20261204-0001"])
        (self.results / "queue" / "held" / "r-20261204-0002.json").write_text("{nope")
        self.assertEqual(limits.release(self.results, "codex"), ["r-20261204-0001"])


class RR16PauseFiles(AutoCase):
    def test_rr16_a_fifo_as_a_pause_file_neither_hangs_nor_is_read(self):
        folder = self.tmp / "pz"
        folder.mkdir()
        os.mkfifo(folder / "rig.json")
        t0 = time.monotonic()
        self.assertEqual(pause.active(folder), ["rig"])  # unreadable counts as a pause (fails safe)
        self.assertLess(time.monotonic() - t0, 2)


class RR7Acl(unittest.TestCase):
    def test_rr7_the_acl_rejects_the_private_ranges_but_not_the_bridge(self):
        import ipaddress
        import re
        text = (REPO / "scripts/auto/rig-setup.sh").read_text()
        m = re.search(r"action=reject[^\n]*\n?[^\n]*destination=([0-9./,]+)", text)
        self.assertIsNotNone(m)
        nets = [ipaddress.ip_network(x) for x in m.group(1).split(",")]
        self.assertFalse(any(ipaddress.ip_address("10.211.77.1") in n for n in nets))
        for probe in ("10.0.0.5", "10.211.78.1", "192.168.1.1", "100.100.1.1", "172.16.0.1", "169.254.169.254"):
            self.assertTrue(any(ipaddress.ip_address(probe) in n for n in nets), probe)
        unit = (REPO / "scripts/auto/units/derm-auto-net.service").read_text()
        self.assertIn("ExecReload=", unit)


class RR11Inet(AutoCase):
    def test_rr11_the_internet_check_needs_no_curl(self):
        with mock.patch.object(recover.urllib.request, "urlopen") as op:
            op.return_value.__enter__.return_value.status = 200
            self.assertTrue(recover.internet_ok())
        with mock.patch.object(recover.urllib.request, "urlopen", side_effect=OSError("down")):
            self.assertFalse(recover.internet_ok())


# ---- The second re-review (R3-n, fix round 3) -------------------------------

class R3Rows(WorkerBase):
    def test_r3_1_jev_rows_the_worker_records_reach_the_remote(self):
        from standins.http import DecisionsServer
        with DecisionsServer() as srv:
            self.secret("openrouter-key", srv.key)
            self.write_cfg(derm_url=str(self.derm), openrouter_url=srv.url + "/api/alpha/decisions")
            self.req("r-20261204-0401")
            worker.run_once(worker.load_cfg(), FakeVm({"r02": (1, "FAIL r02: something odd happened")}))
        rows = self.remote_file("decisions.jsonl")
        self.assertIsNotNone(rows)
        tri = json.loads(self.remote_file("results/r-20261204-0401/triage/r02.json"))
        for i in tri["jev"]["ids"]:
            self.assertIn(i, rows)


class R3Push(WorkerBase):
    def _flaky(self, n):
        real = common.subprocess.run
        left = {"n": n}

        def run(argv, *a, **k):
            if argv[:2] == ["git", "push"] and left["n"] > 0:
                left["n"] -= 1
                return subprocess.CompletedProcess(argv, 1, "", "rejected")
            return real(argv, *a, **k)
        return mock.patch.object(common.subprocess, "run", side_effect=run)

    def test_r3_2_someone_elses_unpushed_commit_does_not_throw_away_a_run(self):
        self.write_cfg(derm_url=str(self.derm), push_backoff=[0, 0, 0])
        self.req("r-20261204-0402")
        (self.results / "heartbeat").mkdir(exist_ok=True)
        (self.results / "heartbeat" / "rig.json").write_text("{}\n")
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "heartbeat that could not be pushed")
        vm = FakeVm()
        with self._flaky(12), mock.patch.object(worker, "_alert"):
            worker.run_once(worker.load_cfg(), vm)
        self.assertEqual([c for c in vm.calls if c[0] == "run"], [("run", ("r02",))])
        common.sync(self.results, common.load_cfg())
        self.assertEqual(json.loads(self.remote_file("results/r-20261204-0402/result.json"))["status"], "done")

    def test_r3_3_the_error_path_keeps_its_count_when_its_own_push_fails(self):
        self.write_cfg(derm_url=str(self.derm), push_backoff=[0, 0, 0])
        self.req("r-20261204-0403")
        root = Path(self.cfg["root"])
        (root / "tries.json").write_text(json.dumps({"r-20261204-0403": 2}))
        alerts = []
        with self._flaky(100), mock.patch.object(worker, "_alert", side_effect=lambda *a, **k: alerts.append(a)), \
                mock.patch.object(worker, "_export", side_effect=RuntimeError("incus down")):
            worker.run_once(worker.load_cfg(), FakeVm())
        self.assertEqual(len(alerts), 1)
        self.assertFalse((root / "inflight.json").exists())

    def test_r3_7_a_success_clears_the_requests_try_count(self):
        self.req("r-20261204-0404")
        root = Path(self.cfg["root"])
        (root / "tries.json").write_text(json.dumps({"r-20261204-0404": 2}))
        worker.run_once(worker.load_cfg(), FakeVm())
        self.assertNotIn("r-20261204-0404", json.loads((root / "tries.json").read_text()))


class R3Machine(WorkerBase):
    def test_r3_4_a_vm_that_will_not_restore_holds_the_queue_and_parks_nothing(self):
        self.req("r-20261204-0405")
        self.req("r-20261204-0406")

        class NoClean(FakeVm):
            def restore(self, snap):
                raise RuntimeError("incus snapshot restore: no snapshot clean")

        alerts = []
        with mock.patch.object(worker, "_alert", side_effect=lambda *a, **k: alerts.append(a)):
            for _ in range(5):
                worker.run_once(worker.load_cfg(), NoClean())
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0405.json"))
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0406.json"))
        self.assertIsNone(self.remote_file("results/r-20261204-0405/result.json"))
        self.assertEqual(len(alerts), 1)


class R3CloudClone(AutoCase):
    def test_r3_5_a_clone_that_is_not_the_rigs_is_never_reset(self):
        other = self.tmp / "cloud"
        git(self.tmp, "clone", "-q", str(self.remote), str(other))
        (other / "queue" / "r-20261204-0407.json").write_text("{}")
        with self.assertRaises(RuntimeError):
            common.sync(other, common.load_cfg())
        self.assertTrue((other / "queue" / "r-20261204-0407.json").exists())


class R3LimitsPush(AutoCase):
    def test_r3_6_held_work_with_no_open_limit_is_released_at_the_next_check(self):
        (self.results / "queue" / "held" / "r-20261204-0408.json").write_text(
            json.dumps({"id": "r-20261204-0408", "harnesses": ["codex"]}))
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "held")
        git(self.results, "push", "-q")
        store = limits.Store(Path(self.cfg["root"]) / "limits.json")
        limits.check(limits.load_cfg(), store, probe=lambda k: False)
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0408.json"))

    def test_r3_6_a_push_failure_in_a_limit_check_does_not_stop_the_check(self):
        self.write_cfg(push_backoff=[0, 0, 0])
        store = limits.Store(Path(self.cfg["root"]) / "limits.json")
        store.open("codex", None, self.now - timedelta(hours=1))
        (self.results / "queue" / "held" / "r-20261204-0409.json").write_text(
            json.dumps({"id": "r-20261204-0409", "harnesses": ["codex"]}))
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "held")
        git(self.results, "push", "-q")
        with mock.patch.object(limits, "commit_push", side_effect=common.PushError("rejected")):
            out = limits.check(limits.load_cfg(), store, probe=lambda k: True)
        self.assertEqual(out["cleared"], ["codex"])


class R3Inet(unittest.TestCase):
    def test_r3_11_a_garbled_http_answer_is_no_crash(self):
        import http.client
        with mock.patch.object(recover.urllib.request, "urlopen", side_effect=http.client.BadStatusLine("x")):
            self.assertFalse(recover.internet_ok())


if __name__ == "__main__":
    unittest.main()
