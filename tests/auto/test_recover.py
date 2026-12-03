"""auto-recover (plan 3.9 layer 4, AC-15 (a)): mildest first, guarded, no boot
loop, every recovery reported. The guards follow the rig as read on 3 Dec
(note CI F33 to F35): stale SSH logins and GDM's greeter do not block a
reboot; a terminal used in the last 30 minutes does; there is no
gpu-queue.md, so a GPU process that is not llama-swap's blocks it."""

import unittest
from datetime import datetime, timedelta, timezone

from helpers import AutoCase
from autolib import recover

UTC = timezone.utc
T0 = datetime(2026, 12, 4, 3, 0, tzinfo=UTC)


def obs(**kw):
    base = {"net_ok": True, "gpu_ok": True, "disk_pct": 50, "paused": False, "active_login": False,
            "foreign_gpu_job": False, "upgrade_running": False, "bootloop": False}
    base.update(kw)
    return base


class Decide(unittest.TestCase):
    def run_minutes(self, minutes, **kw):
        st = {}
        acts = []
        for m in range(0, minutes + 1, 5):
            acts.append((m, recover.decide(obs(**kw), st, T0 + timedelta(minutes=m))))
        return acts

    def flat(self, acts):
        return [(m, a) for m, al in acts for a in al]

    def test_network_down_restarts_networkmanager_then_tailscaled_then_reboots_at_30(self):
        got = self.flat(self.run_minutes(35, net_ok=False))
        self.assertEqual(got[0], (10, "restart:NetworkManager"))
        self.assertEqual(got[1], (15, "restart:tailscaled"))
        self.assertEqual(got[2], (30, "reboot:network"))
        self.assertEqual(len([a for _, a in got if a.startswith("reboot")]), 1)

    def test_a_hung_gpu_stops_llama_swap_then_reboots(self):
        got = self.flat(self.run_minutes(20, gpu_ok=False))
        self.assertEqual(got[0], (10, "stop:llama-swap"))
        self.assertEqual(got[1], (15, "reboot:gpu"))

    def test_recovery_inside_the_wait_resets_it(self):
        st = {}
        recover.decide(obs(net_ok=False), st, T0)
        recover.decide(obs(net_ok=True), st, T0 + timedelta(minutes=5))
        self.assertEqual(recover.decide(obs(net_ok=False), st, T0 + timedelta(minutes=12)), [])

    def test_every_guard_turns_a_reboot_into_an_alert(self):
        for guard in ("paused", "active_login", "foreign_gpu_job", "bootloop"):
            got = self.flat(self.run_minutes(35, net_ok=False, **{guard: True}))
            self.assertNotIn("reboot:network", [a for _, a in got], guard)
            self.assertIn("alert:reboot-held:" + guard, [a for _, a in got], guard)

    def test_nothing_at_all_runs_during_an_upgrade(self):
        self.assertEqual(self.flat(self.run_minutes(40, net_ok=False, gpu_ok=False, disk_pct=99,
                                                    upgrade_running=True)), [])

    def test_a_full_disk_prunes_then_alerts_and_never_reboots(self):
        st = {}
        self.assertEqual(recover.decide(obs(disk_pct=96), st, T0), ["prune"])
        self.assertEqual(recover.decide(obs(disk_pct=96), st, T0 + timedelta(minutes=5)), ["alert:disk-full"])


class Guards(unittest.TestCase):
    def test_a_login_is_active_only_if_its_terminal_was_used_in_30_minutes(self):
        now = T0
        sessions = [{"class": "user", "tty": "pts/0", "idle_seconds": 2 * 86400, "remote": True},
                    {"class": "greeter", "tty": "tty1", "idle_seconds": 0, "remote": False}]
        self.assertFalse(recover.active_login(sessions, now))
        sessions.append({"class": "user", "tty": "pts/3", "idle_seconds": 600, "remote": True})
        self.assertTrue(recover.active_login(sessions, now))

    def test_a_graphical_session_that_is_not_idle_is_active(self):
        self.assertTrue(recover.active_login([{"class": "user", "type": "wayland", "idle_hint": False}], T0))
        self.assertFalse(recover.active_login([{"class": "user", "type": "wayland", "idle_hint": True}], T0))

    def test_a_gpu_process_that_is_not_llama_swaps_is_tonys(self):
        self.assertFalse(recover.foreign_gpu_job([{"pid": 1, "name": "/home/opone/oss/llama.cpp/build/bin/llama-server"}]))
        self.assertTrue(recover.foreign_gpu_job([{"pid": 2, "name": "python3"}]))
        self.assertFalse(recover.foreign_gpu_job([]))

    def test_nvidia_smi_output_is_read_for_a_fallen_off_gpu(self):
        self.assertFalse(recover.gpu_ok(124, ""))
        self.assertFalse(recover.gpu_ok(0, "Unable to determine the device handle for GPU0000:01:00.0: GPU is lost."))
        self.assertTrue(recover.gpu_ok(0, "GPU 0: NVIDIA GeForce RTX 3090 (UUID: GPU-x)"))


class Boot(AutoCase):
    def test_more_than_three_unplanned_boots_in_an_hour_trips_the_guard_once(self):
        b = recover.BootLog(self.tmp / "var")
        tripped = []
        for i in range(5):
            tripped.append(b.record(T0 + timedelta(minutes=10 * i), clean_shutdown=False, cause="panic"))
        self.assertEqual(tripped, [False, False, False, True, False])
        self.assertTrue(b.tripped())

    def test_clean_shutdowns_do_not_count(self):
        b = recover.BootLog(self.tmp / "var")
        for i in range(6):
            self.assertFalse(b.record(T0 + timedelta(minutes=i), clean_shutdown=True, cause="clean"))
        self.assertFalse(b.tripped())

    def test_boots_spread_over_more_than_an_hour_do_not_trip(self):
        b = recover.BootLog(self.tmp / "var")
        for i in range(6):
            self.assertFalse(b.record(T0 + timedelta(minutes=25 * i), clean_shutdown=False, cause="panic"))

    def test_resume_clears_the_guard(self):
        b = recover.BootLog(self.tmp / "var")
        for i in range(4):
            b.record(T0 + timedelta(minutes=i), clean_shutdown=False, cause="panic")
        b.resume()
        self.assertFalse(b.tripped())


class Cause(unittest.TestCase):
    def test_the_cause_of_the_last_boot(self):
        self.assertEqual(recover.boot_cause("...Reached target System Reboot.\n", 0, []), "clean")
        self.assertEqual(recover.boot_cause("", 32, []), "hardware watchdog")
        self.assertEqual(recover.boot_cause("Kernel panic - not syncing: sysrq triggered crash", 0, []), "kernel panic")
        self.assertEqual(recover.boot_cause("", 0, ["202612040301"]), "kernel panic (kdump saved /var/crash/202612040301)")
        self.assertEqual(recover.boot_cause("ordinary last line", 0, []), "unknown: power loss or hang")


if __name__ == "__main__":
    unittest.main()
