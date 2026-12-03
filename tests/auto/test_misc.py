"""auto-health, auto-budget, auto-flake and auto-pause (plan 3.7 rows 9 to 11;
3.8's planned downtime). Stand-ins of nvidia-smi, tailscale and the
network checks follow their documented output (note CI F39; nvidia-smi's
`--query-compute-apps` CSV shape, I)."""

import json
import os
import unittest
from datetime import timedelta
from pathlib import Path

from helpers import AutoCase, STANDIN_BIN
from autolib import budget, flake, health, pause


class Health(AutoCase):
    def setUp(self):
        super().setUp()
        os.environ["PATH"] = str(STANDIN_BIN) + os.pathsep + os.environ["PATH"]
        self.write_cfg(mac_host="Tony’s MacBook Pro", llama_url="http://127.0.0.1:9")

    def test_the_mac_is_read_from_tailscales_online_field(self):
        os.environ["STANDIN_TAILSCALE_MAC_ONLINE"] = "false"
        self.assertEqual(health.mac_online(health.load_cfg()), False)
        os.environ["STANDIN_TAILSCALE_MAC_ONLINE"] = "true"
        self.assertEqual(health.mac_online(health.load_cfg()), True)

    def test_a_driver_heartbeat_older_than_45_minutes_is_named(self):
        hb = {"updated": (self.now - timedelta(minutes=46)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        (self.results / "heartbeat").mkdir()
        (self.results / "heartbeat" / "driver.json").write_text(json.dumps(hb))
        checks = {c["name"]: c for c in health.run(health.load_cfg())}
        self.assertFalse(checks["driver-heartbeat"]["ok"])

    def test_llama_swap_down_is_a_check_not_an_error(self):
        checks = {c["name"]: c for c in health.run(health.load_cfg())}
        self.assertFalse(checks["llama-swap"]["ok"])

    def test_the_gpu_watchdogs_last_state_is_read_from_its_log(self):
        log = self.tmp / "vram.log"
        log.write_text("2026-12-04T09:59:00-08:00 vram=70 core,power=50,200\n2026-12-04T10:00:00-08:00 WARN vram=96 >= 95\n")
        self.write_cfg(vram_log=str(log))
        checks = {c["name"]: c for c in health.run(health.load_cfg())}
        self.assertFalse(checks["gpu-watchdog"]["ok"])
        self.assertIn("WARN", checks["gpu-watchdog"]["detail"])


class Budget(AutoCase):
    def test_counts_reset_each_utc_day_and_caps_hold(self):
        self.write_cfg(budget={"fires_per_day": 2, "jev_usd_per_day": 1.0, "test_turns_per_day": 10})
        b = budget.Budget(budget.load_cfg())
        self.assertTrue(b.allow("fires"))
        b.add("fires")
        b.add("fires")
        self.assertFalse(b.allow("fires"))
        self.assertTrue(b.allow("test_turns", 10))
        self.assertFalse(b.allow("test_turns", 11))
        b.add("jev_usd", 0.99)
        self.assertTrue(b.allow("jev_usd", 0.01))
        self.assertFalse(b.allow("jev_usd", 0.02))
        self.set_now(self.now + timedelta(days=1))
        self.assertTrue(budget.Budget(budget.load_cfg()).allow("fires"))


class Flake(unittest.TestCase):
    def test_a_step_that_passed_and_failed_on_one_commit_is_flaky(self):
        runs = [{"commit": "a", "steps": {"r01": {"result": "pass"}, "r02": {"result": "fail"}}},
                {"commit": "a", "steps": {"r01": {"result": "pass"}, "r02": {"result": "pass"}}},
                {"commit": "b", "steps": {"r03": {"result": "fail"}}},
                {"commit": "b", "steps": {"r03": {"result": "held"}}}]
        self.assertEqual(flake.flaky(runs), {"r02": ["a"]})


class Pause(AutoCase):
    def test_a_pause_until_a_time_ends_by_itself(self):
        d = self.tmp / "var" / "pause"
        pause.set_pause(d, "rig", "gaming until 23:00", tz="America/Los_Angeles")
        p = pause.active(d, self.now)
        self.assertIn("rig", p)
        later = self.now + timedelta(hours=24)
        self.assertNotIn("rig", pause.active(d, later))

    def test_resume_ends_it_early_and_unknown_parts_are_refused(self):
        d = self.tmp / "var" / "pause"
        pause.set_pause(d, "driver", "my own Claude work until 18:00", tz="America/Los_Angeles")
        pause.resume(d, "driver")
        self.assertEqual(pause.active(d, self.now), [])
        with self.assertRaises(ValueError):
            pause.set_pause(d, "everything", "x until 18:00")

    def test_a_pause_with_no_end_time_is_refused(self):
        with self.assertRaises(ValueError):
            pause.set_pause(self.tmp / "var" / "pause", "rig", "gaming")


if __name__ == "__main__":
    unittest.main()
