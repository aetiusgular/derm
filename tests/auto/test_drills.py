"""scripts/auto/drills/: each 3.9 drill as one line Tony reads and runs with
sudo (Tony, 3 Dec 23:42). The network cut must never be left without its
undo, and must not be the radio (NetworkManager keeps that across a reboot)."""

import re
import subprocess
import unittest

from helpers import REPO

DRILLS = REPO / "scripts" / "auto" / "drills"


class NetCut(unittest.TestCase):
    def text(self):
        return (DRILLS / "net-cut.sh").read_text()

    def test_the_undo_is_scheduled_before_the_cut(self):
        t = self.text()
        self.assertLess(t.index("--unit=derm-drill-undo"), t.index("--unit=derm-drill-cut"))

    def test_the_pause_comes_before_the_cut(self):
        t = self.text()
        self.assertLess(t.index("auto-pause rig"), t.index("--unit=derm-drill-cut"))

    def test_the_cut_is_a_table_in_memory_not_the_radio(self):
        code = "\n".join(line for line in self.text().splitlines() if not line.lstrip().startswith("#"))
        self.assertNotRegex(code, r"nmcli\s+radio")
        self.assertIn("table inet derm_drill", code)
        self.assertRegex(code, r'oifname "dermvm" accept')

    def test_the_rules_parse(self):
        rules = re.search(r"(table inet derm_drill \{.*?\n\})", self.text(), re.S).group(1)
        p = subprocess.run(["nft", "-c", "-f", "-"], input=rules, capture_output=True, text=True)
        if p.returncode != 0 and "Operation not permitted" in p.stderr:
            self.skipTest("nft -c needs CAP_NET_ADMIN here")
        self.assertEqual(p.returncode, 0, p.stderr)


class OtherDrills(unittest.TestCase):
    def text(self, name):
        return (DRILLS / name).read_text()

    def test_clean_gone_puts_clean_back_on_any_exit(self):
        t = self.text("clean-gone.sh")
        self.assertLess(t.index("trap back EXIT"), t.index("snapshot rename \"$VM\" clean clean-drill"))
        self.assertIn("clean-prev", t[:t.index("trap back EXIT")])  # refuses without the fallback

    def test_gpu_warn_never_touches_tonys_watchdog_log(self):
        t = self.text("gpu-warn.sh")
        code = "\n".join(line for line in t.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("/var/log/vram-watchdog.log\"", code.replace("get(\"vram_log\", \"/var/log/vram-watchdog.log\")", ""))
        self.assertIn("/etc/derm-auto/undo/vram_log", code)

    def test_mac_due_keeps_the_tony_item_so_nothing_fires(self):
        t = self.text("mac-due.sh")
        self.assertIn("${waits:+$waits,}mac:drill-m1", t)
        self.assertIn("grep -vx 'mac:drill-m1'", t)


class DrillIds(unittest.TestCase):
    """clean-gone (4 Dec 12:51) queued r-20261204-drill-cleanA: the worker
    refused it (its id pattern is r-YYYYMMDD-NNNN) and wrote no result.json,
    so the drill waited for a result that never came. Every id a drill queues
    must be one the worker accepts."""

    def test_every_queued_id_matches_the_workers_pattern(self):
        import re as _re
        from autolib import worker
        day = "20261204"
        for name in ("clean-gone.sh", "gpu-warn.sh"):
            t = (DRILLS / name).read_text()
            ids = _re.findall(r'"(r-\$\(date -u \+%Y%m%d\)-[^"]+)"', t)
            self.assertTrue(ids, name)
            for i in ids:
                rid = i.replace("$(date -u +%Y%m%d)", day).replace("$(date -u +%H%M)", "1251")
                self.assertRegex(rid, worker.ID, (name, rid))


class FireDrills(unittest.TestCase):
    """S0-6 (plan 4.2): one real fire on a test transition and a second check
    that does not fire again; 3.8 row 4: a fire with a bad token alerts after
    3 failed fires. Both put state.json (and the token) back on any exit."""

    def text(self, name):
        return (DRILLS / name).read_text()

    def test_fire_test_saves_and_restores_state_on_any_exit(self):
        t = self.text("fire-test.sh")
        self.assertLess(t.index("trap back EXIT"), t.index("status=done"))
        self.assertIn("step=s0-6-test", t)
        self.assertEqual(t.count("\nwatch_once\n"), 2)

    def test_bad_token_restores_the_real_token_first_on_any_exit(self):
        t = self.text("bad-token.sh")
        self.assertLess(t.index("trap back EXIT"), t.index("drill-invalid"))
        self.assertIn("mv -f \"$UNDO/fire-token\" \"$TOKEN\"", t)
        self.assertEqual(t.count("systemctl start derm-auto-watch.service"), 1)
        self.assertIn("for i in 1 2 3", t)

    def test_the_drills_parse(self):
        for name in ("fire-test.sh", "bad-token.sh"):
            subprocess.run(["bash", "-n", str(DRILLS / name)], check=True)
