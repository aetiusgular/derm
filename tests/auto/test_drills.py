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
