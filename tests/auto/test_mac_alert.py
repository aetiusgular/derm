"""3.8 row 1: the Mac is unreachable when its milestone is due. Tony is told
once when a `mac:` item waits in state.json and the Mac is offline on the
tailnet, and once when it is back. Found missing before the 3.8 drill
(4 Dec 01:40): auto-health read the Mac's state, nothing acted on it."""

import json

from helpers import AutoCase, git
from autolib import watch


class MacDue(AutoCase):
    def state(self, waits):
        seed = self.tmp / "seed"
        git(seed, "pull", "-q", "origin", "main")
        (seed / "state.json").write_text(json.dumps(
            {"step": "M1", "status": "waiting", "updated": "2026-12-04T09:40:00Z", "session": "",
             "next": "A3", "waitsFor": waits, "note": "drill"}) + "\n")
        git(seed, "commit", "-qam", "state")
        git(seed, "push", "-q", "origin", "main")

    def watch_once(self, mac_ok, sent):
        self.write_cfg(ci_api="")
        watch.run_check(watch.load_cfg(),
                        health=lambda cfg: [{"name": "mac", "ok": mac_ok, "detail": "x"}],
                        alert=lambda key, line, **kw: sent.append((key, line, kw.get("clear", False))) or True)

    def test_one_alert_while_m1_is_due_and_the_mac_is_offline_then_one_when_back(self):
        self.state(["mac:m1-screens"])
        sent = []
        for _ in range(3):
            self.watch_once(False, sent)
        mac = [s for s in sent if s[0].startswith("mac-")]
        self.assertEqual(len(mac), 1, sent)
        self.assertIn("m1-screens", mac[0][1])
        self.assertFalse(mac[0][2])
        self.watch_once(True, sent)
        self.watch_once(True, sent)
        mac = [s for s in sent if s[0].startswith("mac-")]
        self.assertEqual(len(mac), 2, sent)
        self.assertTrue(mac[1][2])

    def test_no_alert_when_nothing_waits_on_the_mac(self):
        self.state(["vm:r-1"])
        sent = []
        self.watch_once(False, sent)
        self.assertEqual([s for s in sent if s[0].startswith("mac-")], [])
