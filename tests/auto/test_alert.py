"""auto-alert (plan 3.7 row 20): one line, no secret, no repository text, at
most one per problem per 6 hours and one when it clears, below the GPU
watchdog's kill alert; ntfy.sh with a topic name and no token (note CI F13 to
F15)."""

import unittest
from datetime import timedelta

from helpers import AutoCase
from autolib import alert
from standins.http import NtfyServer


class Alert(AutoCase):
    def setUp(self):
        super().setUp()
        self.topic = "derm-" + "Qx7" * 13
        self.secret("ntfy-topic", self.topic)

    def alerter(self, srv):
        self.write_cfg(ntfy_base=srv.url)
        return alert.Alerter(alert.load_cfg())

    def test_one_line_reaches_derms_topic_with_a_priority_below_urgent(self):
        with NtfyServer() as srv:
            self.assertTrue(self.alerter(srv).send("vm-down", "derm VM: restore failed twice"))
            m = srv.messages()[0]
            self.assertEqual(m["topic"], self.topic)
            self.assertEqual(m["message"], "derm VM: restore failed twice")
            self.assertIn(m["priority"], ("default", "high"))
            self.assertNotEqual(m["priority"], "urgent")
            self.assertEqual(srv.requests[0]["headers"].get("authorization"), None)

    def test_at_most_one_per_problem_per_6_hours(self):
        with NtfyServer() as srv:
            a = self.alerter(srv)
            self.assertTrue(a.send("k", "one"))
            self.set_now(self.now + timedelta(hours=5, minutes=59))
            self.assertFalse(alert.Alerter(alert.load_cfg()).send("k", "two"))
            self.set_now(self.now + timedelta(minutes=2))
            self.assertTrue(alert.Alerter(alert.load_cfg()).send("k", "three"))
            self.assertEqual(len(srv.requests), 2)

    def test_a_clear_is_sent_once_and_only_after_an_alert(self):
        with NtfyServer() as srv:
            a = self.alerter(srv)
            self.assertFalse(a.clear("k", "k cleared"))
            a.send("k", "down")
            self.assertTrue(a.clear("k", "k cleared"))
            self.assertFalse(a.clear("k", "k cleared"))
            self.assertEqual([m["message"] for m in srv.messages()], ["down", "k cleared"])

    def test_more_than_one_line_or_a_long_line_is_refused(self):
        with NtfyServer() as srv:
            a = self.alerter(srv)
            for bad in ["a\nb", "x" * 201, "carriage\rreturn"]:
                with self.assertRaises(ValueError):
                    a.send("k" + str(len(bad)), bad)
            self.assertEqual(srv.requests, [])

    def test_a_secret_in_the_line_is_scrubbed_before_it_leaves(self):
        with NtfyServer() as srv:
            self.secret("fire-token", "sk-ant-oat01-" + "z" * 40)
            a = self.alerter(srv)
            a.send("k", "fire failed with token sk-ant-oat01-" + "z" * 40)
            self.assertNotIn("zzzz", srv.messages()[0]["message"])

    def test_no_topic_means_no_alert_and_no_crash(self):
        (self.tmp / "etc" / "secrets" / "ntfy-topic").unlink()
        with NtfyServer() as srv:
            self.assertFalse(self.alerter(srv).send("k", "x"))
            self.assertEqual(srv.requests, [])


if __name__ == "__main__":
    unittest.main()


class RateLimitedIsNotUnsent(AutoCase):
    """After the fifth network-cut drill (4 Dec 10:11) the held alert
    "held (lact)" stayed in root's outbox with the network back: its key had
    been sent at ~08:25, inside the 6-hour window, and the alerter answered
    False, which the outbox reads as "could not leave", so it was tried at
    every check for 6 hours. A rate-limited alert has been told already:
    None, not False."""

    def test_inside_the_window_is_none_and_unreachable_is_false(self):
        self.secret("ntfy-topic", "derm-" + "Qx7" * 13)
        with NtfyServer() as srv:
            self.write_cfg(ntfy_base=srv.url)
            self.assertTrue(alert.Alerter(alert.load_cfg()).send("k", "one"))
            self.assertIsNone(alert.Alerter(alert.load_cfg()).send("k", "two"))
        self.write_cfg(ntfy_base="http://127.0.0.1:9")
        self.assertIs(alert.Alerter(alert.load_cfg()).send("other", "three"), False)

    def test_the_outbox_drops_what_is_rate_limited(self):
        from autolib import recover
        rs = self.tmp / "rs"
        rs.mkdir()
        self.write_cfg(root_state=str(rs))
        cfg = recover.load_cfg()
        recover._send(cfg, lambda *a, **k: False, "reboot-held:foreign_gpu_job", "held (lact)")
        self.assertEqual(len(recover.read_json(rs / "outbox.json", [])), 1)
        recover.flush(cfg, lambda *a, **k: None, self.now)
        self.assertEqual(recover.read_json(rs / "outbox.json", []), [])
