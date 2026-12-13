"""Tests for the VM step planpair (goal G4 v3, condition 4 of the C47 lift,
and review M-1's case).

Changed with the planpair review (PP-H1, PP-M1, PP-M2, PP-L1 to PP-L3): the
run's shape now carries times. The M-1 part is a list of attempts, each with
the check's start and end, the driver's send and answer, and root's lstat poll
of auth.json; a second account/read on the same chat follows them. The old
"renew" field is gone, so the old forged runs were rewritten to the new shape;
what each old test asserts is kept."""
import os
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import planpair  # noqa: E402

SAID = "derm run: OpenAI says this account's Codex plan is plus, not a workspace's, and root's file is pinned to this sign-in"
STORE = [("auth.json", 4006), ("auth.lock", 0)]
PLUS = "derm agents: codex: box: OpenAI says the plan is plus"


def start(ok=True, answered=True, at=0.0):
    return {"said": SAID if ok else "derm run: a program drives this chat ...; the chat does not start: x",
            "answered": answered, "start": at, "line_at": at + 3.0 if ok else None}


def attempt(cs=10.0, ce=16.0, ds=13.0, da=14.5, check=(0, PLUS), driver=True, delay=3.0):
    return {"delay": delay, "cs": cs, "ce": ce, "check": check, "ds": ds, "da": da, "driver": driver}


class Judge(unittest.TestCase):
    def good(self):
        # The driver's window is 13.0 to 14.5 and the check's 10.0 to 16.0;
        # auth.json was rewritten at 14.2 (the chat's) and 15.1 (the check's),
        # and at 30.4, inside the second read's window (30.0 to 31.0).
        return {"policy": 0, "pair": [start(), start()], "chat": start(at=5.0),
                "attempts": [attempt()], "second": {"ds": 30.0, "da": 31.0, "driver": True},
                "rewrites": [3.1, 3.4, 8.0, 14.2, 15.1, 30.4],
                "last": (0, PLUS), "before": STORE, "after": [("auth.json", 4010), ("auth.lock", 0)]}

    def test_everything_held_passes(self):
        word, why = planpair.judge(self.good())
        self.assertEqual(word, "PASS", why)
        self.assertIn("overlap", why)

    def test_a_pair_start_that_did_not_pass_its_check_fails(self):
        t = self.good()
        t["pair"][1] = start(ok=False)
        word, why = planpair.judge(t)
        self.assertEqual(word, "FAIL")
        self.assertIn("second", why)

    def test_a_start_that_never_answered_is_not_settled(self):
        t = self.good()
        t["pair"][0] = start(answered=False)
        self.assertEqual(planpair.judge(t)[0], "NOT SETTLED")

    def test_m1_the_check_during_the_chats_own_renewal_must_pass_and_the_driver_get_its_answer(self):
        t = self.good()
        t["attempts"][0]["check"] = (1, "derm agents: codex: box: a chat a program drives does not start: x")
        self.assertEqual(planpair.judge(t)[0], "FAIL")
        t = self.good()
        t["attempts"][0]["driver"] = False
        self.assertEqual(planpair.judge(t)[0], "FAIL")

    def test_signed_out_after_is_a_fail(self):
        t = self.good()
        t["last"] = (1, "derm agents: codex: box: a chat a program drives does not start: Codex has no sign-in")
        word, why = planpair.judge(t)
        self.assertEqual(word, "FAIL")
        self.assertIn("signed", why)

    def test_a_torn_store_is_a_fail(self):
        for after in ([("auth.lock", 0)], [("auth.json", 0), ("auth.lock", 0)],
                      [("auth.json", 4006), ("auth.lock", 0), (".auth-1234", 4006)]):
            t = self.good()
            t["after"] = after
            self.assertEqual(planpair.judge(t)[0], "FAIL", after)

    def test_the_driven_line_is_the_accounts_app_server_line(self):
        self.assertEqual(planpair.driven_argv("/usr/local/bin/derm", "box", "/srv/agents/pa"),
                         ["/usr/local/bin/derm", "run", "codex", "--boundary", "none", "--account", "box", "--cwd",
                          "/srv/agents/pa", "--", "app-server"])

    # PP-H1: the overlap must be shown, not assumed.

    def test_pp_h1_windows_that_do_not_overlap_are_not_settled(self):
        t = self.good()
        t["attempts"] = [attempt(cs=10.0, ce=12.0, ds=13.0, da=14.5)]
        t["rewrites"] = [11.5, 14.2, 30.4]
        word, why = planpair.judge(t)
        self.assertEqual(word, "NOT SETTLED", why)
        self.assertIn("overlap", why)

    def test_pp_h1_one_rewrite_inside_both_windows_is_not_two_renewals(self):
        t = self.good()
        t["rewrites"] = [14.2, 30.4]
        self.assertEqual(planpair.judge(t)[0], "NOT SETTLED")

    def test_pp_h1_any_attempt_that_shows_it_settles_it(self):
        t = self.good()
        t["attempts"] = [attempt(cs=10.0, ce=12.0, ds=13.0, da=14.5, delay=3.0),
                         attempt(cs=20.0, ce=26.0, ds=23.0, da=24.5, delay=3.0)]
        t["rewrites"] = [11.5, 14.2, 24.2, 25.1, 30.4]
        self.assertEqual(planpair.judge(t)[0], "PASS")

    def test_pp_h1_overlap_needs_one_rewrite_in_each_window_and_two_in_all(self):
        a = attempt()
        self.assertTrue(planpair.overlap([14.2, 15.1], a)[0])
        self.assertTrue(planpair.overlap([13.5, 14.2], a)[0])
        self.assertFalse(planpair.overlap([14.2], a)[0])
        self.assertFalse(planpair.overlap([11.0, 15.1], a)[0])  # nothing in the driver's window
        self.assertFalse(planpair.overlap([14.2, 17.0], a)[0])  # the second is after the check
        self.assertFalse(planpair.overlap([14.2, 15.1], attempt(cs=15.0, ce=20.0, ds=13.0, da=14.5))[0])
        self.assertFalse(planpair.overlap([14.2, 15.1], attempt(ds=None, da=None))[0])

    def test_pp_h1_the_next_send_is_staggered_from_what_the_last_attempt_measured(self):
        # The chat's rewrite came 1.2 s after its send, the check's 5.1 s after
        # its start: the next send goes 5.1 - 1.2 / 2 = 4.5 s after the start.
        self.assertAlmostEqual(planpair.stagger(attempt(cs=10.0, ce=16.0, ds=11.0, da=12.5, delay=1.0),
                                                [12.2, 15.1]), 4.5, places=3)
        # Nothing to measure by: a second later than the last.
        self.assertAlmostEqual(planpair.stagger(attempt(delay=3.0), []), 4.0, places=3)
        self.assertGreaterEqual(planpair.stagger(attempt(cs=10.0, ce=16.0, ds=10.0, da=19.0, delay=0.0), [18.9, 10.2]), 0.0)
        # The first send: the pair's first rewrite, less a second.
        self.assertAlmostEqual(planpair.first_delay([3.4, 3.1, 8.0], 0.0), 2.1, places=3)
        self.assertEqual(planpair.first_delay([], 0.0), 0.0)

    def test_pp_h1_root_polls_auth_json_by_lstat_and_sees_each_replacement(self):
        self.assertTrue(0.010 <= planpair.POLL <= 0.020)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "auth.json")
            p.write_text("a")
            w = planpair.Watch(str(p))
            w.start()
            try:
                for n in range(3):
                    time.sleep(0.1)
                    tmp = Path(d, f".auth-{n}")
                    tmp.write_text("b" * (n + 2))
                    os.replace(tmp, p)
                time.sleep(0.1)
            finally:
                w.stop()
            self.assertEqual(len(w.times()), 3, w.times())
            self.assertEqual(w.times(), sorted(w.times()))

    # PP-M1: the chat's renewal must be shown to have worked.

    def test_pp_m1_the_second_read_on_the_same_chat_must_rewrite_auth_json(self):
        t = self.good()
        t["rewrites"] = [14.2, 15.1]
        word, why = planpair.judge(t)
        self.assertEqual(word, "FAIL", why)
        self.assertIn("second", why)
        t = self.good()
        t["second"]["driver"] = False
        self.assertEqual(planpair.judge(t)[0], "FAIL")

    # PP-L1: a failed pin is its own NOT SETTLED.

    def test_pp_l1_a_failed_policy_write_is_not_settled_and_says_so(self):
        word, why = planpair.judge({"policy": 1})
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("policy --write", why)

    # PP-L2: a timed-out check is NOT SETTLED, and its whole group goes.

    def test_pp_l2_a_timed_out_check_is_not_settled(self):
        t = self.good()
        t["attempts"][0]["check"] = ("a timeout", "")
        self.assertEqual(planpair.judge(t)[0], "NOT SETTLED")
        t = self.good()
        t["last"] = ("a timeout", "")
        self.assertEqual(planpair.judge(t)[0], "NOT SETTLED")

    def test_pp_l2_run_group_kills_the_whole_group_on_a_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            pid = Path(d, "pid")
            rc, _ = planpair.run_group(["/bin/sh", "-c", f"sleep 30 & echo $! > {pid}; wait"], 1)
            self.assertEqual(rc, "a timeout")
            child = int(pid.read_text())
            for _ in range(50):
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                os.kill(child, signal.SIGKILL)
                self.fail("the check's child outlived the timeout")
        self.assertEqual(planpair.run_group(["/bin/sh", "-c", "echo hi; exit 3"], 5), (3, "hi\n"))

    # PP-L3: no kill while Codex may still be renewing.

    def test_pp_l3_end_waits_past_codexs_refresh_timeout_before_a_kill(self):
        self.assertGreater(planpair.END_GRACE, 45)
        waited = []

        class P:
            pid = 0
            stdin = type("S", (), {"close": lambda self: None})()

            def wait(self, timeout=None):
                waited.append(timeout)
                return 0

        d = planpair.Driven.__new__(planpair.Driven)
        d.p = P()
        d.end()
        self.assertEqual(waited, [planpair.END_GRACE])

    # PP-M2: times go with every line.

    def test_pp_m2_the_derm_lines_arrival_is_kept(self):
        d = planpair.Driven.__new__(planpair.Driven)
        d.err = [(7.5, "something"), (8.25, SAID)]
        self.assertEqual(d.said(), SAID)
        self.assertEqual(d.said_at(), 8.25)
        d.err = [(7.5, "derm run: the chat does not start: x")]
        self.assertEqual(d.said(), "derm run: the chat does not start: x")
        self.assertIsNone(d.said_at())

    def test_pp_m2_times_are_printed_from_the_steps_start(self):
        self.assertEqual(planpair.rel(1012.3456, 1000.0), "+12.346 s")
        self.assertEqual(planpair.rel(None, 1000.0), "never")


if __name__ == "__main__":
    unittest.main()
