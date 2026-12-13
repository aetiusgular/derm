"""Tests for the VM step planpair (goal G4 v3, condition 4 of the C47 lift,
and review M-1's case)."""
import sys
import unittest
from pathlib import Path

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import planpair  # noqa: E402

SAID = "derm run: OpenAI says this account's Codex plan is plus, not a workspace's, and root's file is pinned to this sign-in"
STORE = [("auth.json", 4006), ("auth.lock", 0)]


def start(ok=True, answered=True):
    return {"said": SAID if ok else "derm run: a program drives this chat ...; the chat does not start: x",
            "answered": answered}


class Judge(unittest.TestCase):
    def good(self):
        return {"pair": [start(), start()], "renew": {"driver": True, "check": (0, "OpenAI says the plan is plus")},
                "last": (0, "OpenAI says the plan is plus"), "before": STORE, "after": [("auth.json", 4010), ("auth.lock", 0)]}

    def test_everything_held_passes(self):
        self.assertEqual(planpair.judge(self.good())[0], "PASS")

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
        t["renew"]["check"] = (1, "derm agents: codex: box: a chat a program drives does not start: x")
        self.assertEqual(planpair.judge(t)[0], "FAIL")
        t = self.good()
        t["renew"]["driver"] = False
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


if __name__ == "__main__":
    unittest.main()
