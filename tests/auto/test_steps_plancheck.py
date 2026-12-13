"""Tests for the VM step plancheck (goal G4 v3, condition 1 of the C47 lift):
`derm agents plan <slug>` on the stored sign-in, twice."""
import sys
import unittest
from pathlib import Path

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import plancheck  # noqa: E402

OK = ("codex: box: OpenAI says the plan is plus; a chat a program drives may start on it, with root's file pinned to "
      "this sign-in (sudo derm agents policy box --write)")


def rec(passed=True, plan="plus"):
    return {"kind": "signin.plan", "chatId": "agents-box",
            "detail": {"account": "derm-box", "passed": passed, "plan": plan if passed else None,
                       "admitted": ["auth.openai.com:443"], "refused": [], "failed": []}}


class Judge(unittest.TestCase):
    def test_two_passing_checks_each_recorded_pass(self):
        runs = [(0, OK), (0, OK)]
        self.assertEqual(plancheck.judge(runs, [rec(), rec()]), ("PASS", "plus, twice; both recorded"))

    def test_a_workspace_or_unknown_plan_is_a_fail_not_a_pass(self):
        for p in ("team", "enterprise", "unknown"):
            line = OK.replace("plus", p)
            word, why = plancheck.judge([(0, line), (0, line)], [rec(plan=p), rec(plan=p)])
            self.assertEqual(word, "FAIL", (p, why))

    def test_a_refused_check_is_a_fail_with_derms_reason(self):
        no = "derm agents: codex: box: a chat a program drives does not start: the plan could not be asked of OpenAI (x)"
        word, why = plancheck.judge([(1, no), (0, OK)], [rec(passed=False), rec()])
        self.assertEqual(word, "FAIL")
        self.assertIn("could not be asked", why)

    def test_the_second_check_must_pass_too_the_account_still_signed_in(self):
        no = "derm agents: codex: box: a chat a program drives does not start: Codex has no sign-in on this account"
        word, why = plancheck.judge([(0, OK), (1, no)], [rec(), rec(passed=False)])
        self.assertEqual(word, "FAIL")
        self.assertIn("second", why)

    def test_a_missing_record_is_not_settled(self):
        word, why = plancheck.judge([(0, OK), (0, OK)], [rec()])
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("record", why)

    def test_the_command_is_the_persons_derm_agents_plan(self):
        self.assertEqual(plancheck.argv("/usr/local/bin/derm", "tester", 1001, "box")[-4:],
                         ["/usr/local/bin/derm", "agents", "plan", "box"])
        a = plancheck.argv("/usr/local/bin/derm", "tester", 1001, "box")
        self.assertEqual(a[:6], ["/usr/sbin/runuser", "-u", "tester", "--", "/usr/bin/env", "-i"])


CHANGED = [((4006, 1, 2), (4010, 3, 4)), ((4010, 3, 4), (4012, 5, 6))]


class Lows(unittest.TestCase):
    """Review of 6872d6a1: PC-L1 to PC-L4."""

    def test_l1_root_must_see_auth_json_change_on_each_run(self):
        self.assertEqual(plancheck.judge([(0, OK), (0, OK)], [rec(), rec()], "box", CHANGED)[0], "PASS")
        same = [CHANGED[0], ((4010, 3, 4), (4010, 3, 4))]
        word, why = plancheck.judge([(0, OK), (0, OK)], [rec(), rec()], "box", same)
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("second", why)

    def test_l2_only_this_accounts_records_since_the_start_count(self):
        other = dict(rec(), chatId="agents-other")
        old = dict(rec(), at=1)
        got = plancheck.own_records([rec() | {"at": 100}, other | {"at": 100}, old], "box", 50)
        self.assertEqual(len(got), 1)

    def test_l3_another_slug_passes_with_its_own_line(self):
        line = OK.replace("codex: box:", "codex: max:")
        self.assertEqual(plancheck.judge([(0, line), (0, line)], [rec(), rec()], "max", CHANGED)[0], "PASS")

    def test_l4_a_timeout_or_a_crash_is_not_settled(self):
        for rc in ("a timeout", -9):
            word, _ = plancheck.judge([(rc, ""), (0, OK)], [rec(), rec()], "box", CHANGED)
            self.assertEqual(word, "NOT SETTLED", rc)


if __name__ == "__main__":
    unittest.main()
