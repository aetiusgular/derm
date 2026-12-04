"""Pi in the VM (Tony, 3 Dec 15:58 and 18:06): a Pi sign-in would be Tony's
Claude subscription (Pi 1.6.0's "Anthropic (Claude Pro/Max)"), so it serves
`tony` steps only, no `auto` step runs Pi on its stored sign-in, and Pi's
unattended turns stay on Qwen (plan 3.7 row 12). At this derm T4 has no
route for Pi at all (test_signin_route)."""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STEPS = REPO / "tests" / "vm" / "steps"


def header(path, key):
    m = re.search(r"^# %s: (\S+)" % key, path.read_text(), re.M)
    return m.group(1) if m else None


class PiSignin(unittest.TestCase):
    def test_signin_does_not_sign_pi_in_around_derm(self):
        # Superseded (Tony, 18:06): T4 signs in only through `derm agents
        # login`, which knows claude-code and codex; Pi has no route at this
        # derm, so signin.sh signs Pi in no way at all (test_signin_route).
        text = (REPO / "tests" / "vm" / "signin.sh").read_text()
        self.assertNotIn("pi auth login", text)

    def test_no_auto_step_runs_pi_on_its_stored_sign_in(self):
        for step in sorted(STEPS.glob("*.sh")):
            if header(step, "tag") != "auto":
                continue
            body = step.read_text()
            # `turn pi` uses Pi's stored sign-in; `turn pi-qwen` uses Qwen.
            self.assertIsNone(re.search(r"\bturn pi(?!-qwen)\b", body), step.name)

    def test_r05_is_a_tony_step(self):
        r05 = STEPS / "r05.sh"
        self.assertEqual(header(r05, "tag"), "tony")
        self.assertIn("tony_only", r05.read_text())

    def test_the_store_refusal_still_runs_unattended_on_qwen(self):
        r05r = STEPS / "r05r.sh"
        self.assertEqual(header(r05r, "tag"), "auto")
        self.assertEqual(header(r05r, "qwen"), "yes")
        body = r05r.read_text()
        self.assertIn("turn pi-qwen", body)
        self.assertIn("Permission denied", body)
        order = (STEPS / "ORDER").read_text().split()
        self.assertIn("r05r", order)


if __name__ == "__main__":
    unittest.main()
