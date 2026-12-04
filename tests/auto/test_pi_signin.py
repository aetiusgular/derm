"""Pi's sign-in in the VM (Tony, 3 Dec 15:58): Pi 1.6.0's /login is a menu of
providers; signin.sh pins it to `anthropic`, "Anthropic (Claude Pro/Max)",
which Pi marks a subscription (dist/bundle/chunks/anthropic.js,
`isSubscription:!0`). So Pi's sign-in is for `tony` steps only, no `auto`
step runs Pi against a subscription model, and Pi's unattended turns stay on
Qwen (plan 3.7 row 12)."""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STEPS = REPO / "tests" / "vm" / "steps"


def header(path, key):
    m = re.search(r"^# %s: (\S+)" % key, path.read_text(), re.M)
    return m.group(1) if m else None


class PiSignin(unittest.TestCase):
    def test_signin_pins_pis_provider_to_anthropic(self):
        text = (REPO / "tests" / "vm" / "signin.sh").read_text()
        self.assertIn("/usr/local/bin/pi auth login anthropic", text)
        self.assertIn("Copy code login (headless)", text)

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
