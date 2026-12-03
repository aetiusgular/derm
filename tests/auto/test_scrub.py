"""auto-scrub (plan 3.7 row 5): the second layer before anything leaves the VM.

Held to derm's own redactor's recorded output (contracts/fixtures/redact/
hook-cases.json, recorded from redact.ts at e29ce27), not to hand-written
expectations (rules 9.12), plus the shapes this loop adds."""

import json
import tempfile
import unittest
from pathlib import Path

from helpers import REPO  # noqa: F401  (sets sys.path)
from autolib import scrub

FIX = json.loads((REPO / "contracts" / "fixtures" / "redact" / "hook-cases.json").read_text())


class RedactorPort(unittest.TestCase):
    def test_every_named_case_matches_the_typescript_redactor(self):
        for case in FIX["named"]:
            out, n = scrub.redact_text(case["text"])
            self.assertEqual((out, n), (case["out"], case["count"]), case["text"])

    def test_the_recorded_random_cases_match(self):
        for case in FIX["random"]["first"]:
            self.assertEqual(scrub.redact_text(case["text"]), (case["out"], case["count"]), repr(case["text"]))

    def test_the_recorded_pem_cases_match(self):
        for case in FIX["pem"]["first"]:
            self.assertEqual(scrub.redact_text(case["text"]), (case["out"], case["count"]), repr(case["text"]))


class LoopShapes(unittest.TestCase):
    """Shapes this loop's own secrets take (note CI F1, F13, F16; rules case 286)."""

    def check(self, secret):
        out, n = scrub.scrub_text("before " + secret + " after", [])
        self.assertNotIn(secret, out)
        self.assertGreaterEqual(n, 1)

    def test_a_fire_token_is_scrubbed(self):
        self.check("sk-ant-oat01-" + "A1b2C3d4" * 10)

    def test_an_openrouter_key_is_scrubbed(self):
        self.check("sk-or-v1-" + "0123456789abcdef" * 4)

    def test_an_ntfy_token_is_scrubbed(self):
        self.check("tk_" + "a1b2c3d4e5" * 3)

    def test_a_jwt_is_scrubbed(self):
        self.check("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVlLWhlcmU")

    def test_a_codex_refresh_token_is_scrubbed(self):
        self.check("rt_" + "Zx9_" * 10)

    def test_a_known_secret_value_is_scrubbed_wherever_it_appears(self):
        out, n = scrub.scrub_text("topic=x derm-topic-QmFzZTY0LWxvb2tz-xyz y", ["derm-topic-QmFzZTY0LWxvb2tz-xyz"])
        self.assertNotIn("derm-topic-QmFzZTY0LWxvb2tz-xyz", out)

    def test_plain_text_is_left_alone(self):
        text = "test step r02 passed: derm_project connected, 3 records"
        self.assertEqual(scrub.scrub_text(text, []), (text, 0))

    def test_a_tree_is_scrubbed_in_place_and_binary_files_are_dropped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "a.log").write_text("token=abc ghp_" + "a" * 36 + "\n")
            (p / "bin.dat").write_bytes(b"\x00\x01\x02sk-ant-xxxxxxxxxxxxxxxxxxxxxxxx")
            (p / "sub").mkdir()
            (p / "sub" / "b.txt").write_text("nothing here")
            report = scrub.scrub_tree(p, [])
            self.assertNotIn("abc", (p / "a.log").read_text())
            self.assertFalse((p / "bin.dat").exists())
            self.assertEqual(report["dropped"], ["bin.dat"])
            self.assertEqual((p / "sub" / "b.txt").read_text(), "nothing here")

    def test_a_link_in_the_tree_is_dropped_not_followed(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            p = Path(d)
            target = Path(outside) / "secret.txt"
            target.write_text("token=keepme")
            (p / "link.txt").symlink_to(target)
            scrub.scrub_tree(p, [])
            self.assertFalse((p / "link.txt").exists())
            self.assertEqual(target.read_text(), "token=keepme")


if __name__ == "__main__":
    unittest.main()
