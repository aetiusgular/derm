"""auto-state (plan 3.2, 3.7 row 3): the only writer of state.json; it refuses a
malformed state before anything is committed."""

import json
import unittest

from helpers import AutoCase, git
from autolib import state

GOOD = {"step": "A1", "status": "waiting", "updated": "2026-12-04T10:00:00Z",
        "session": "https://claude.ai/code/session_01abc", "next": "A2",
        "waitsFor": ["vm:r-20261204-0001", "ci:91e3a47", "tony:AC-16", "mac:m1-orca",
                     "limit:claude-code:2026-12-04T15:00:00Z", "limit:driver:unknown"],
        "note": "A1 lanes pushed"}


class Validate(unittest.TestCase):
    def test_a_good_state_has_no_errors(self):
        self.assertEqual(state.validate(GOOD), [])

    def test_each_malformed_field_is_named(self):
        cases = {
            "status": dict(GOOD, status="finished"),
            "updated": dict(GOOD, updated="yesterday"),
            "unknown": dict(GOOD, extra=1),
            "missing": {k: v for k, v in GOOD.items() if k != "step"},
            "waitsFor": dict(GOOD, waitsFor=["vm:"]),
            "limit": dict(GOOD, waitsFor=["limit:openai:unknown"]),
            "limit time": dict(GOOD, waitsFor=["limit:codex:tomorrow"]),
            "note newline": dict(GOOD, note="a\nb"),
            "note long": dict(GOOD, note="x" * 201),
            "step": dict(GOOD, step="A1; rm -rf /"),
            "next": dict(GOOD, next=3),
            "session": dict(GOOD, session="javascript:alert(1)"),
        }
        for name, bad in cases.items():
            self.assertNotEqual(state.validate(bad), [], name)

    def test_a_wait_item_with_shell_or_space_is_refused(self):
        for w in ["vm:a b", "ci:$(id)", "tony:x;y", "vm:" + "a" * 129]:
            self.assertNotEqual(state.validate(dict(GOOD, waitsFor=[w])), [], w)


class Write(AutoCase):
    def test_a_good_state_is_committed_and_pushed(self):
        state.write(self.results, GOOD, "test")
        self.assertEqual(json.loads(self.remote_file("state.json")), GOOD)

    def test_a_malformed_state_writes_nothing(self):
        before = (self.results / "state.json").read_text()
        with self.assertRaises(state.StateError):
            state.write(self.results, dict(GOOD, status="nope"), "test")
        self.assertEqual((self.results / "state.json").read_text(), before)
        self.assertEqual(git(self.results, "status", "--porcelain"), "")

    def test_waits_are_added_and_removed_after_a_remote_change(self):
        # Another writer (the driver in the cloud) pushed first.
        other = self.tmp / "other"
        git(self.tmp, "clone", "-q", str(self.remote), str(other))
        git(other, "config", "user.name", "o")
        git(other, "config", "user.email", "o@example.invalid")
        s = json.loads((other / "state.json").read_text())
        s.update(status="waiting", waitsFor=["vm:r1"])
        (other / "state.json").write_text(json.dumps(s))
        git(other, "commit", "-qam", "driver")
        git(other, "push", "-q")
        state.update_waits(self.results, add=["limit:codex:unknown"], remove=[], message="limit")
        got = json.loads(self.remote_file("state.json"))
        self.assertEqual(got["waitsFor"], ["vm:r1", "limit:codex:unknown"])
        state.update_waits(self.results, add=[], remove=["limit:codex:unknown"], message="clear")
        self.assertEqual(json.loads(self.remote_file("state.json"))["waitsFor"], ["vm:r1"])


if __name__ == "__main__":
    unittest.main()


class Seed(AutoCase):
    """The first check clones the results repository Tony made (T3) and, when
    it is empty, seeds it with a state that never fires: blocked on Tony's
    "auto, start" (T7)."""

    def test_an_empty_results_repository_is_seeded_blocked(self):
        empty = self.tmp / "empty.git"
        git(self.tmp, "init", "-q", "--bare", "-b", "main", str(empty))
        target = self.tmp / "var" / "results2"
        self.write_cfg(results=str(target), results_remote=str(empty))
        from autolib import common
        common.ensure_results(common.load_cfg())
        s = json.loads((target / "state.json").read_text())
        self.assertEqual(s["status"], "blocked")
        self.assertEqual(s["waitsFor"], ["tony:auto-start"])
        self.assertEqual(state.validate(s), [])
        for d in ("queue", "queue/held", "results", "heartbeat"):
            self.assertTrue((target / d).is_dir(), d)
        self.remote = empty
        self.assertIsNotNone(self.remote_file("state.json"))
        common.ensure_results(common.load_cfg())  # a second call changes nothing


class FiredSessionUrl(unittest.TestCase):
    """S0-6's real fire (4 Dec 14:30:41): /fire answered with
    claude_code_session_url https://claude.ai/code/cse_01TRckF7WTRveRTtRNDmukZC.
    The driver records its session in state.json, and that shape must pass."""

    def test_the_fired_shape_and_the_older_shape_pass(self):
        from autolib import state
        for url in ("https://claude.ai/code/cse_01TRckF7WTRveRTtRNDmukZC",
                    "https://claude.ai/code/session_01abc", ""):
            self.assertTrue(state.SESSION.match(url), url)
        for bad in ("https://claude.ai/code/cse_", "https://evil.example/code/cse_1", "https://claude.ai/code/x_1"):
            self.assertFalse(state.SESSION.match(bad), bad)
