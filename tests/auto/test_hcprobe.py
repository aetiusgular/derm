"""The VM step hcprobe (docs/home_collision_research.md), its writesh case
(review M3): the stand-in turn must count only when it ran, and the step must
fail when it did not, so a silent skip never reads as a pass.

Round 2 (r-20261215-0939) logged, for writesh-1: exit=1, derm_lines=2,
init_mode=none, no stand-in request (`stand-in requests:` empty) and
`decisions=-`. The step still passed. These tests hold that case red."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HC = REPO / "tests" / "vm" / "hcprobe.py"
STEP = REPO / "tests" / "vm" / "steps" / "hcprobe.sh"


def verdict(log_text, decisions):
    with tempfile.TemporaryDirectory() as d:
        log = Path(d) / "standin.log"
        if log_text is not None:
            log.write_text(log_text)
        return subprocess.run([sys.executable, "-I", str(HC), "writesh_verdict", str(log), decisions],
                              capture_output=True, text=True)


class WriteshVerdict(unittest.TestCase):
    def test_round_2s_values_are_not_run(self):
        # r-20261215-0939: no stand-in log line, no decision.
        p = verdict(None, "decisions=-")
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertTrue(p.stdout.startswith("not-run"), p.stdout)

    def test_requests_without_a_write_decision_are_not_run(self):
        p = verdict("request results=0 tools=1 key=1\n", "decisions=-")
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertTrue(p.stdout.startswith("not-run"), p.stdout)

    def test_a_turn_that_reached_both_calls_ran(self):
        log = "".join(f"request results={n} tools=1 key=1\n" for n in range(3))
        p = verdict(log, "decisions=Write:allow:allow,Bash:allow:allow")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(p.stdout.startswith("ran"), p.stdout)
        self.assertIn("write=allow", p.stdout)
        self.assertIn("bash=allow", p.stdout)

    def test_a_turn_the_gate_stopped_still_ran(self):
        # An Ask or a deny is a result for M3, not a skip.
        log = "".join(f"request results={n} tools=1 key=1\n" for n in range(2))
        p = verdict(log, "decisions=Write:deny:ask")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("write=deny/ask", p.stdout)


class StepFailsOnASkip(unittest.TestCase):
    def test_the_step_judges_writesh_and_fails_when_no_variant_ran(self):
        text = STEP.read_text()
        self.assertIn("writesh_verdict", text)
        self.assertRegex(text, r'fail "NOT SETTLED: writesh')

    def test_the_writesh_turn_runs_untapped(self):
        # r-20261215-0956: derm refused both variants before Claude Code
        # started: "--settings sets ANTHROPIC_BASE_URL, so claude-code would
        # not reach the model tap" (v0.2.0 run/tap/mod.rs:208-216). With
        # --no-tap derm skips the tap's environment (run/mod.rs:2092-2096).
        import re
        text = STEP.read_text()
        call = re.search(r'^\s*CHAT_FLAGS=\(([^)]*)\) chat "writesh-\$v-1"', text, re.M)
        self.assertIsNotNone(call, "the stand-in turn's chat must be started with derm run flags")
        self.assertIn("--no-tap", call.group(1))
        self.assertIn('"${CHAT_FLAGS[@]}"', text)

    def test_the_step_keeps_derms_own_lines_for_writesh(self):
        self.assertIn("dermlines", STEP.read_text())

    def test_dermlines_keeps_derm_words_and_drops_credentials(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "out"
            f.write_text("derm run: refused: a reason\nnot derm\n"
                         "derm run: proxy http://u:secret@127.0.0.1:1\n" + "derm run: x\n" * 30)
            p = subprocess.run([sys.executable, "-I", str(HC), "dermlines", str(f)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        lines = p.stdout.splitlines()
        self.assertEqual(lines[0], "derm run: refused: a reason")
        self.assertNotIn("secret", p.stdout)
        self.assertLessEqual(len(lines), 12)


if __name__ == "__main__":
    unittest.main()
