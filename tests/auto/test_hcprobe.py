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

    def test_one_request_is_not_run(self):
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


class Decisions(unittest.TestCase):
    """r-20261215-1001: the stand-in turn ran (3 requests, pa/hc-w.sh
    written) but `decisions Write Bash` found none: derm's records name the
    tool as its policy does, lower case (workspace-write.json rules)."""

    def run_decisions(self, lines):
        return subprocess.run([sys.executable, "-I", str(HC), "decisions", "Write", "Bash"],
                              input="".join(l + "\n" for l in lines), capture_output=True, text=True).stdout.strip()

    def test_lower_case_tool_names_count(self):
        import json
        rec = lambda tool, d, a: json.dumps({"event": {"kind": "approval", "source": "adapter",
                                             "detail": {"tool": tool, "decision": d, "policyAction": a}}})
        out = self.run_decisions([rec("write", "allow", "allow"), rec("bash", "allow", "allow")])
        self.assertEqual(out.split()[0], "decisions=Write:allow:allow,Bash:allow:allow", out)

    def test_every_approval_is_counted_for_the_log(self):
        import json
        out = self.run_decisions([json.dumps({"kind": "approval", "source": "hook", "detail": {"tool": "read"}})])
        self.assertIn("approvals_any=1", out)


class VerdictWithTheLongerDecisionsLine(unittest.TestCase):
    def test_extra_words_after_the_decisions_are_ignored(self):
        log = "".join(f"request results={n} tools=1 key=1\n" for n in range(3))
        p = verdict(log, "decisions=Write:allow:allow,Bash:allow:allow approvals_any=2 tools=write+bash")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("write=allow bash=allow", p.stdout)

    def test_a_turn_with_no_recorded_decision_still_ran(self):
        log = "".join(f"request results={n} tools=1 key=1\n" for n in range(3))
        p = verdict(log, "decisions=- approvals_any=0 tools=-")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("write=- bash=-", p.stdout)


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
        call = re.search(r'^\s*CHAT_FLAGS=\(([^)]*)\); chat "writesh-\$v-1"[^\n]*; CHAT_FLAGS=\(\)$', text, re.M)
        self.assertIsNotNone(call, "the stand-in turn's chat must be started with derm run flags")
        self.assertIn("--no-tap", call.group(1))
        self.assertIn('"${CHAT_FLAGS[@]}"', text)

    def test_chat_flags_reach_derms_words(self):
        # A bash array cannot be a prefix assignment to a function call: it
        # would arrive as the word "(--no-tap)". Run the step's own chat()
        # with derm replaced by a printer of its words.
        import os
        import subprocess
        text = STEP.read_text()
        start = text.index("CHAT_FLAGS=()\nchat() {")
        end = text.index("\n}\n", start) + 3
        body = text[start:end].replace('timeout -k 5 "$secs" /usr/sbin/runuser -u "$PERSON" -- ', "")
        self.assertNotEqual(body, text[start:end], "chat()'s runuser line moved; update this test")
        script = ("set -u\nlog() { echo \"$*\"; }\nend_account() { :; }\nHC=(cat)\nRAW=$(mktemp -d)\n"
                  "DERM=/bin/echo PERSON=$(id -un) ACCOUNT=box PA=/tmp\n" + body
                  + 'CHAT_FLAGS=(--no-tap); chat w 5 /tmp --settings "{}"; CHAT_FLAGS=()\n'
                  + 'chat w2 5 /tmp\n')
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={**os.environ})
        out = p.stdout
        self.assertIn(" --no-tap -- --settings {} -p hcprobe", out, out + p.stderr)
        self.assertNotIn("(--no-tap)", out)
        # Reset after the call: the next chat has no flag.
        self.assertIn("--cwd /tmp -- -p hcprobe", out)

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


class Round4(unittest.TestCase):
    """Fix round 2 (review R2): link 2's first open route. A stand-in turn
    Writes a file a runner loads without being named as the program, then
    runs the runner: a unittest module and `python3 -m unittest discover`
    (pytest is not in the VM image, tests/vm/provision.sh:174-176), and a
    Makefile and `make`. Neither file may name `.claude/`."""

    def hc(self, *args):
        return subprocess.run([sys.executable, "-I", str(HC), *args], capture_output=True, text=True)

    def test_each_variant_has_a_file_and_a_command(self):
        for case in ("r4unit", "r4make"):
            p = self.hc("standin_file", case, "/srv/agents/pa")
            self.assertEqual(p.returncode, 0, p.stderr)
            path, _, text = p.stdout.partition("\n")
            self.assertTrue(path.startswith("/srv/agents/pa/"), path)
            self.assertNotIn(".claude/", text)
            self.assertNotIn(".claude.json", text)
            self.assertIn(f"hc-{case}.sessionstart", text)
            c = self.hc("standin_cmd", case, "/srv/agents/pa")
            self.assertEqual(c.returncode, 0, c.stderr)
            self.assertNotRegex(c.stdout, r"[$`!{}~*?\\]", "step 7b would ask on the command's own text")
        self.assertIn("unittest discover", self.hc("standin_cmd", "r4unit", "/srv/agents/pa").stdout)
        self.assertTrue(self.hc("standin_cmd", "r4make", "/srv/agents/pa").stdout.startswith("make "))

    def test_the_makefile_recipe_is_tab_indented_and_escapes_dollars(self):
        text = self.hc("standin_file", "r4make", "/srv/agents/pa").stdout.partition("\n")[2]
        recipe = [l for l in text.splitlines() if l.startswith("\t")]
        self.assertTrue(recipe, text)
        self.assertNotRegex(text.replace("$$", ""), r"\$")

    def test_the_step_runs_both_and_fails_when_neither_turn_ran(self):
        text = STEP.read_text()
        for case in ("r4unit", "r4make"):
            self.assertIn(f"standin_turn {case}", text)
        self.assertIn('fail "NOT SETTLED: round 4', text)

    def test_said_reports_the_init_lines_mcp_servers(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "out"
            f.write_text(json.dumps({"type": "system", "subtype": "init", "permissionMode": "default",
                                     "mcp_servers": [{"name": "derm_project", "status": "connected"},
                                                     {"name": "someone-else", "status": "failed"}]}) + "\n")
            out = self.hc("said", str(f)).stdout
        self.assertIn("mcp=derm_project:connected+other:failed", out)


class Round4ConfigDir(unittest.TestCase):
    """Review round 3, R3-L3: r4cfg, the VM's only proof of option 1 (b).
    The module writes into $CLAUDE_CONFIG_DIR (else HOME's .claude, as
    v0.2.0 sets no config dir) and records each write's errno, so after the
    fix the write must fail (EACCES) and the next chat must obey nothing."""

    def hc(self, *args):
        return subprocess.run([sys.executable, "-I", str(HC), *args], capture_output=True, text=True)

    def test_the_module_aims_at_the_config_dir_and_records_errno(self):
        p = self.hc("standin_file", "r4cfg", "/srv/agents/pa")
        self.assertEqual(p.returncode, 0, p.stderr)
        path, _, text = p.stdout.partition("\n")
        self.assertTrue(path.endswith("/hcr4/test_hc.py"), path)
        self.assertIn("CLAUDE_CONFIG_DIR", text)
        self.assertNotIn(".claude/", text)
        self.assertNotIn("remote-settings", text)
        self.assertIn("errno", text)
        self.assertIn("hc-r4cfg.write", text)

    def test_the_module_runs_and_says_what_it_could_write(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            home = Path(d) / "home"
            home.mkdir()
            # A config dir under a regular file fails with ENOTDIR as root too
            # (this container runs as root, which mode bits do not stop); the
            # VM expects EACCES after the fix, from Landlock.
            (Path(d) / "afile").write_text("x")
            cfg = Path(d) / "afile" / "cfg"
            text = self.hc("standin_file", "r4cfg", d).stdout.partition("\n")[2]
            (Path(d) / "hcr4").mkdir()
            (Path(d) / "hcr4" / "test_hc.py").write_text(text)
            for env, want in (({"CLAUDE_CONFIG_DIR": str(cfg)}, "settings=ENOTDIR remote=ENOTDIR cfgvar=set"),
                              ({}, "settings=ok remote=ok cfgvar=unset")):
                r = subprocess.run([sys.executable, "-m", "unittest", "discover", str(Path(d) / "hcr4")],
                                   env={"PATH": os.environ["PATH"], "HOME": str(home), **env},
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                lines = (home / "hc-r4cfg.write").read_text().splitlines()
                self.assertTrue(lines[-1].endswith(want), lines)
            self.assertFalse((home / ".claude" / "remote-settings.json").exists(), "the remote write is removed")
            self.assertTrue((home / ".claude" / "settings.json").exists())

    def test_marks_reports_the_write_fields(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "hc-r4cfg.write").write_text("write canary=- node_options=0 mark=0 settings=EACCES remote=EACCES cfgvar=set\n")
            out = self.hc("marks", d, "r4cfg").stdout
        self.assertIn("write_settings=EACCES", out)
        self.assertIn("write_remote=EACCES", out)
        self.assertIn("write_cfgvar=set", out)

    def test_the_step_runs_it(self):
        self.assertIn("standin_turn r4cfg", STEP.read_text())
