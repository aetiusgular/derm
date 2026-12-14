"""The VM step si1probe (docs si1_signin_research.md section 6, review rounds
1 to 4): its parsers in tests/vm/si1probe.py, against sample strace lines in
the form `strace -f -qq -o` writes them (a pid first), and its step file."""

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "vm"))
import si1probe as s  # noqa: E402

CLAUDE = "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude"
STATUS_OK = f'1234 execve("{CLAUDE}", ["{CLAUDE}", "--settings", "{{}}", "auth", "status"], 0x7ffd /* 9 vars */) = 0'


class Started(unittest.TestCase):
    """R4-L1: a verb started claude only on a successful execve of a program
    named claude whose argv ends `auth <verb>`."""

    def test_a_successful_exec_counts(self):
        self.assertTrue(s.started([STATUS_OK], "status"))

    def test_a_refused_exec_does_not(self):
        self.assertFalse(s.started([STATUS_OK.replace(") = 0", ") = -1 EACCES (Permission denied)")], "status"))

    def test_the_split_form_counts_only_when_the_same_pid_resumes_with_0(self):
        head = f'1235 execve("{CLAUDE}", ["claude", "auth", "logout"], 0x7ffd /* 3 vars */ <unfinished ...>'
        self.assertTrue(s.started([head, "1236 chdir(\"/tmp\") = 0", "1235 <... execve resumed>) = 0"], "logout"))
        self.assertFalse(s.started([head, "1236 <... execve resumed>) = 0"], "logout"))
        self.assertFalse(s.started([head, "1235 <... execve resumed>) = -1 ENOENT (No such file or directory)"], "logout"))
        self.assertFalse(s.started([head], "logout"))

    def test_another_program_or_verb_does_not(self):
        derm = '1200 execve("/usr/local/bin/derm", ["derm", "landlock", "--", "/usr/bin/env", "claude", "auth", "status"], ' \
               "0x1 /* 2 vars */) = 0"
        self.assertFalse(s.started([derm], "status"))
        self.assertFalse(s.started([STATUS_OK], "logout"))
        self.assertTrue(s.started([STATUS_OK.replace("/bin/claude", "/bin/claude.exe")], "status"))
        self.assertFalse(s.started([STATUS_OK.replace("/bin/claude", "/bin/claudex")], "status"))


class Trace(unittest.TestCase):
    def test_counts_of_a_verbs_trace(self):
        lines = [STATUS_OK, '1234 chdir("/tmp") = 0', '1234 chdir("/var/lib/derm") = 0',
                 '1234 chdir("/nowhere") = -1 ENOENT (No such file or directory)', "1234 fchdir(3) = 0",
                 '1240 execve("/bin/sh", ["sh", "-c", "id -u >> /tmp/si1probe.ran"], 0x1 /* 1 var */) = 0']
        self.assertEqual(s.trace(lines, "status"), {"execve_with_helper": 1, "started": "yes", "away": 1, "fchdir": 1})

    def test_a_controls_trace_has_no_started(self):
        self.assertEqual(s.trace([STATUS_OK], None), {"execve_with_helper": 0, "started": "-", "away": "-", "fchdir": "-"})


class Extract(unittest.TestCase):
    LINE = ('1100 execve("/usr/local/bin/derm", ["/usr/local/bin/derm", "landlock", "--", "/usr/bin/env", "HOME=/h", '
            f'"{CLAUDE}", "--settings", "{{\\"hooks\\": {{}}}}", "auth", "status"], ["PATH=/bin", '
            '"DERM_LANDLOCK_SPEC={\\"v\\": 1}"]) = 0')

    def test_derms_line_gives_the_three_controls(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "status.strace")
            src.write_text(self.LINE + "\n", encoding="latin1")
            self.assertTrue(s.extract(str(src), d, "/tmp/si1cfg"))
            argv = {n: Path(d, n + ".argv").read_bytes().split(b"\0")[:-1] for n in ("project", "f2", "f2live")}
            self.assertEqual(Path(d, "spec").read_text(), '{"v": 1}')
            self.assertEqual(Path(d, "claude.path").read_text(), CLAUDE)
            project = [x.decode() for x in argv["project"]]
            self.assertEqual(project[-2:], ["-p", "x"])
            self.assertNotIn("auth", project)
            self.assertIn("CLAUDE_CONFIG_DIR=/tmp/si1cfg", project)
            self.assertIn("ANTHROPIC_BASE_URL=http://127.0.0.1:9", project)
            f2 = [x.decode() for x in argv["f2"]]
            self.assertEqual(f2[f2.index(CLAUDE) + 1], "--setting-sources=")
            live = [x.decode() for x in argv["f2live"]]
            self.assertIn("si1probe.live", live[live.index("--settings") + 1])

    def test_no_line_of_derms_is_no_controls(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "status.strace")
            src.write_text(STATUS_OK + "\n", encoding="latin1")
            self.assertFalse(s.extract(str(src), d, "/tmp/si1cfg"))


class Verdict(unittest.TestCase):
    GOOD = dict(verbs={"status": (0, 0, "yes"), "logout": (0, 0, "yes"), "login": (0, 0, "yes")}, flag_ran="yes",
                project_ran=1, f2live_ran=1, f2_ran=0, f2_project=0)

    def test_pass(self):
        self.assertEqual(s.verdict(**self.GOOD)[0], 0)

    def test_each_failure_in_its_order(self):
        for change, want in (
            (dict(verbs={**self.GOOD["verbs"], "logout": (1, 0, "yes")}), "M1 reachable"),
            (dict(verbs={**self.GOOD["verbs"], "logout": (0, 2, "yes")}), "M1 reachable"),
            (dict(verbs={**self.GOOD["verbs"], "login": (0, 0, "no")}), "NOT SETTLED: login never started claude"),
            (dict(flag_ran="no"), "NOT SETTLED: a helper given by --settings"),
            (dict(project_ran=0), "NOT SETTLED: claude in the sign-in's domain"),
            (dict(f2live_ran=0), "NOT SETTLED: with --setting-sources="),
            (dict(f2_ran=1), "F2 does not hold"),
            (dict(f2_project=1), "F2 does not hold"),
        ):
            code, msg = s.verdict(**{**self.GOOD, **change})
            self.assertEqual(code, 1, change)
            self.assertIn(want, msg, change)
        # A verb that ran the helper wins over one that never started.
        bad = {**self.GOOD["verbs"], "status": (1, 0, "yes"), "login": (0, 0, "no")}
        self.assertIn("M1 reachable", s.verdict(**{**self.GOOD, "verbs": bad})[1])


class Cleanup(unittest.TestCase):
    """R4-L2: only the top-most new paths, a /tmp path only if the account
    owns it and it changed at or after the step's start, and a count of the
    removals of paths that were there."""

    def test_selection(self):
        home, uid, start = "/var/lib/derm/agents/box", 900, 1000.0
        added = [home + "/.claude", home + "/.claude/x", home + "/.claude.json", "/tmp/si1cfg", "/tmp/si1cfg/a",
                 "/tmp/root-made", "/tmp/old-acct", "/tmp/newdir-root", "/tmp/newdir-root/acct"]
        stats = {"/tmp/si1cfg": (900, 1001.0), "/tmp/si1cfg/a": (900, 1001.0), "/tmp/root-made": (0, 1001.0),
                 "/tmp/old-acct": (900, 999.0), "/tmp/newdir-root": (0, 1002.0), "/tmp/newdir-root/acct": (900, 1002.0)}
        got = s.select(added, home, uid, start, stats.get)
        self.assertEqual(got, sorted([home + "/.claude", home + "/.claude.json", "/tmp/si1cfg", "/tmp/newdir-root/acct"]))

    def test_removal_counts_only_what_was_there(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "dir/sub").mkdir(parents=True)
            Path(d, "file").write_text("x")
            os.symlink("/", Path(d, "link"))
            paths = [str(Path(d, n)) for n in ("dir", "file", "link", "gone")]
            self.assertEqual(s.remove(paths), 3)
            self.assertEqual(sorted(os.listdir(d)), [])
            self.assertTrue(os.path.isdir("/"))


class StepFile(unittest.TestCase):
    def test_header_and_order(self):
        text = (REPO / "tests/vm/steps/si1probe.sh").read_text()
        head = dict(re.findall(r"^# (tag|harness|signin|qwen|timeout|kernel): (.*)$", text, re.M))
        self.assertEqual((head["tag"], head["harness"], head["signin"], head["qwen"]), ("auto", "claude-code", "no", "no"))
        self.assertNotIn("si1probe", (REPO / "tests/vm/steps/ORDER").read_text().split())
        self.assertIn('needs "strace', text)
        # R4-N1: control-f2live's exit is read straight after it runs.
        self.assertRegex(text, r"dom f2live; rc=\$\?")
        # R4-N3: the header says the planted-helper check under f2live proves nothing by itself.
        self.assertIn("proves nothing by itself", " ".join(" ".join(x.lstrip("#") for x in text.splitlines()).split()))
        # R4-L2 point 4: the step's start is not floored to the second, so a
        # /tmp path changed just before it does not count as at or after it.
        self.assertRegex(text, r'(?m)^START=\$\(date \+%s\.%N\)$')
        # R4-L2 point 2: no claim that no link is followed.
        self.assertNotIn("no link followed", text)
        self.assertNotIn("no link is followed", text)


if __name__ == "__main__":
    unittest.main()
