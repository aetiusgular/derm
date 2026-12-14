"""The VM step si1probe (docs si1_signin_research.md section 6, review rounds
1 to 4): its parsers in tests/vm/si1probe.py, against sample strace lines in
the form `strace -f -qq -o` writes them (a pid first), and its step file."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


class RealStrace(unittest.TestCase):
    """L-R7-1 (round 7 of the steps' review): lines strace 6.8 wrote, in
    this container, with the step's own flags (`-f -qq -e
    trace=execve,chdir,fchdir -e signal=none -s 65536 -o`), on dummy claude
    scripts. The reviewer's /tmp/rv-r7 (login, logout, fail and
    split.strace), and /tmp/si1r7/thr_many.strace (120 processes each
    exec'ing claude from a non-leader thread) for the superseded form.
    strace pads a short line's result to its column, and the pid with it."""

    LOGOUT = [
        '7563  execve("/usr/bin/sh", ["sh", "-c", "cd / ; cd /tmp; env claude auth logout"], 0x7ffe440c89f0 '
        "/* 1 var */) = 0",
        '7563  chdir("/")                        = 0',
        '7563  chdir("/tmp")                     = 0',
        '7567  execve("/usr/bin/env", ["env", "claude", "auth", "logout"], 0x55e6e4804468 /* 3 vars */) = 0',
        '7567  execve("/tmp/rv-r7/b/claude", ["claude", "auth", "logout"], 0x7ffff901b190 /* 3 vars */) = -1 ENOENT '
        "(No such file or directory)",
        '7567  execve("/tmp/rv-r7/a/bin/claude", ["claude", "auth", "logout"], 0x7ffff901b190 /* 3 vars */) = 0',
    ]
    FAIL = [
        '7579  execve("/usr/bin/sh", ["sh", "-c", "env /nonexistent/claude auth login; true"], 0x7ffe4569c300 '
        "/* 1 var */) = 0",
        '7580  execve("/usr/bin/env", ["env", "/nonexistent/claude", "auth", "login"], 0x55c690702428 /* 2 vars */) = 0',
        '7580  execve("/nonexistent/claude", ["/nonexistent/claude", "auth", "login"], 0x7ffc63d92920 /* 2 vars */) '
        "= -1 ENOENT (No such file or directory)",
    ]
    # split.strace lines 59, 60 and 68: another pid's result comes between.
    SPLIT = [
        '10995 execve("/tmp/rv-r7/a/bin/claude", ["claude", "auth", "login"], 0x7ffedb2522b0 /* 2 vars */ '
        "<unfinished ...>",
        "10994 <... execve resumed>)             = 0",
        "10995 <... execve resumed>)             = 0",
    ]
    # split.strace line 52's refused resume, said by the claude call's pid.
    SPLIT_REFUSED = [SPLIT[0], "10995 <... execve resumed>)             = -1 ENOENT (No such file or directory)"]
    # login.strace: a non-leader thread's exec, resumed under the leader's pid.
    CHANGED = [
        '7573  execve("/usr/bin/python3", ["python3", "/tmp/rv-r7/thr.py", "/tmp/rv-r7/a/bin/claude"], '
        "0x7ffd367a3530 /* 1 var */) = 0",
        '7574  execve("/tmp/rv-r7/a/bin/claude", ["/tmp/rv-r7/a/bin/claude", "auth", "login"], 0xc9fcb50 '
        "/* 2 vars */ <pid changed to 7573 ...>",
        "7573  +++ superseded by execve in pid 7574 +++",
        "7573  <... execve resumed>)             = 0",
    ]
    # thr_many.strace lines 55-59: the thread's exec split, then the leader
    # superseded and resumed, with no "pid changed" on the call's line.
    SUPERSEDED = [
        '2323  execve("/usr/local/bin/python3", ["python3", "/tmp/rv-r7/thr.py", "/tmp/rv-r7/a/bin/claude"], '
        "0x560ad201d9e0 /* 251 vars */ <unfinished ...>",
        '2328  execve("/tmp/rv-r7/a/bin/claude", ["/tmp/rv-r7/a/bin/claude", "auth", "login"], 0x1a0e9c20 '
        "/* 252 vars */ <unfinished ...>",
        "2323  <... execve resumed>)             = 0",
        "2294  +++ superseded by execve in pid 2328 +++",
        "2294  <... execve resumed>)             = 0",
    ]

    def test_a_path_search_counts_its_success_not_its_enoent(self):
        self.assertTrue(s.started(self.LOGOUT, "logout"))
        self.assertFalse(s.started(self.LOGOUT[:5], "logout"))
        self.assertFalse(s.started(self.FAIL, "login"))

    def test_the_padded_split_form(self):
        self.assertTrue(s.started(self.SPLIT, "login"))
        self.assertFalse(s.started(self.SPLIT_REFUSED, "login"))
        self.assertFalse(s.started(self.SPLIT[:2], "login"))

    def test_a_thread_exec_resumed_under_the_leaders_pid(self):
        self.assertTrue(s.started(self.CHANGED, "login"))
        self.assertFalse(s.started(self.CHANGED[:3], "login"))
        self.assertTrue(s.started(self.SUPERSEDED, "login"))
        self.assertFalse(s.started(self.SUPERSEDED[:4], "login"))
        # A leader superseded by a thread that was not exec'ing claude.
        other = ["2287  +++ superseded by execve in pid 2349 +++", "2287  <... execve resumed>)             = 0"]
        self.assertFalse(s.started(other, "login"))

    def test_the_counts_of_a_real_trace(self):
        self.assertEqual(s.trace(self.LOGOUT, "logout"),
                         {"execve_with_helper": 0, "started": "yes", "away": 1, "fchdir": 0})


class Hashes(unittest.TestCase):
    """L-R7-3: the clean-up restores no file the verbs deleted or rewrote,
    so the sha256 of each regular file there before is kept, and the ones
    rewritten or gone at the end are logged."""

    def test_regular_files_only_and_what_changed(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "sub").mkdir()
            Path(d, "a").write_text("a")
            Path(d, "b").write_text("b")
            Path(d, "sub/c").write_text("c")
            os.symlink(str(Path(d, "a")), Path(d, "link"))
            os.mkfifo(Path(d, "fifo"))
            before = s.hashes([d])
            self.assertEqual(sorted(before), sorted(str(Path(d, n)) for n in ("a", "b", "sub/c")))
            self.assertEqual(before[str(Path(d, "a"))], hashlib.sha256(b"a").hexdigest())
            Path(d, "a").write_text("rewritten")
            Path(d, "b").unlink()
            Path(d, "new").write_text("n")
            self.assertEqual(s.changed(before, s.hashes([d])), ([str(Path(d, "a"))], [str(Path(d, "b"))]))


TMP = "/var/lib/derm/agents/box/signin/.tmp"


class Start(unittest.TestCase):
    """L1 of the SI-1 build review (lane/si1-signin eff60a77): a sign-in
    starts the harness in `/` (derm landlock's own chdir, in the pid that
    execs it) with TMPDIR and CLAUDE_CODE_TMPDIR at <home>/signin/.tmp. Real
    strace 6.8 lines (-v), of /tmp/si1r7/launch.py doing what derm's
    harness_command does, under `sh -c 'cd /tmp && exec ...'`, on a dummy
    codex that starts a child codex as npm's wrapper does; env -i."""

    SH = ('4438  execve("/bin/sh", ["/bin/sh", "-c", "cd /tmp && exec /usr/bin/python3 -I /tmp/si1r7/launch.py '
          '\\"$0\\" \\"$1\\"", "slash", "both"], ["PATH=/usr/bin:/bin"]) = 0')
    PY = ('4438  execve("/usr/bin/python3", ["/usr/bin/python3", "-I", "/tmp/si1r7/launch.py", "slash", "both"], '
          '["OLDPWD=/tmp/si1r7", "PATH=/usr/bin:/bin", "PWD=/tmp"]) = 0')
    CODEX = (f'4438  execve("/tmp/si1r7/bin/codex", ["codex", "login", "status"], ["PATH=/usr/bin:/bin", "TMPDIR={TMP}", '
             f'"CLAUDE_CODE_TMPDIR={TMP}"]) = 0')
    CHILD = (f'4439  execve("/tmp/si1r7/vendor/codex", ["/tmp/si1r7/vendor/codex", "login", "status"], ["TMPDIR={TMP}", '
             f'"PATH=/usr/bin:/bin", "CLAUDE_CODE_TMPDIR={TMP}", "PWD=/"]) = 0')
    GOOD = [SH, '4438  chdir("/tmp")                     = 0', PY, '4438  chdir("/")                        = 0', CODEX,
            CHILD]

    def test_a_start_in_slash_with_both_variables(self):
        got = s.harness_check(self.GOOD, "codex", ["login", "status"], TMP)
        self.assertTrue(got.startswith("ok"), got)

    def test_a_start_left_in_the_callers_folder(self):
        # h_stay_both.strace: no chdir("/") in the harness's own pid.
        stay = [x.replace("4438", "4443") for x in self.GOOD if 'chdir("/")' not in x]
        got = s.harness_check(stay, "codex", ["login", "status"], TMP)
        self.assertTrue(got.startswith("finding:") and "/tmp" in got, got)
        # Only a chdir in the harness's pid counts; a failed one does not.
        other = [self.SH, '4438  chdir("/tmp")                     = 0', '4437  chdir("/")                        = 0',
                 '4438  chdir("/")                        = -1 EACCES (Permission denied)', self.CODEX]
        self.assertTrue(s.harness_check(other, "codex", ["login", "status"], TMP).startswith("finding:"))
        fch = self.GOOD[:4] + ["4438  fchdir(3)                         = 0", self.CODEX]
        self.assertTrue(s.harness_check(fch, "codex", ["login", "status"], TMP).startswith("finding:"))

    def test_a_start_without_the_variables(self):
        # h_slash_none.strace: the exec's environment lacks both.
        none = self.GOOD[:4] + ['4448  execve("/tmp/si1r7/bin/codex", ["codex", "login", "status"], '
                                '["PATH=/usr/bin:/bin"]) = 0'.replace("4448", "4438")]
        got = s.harness_check(none, "codex", ["login", "status"], TMP)
        self.assertTrue(got.startswith("finding:") and "TMPDIR" in got and "CLAUDE_CODE_TMPDIR" in got, got)
        wrong = self.GOOD[:4] + [self.CODEX.replace(f"TMPDIR={TMP}", "TMPDIR=/tmp", 1)]
        got = s.harness_check(wrong, "codex", ["login", "status"], TMP)
        self.assertTrue(got.startswith("finding:") and "TMPDIR" in got, got)

    def test_no_harness_started_is_not_settled(self):
        got = s.harness_check(self.GOOD[:4], "codex", ["login", "status"], TMP)
        self.assertTrue(got.startswith("not settled:"), got)
        refused = self.GOOD[:4] + [self.CODEX.replace(") = 0", ") = -1 EACCES (Permission denied)")]
        self.assertTrue(s.harness_check(refused, "codex", ["login", "status"], TMP).startswith("not settled:"))
        # Another verb's or program's exec is not this one.
        self.assertTrue(s.harness_check(self.GOOD, "codex", ["logout"], TMP).startswith("not settled:"))
        self.assertTrue(s.harness_check(self.GOOD, "claude", ["login", "status"], TMP).startswith("not settled:"))

    def test_the_first_exec_is_the_harness_derm_started(self):
        # The wrapper's child inherits "/" with no chdir of its own: only
        # the first exec, in derm's pid, is judged.
        self.assertTrue(s.harness_check(self.GOOD, "codex", ["login", "status"], TMP).startswith("ok"))

    def test_a_split_exec_keeps_its_environment(self):
        split = self.GOOD[:4] + [self.CODEX.replace(") = 0", " <unfinished ...>"),
                                 "4438  <... execve resumed>)             = 0"]
        self.assertTrue(s.harness_check(split, "codex", ["login", "status"], TMP).startswith("ok"))
        self.assertEqual(s.started(RealStrace.LOGOUT, "logout"),
                         s.harness_start(RealStrace.LOGOUT, "claude", ["auth", "logout"]) is not None)


class OptionErrors(unittest.TestCase):
    """L1: the harness never prints an unknown-option or usage error, for
    `--setting-sources=` or any word of derm's line. Counted from the
    verb's output on the fly: nothing it printed is kept or logged."""

    def test_the_error_forms(self):
        for text in ("error: unknown option '--setting-sources='\n",  # Commander, Claude Code's parser
                     "error: unexpected argument '--setting-sources=' found\n",  # clap, Codex's
                     "Usage: claude [options] [command] [prompt]\n", "usage: codex [OPTIONS]\n",
                     "error: unrecognized option\n"):
            self.assertEqual(s.option_errors(text), 1, text)

    def test_ordinary_output(self):
        self.assertEqual(s.option_errors('{"loggedIn": false, "authMethod": "none"}\nNot logged in\n'), 0)
        self.assertEqual(s.option_errors("box (\"derm VM test\"): claude-code no sign-in file, codex unknown\n"), 0)


class TmpFolder(unittest.TestCase):
    """L1: <home>/signin/.tmp is there afterwards, a folder, not a link,
    0700 and the account's."""

    def test_the_folder(self):
        me = os.getuid()
        with tempfile.TemporaryDirectory() as d:
            t = Path(d, ".tmp")
            self.assertTrue(s.tmp_check(str(t), me).startswith("finding:"))
            t.mkdir(mode=0o700)
            t.chmod(0o700)
            self.assertTrue(s.tmp_check(str(t), me).startswith("ok"), s.tmp_check(str(t), me))
            self.assertTrue(s.tmp_check(str(t), me + 1).startswith("finding:"))
            t.chmod(0o755)
            self.assertIn("0755", s.tmp_check(str(t), me))
            t.rmdir()
            os.symlink(d, t)
            self.assertTrue(s.tmp_check(str(t), me).startswith("finding:"))


class CodexStore(unittest.TestCase):
    """L1: the Codex store after each verb, by name, kind, mode and owner
    only (never a file's content or size), one level into log and tmp as
    eff60a77's codex_store_refusal reads it (setup.rs:696-751: auth.json,
    auth.lock, auth.json.lock, log/codex-login.log, tmp/arg0-<os>). Any
    name off that list, a link, a wrong kind or another owner is a
    finding."""

    def store(self, d):
        c = Path(d, "codex")
        Path(c, "log").mkdir(parents=True)
        Path(c, "tmp/arg0-linux/codex-arg0x").mkdir(parents=True)
        Path(c, "auth.json").write_text("not read")
        Path(c, "log/codex-login.log").write_text("")
        return c

    def test_what_the_sign_in_makes(self):
        me = os.getuid()
        with tempfile.TemporaryDirectory() as d:
            c = self.store(d)
            listing, findings = s.store_check(str(c), me, "linux")
            self.assertEqual(findings, [])
            names = [x.split()[-1] for x in listing]
            self.assertEqual(names, ["auth.json", "log", "tmp", "log/codex-login.log", "tmp/arg0-linux"])
            self.assertFalse(any("not read" in x for x in listing))
            self.assertTrue(all(len(x.split()) == 4 for x in listing), listing)

    def test_what_is_off_the_list(self):
        me = os.getuid()
        with tempfile.TemporaryDirectory() as d:
            c = self.store(d)
            Path(c, "config.toml").write_text("")
            Path(c, "log/other.log").write_text("")
            Path(c, "tmp/arg0").mkdir()
            os.symlink("/", Path(c, "auth.lock"))
            Path(c, "auth.json").unlink()
            Path(c, "auth.json").mkdir()
            _, findings = s.store_check(str(c), me, "linux")
            text = " ".join(findings)
            for name in ("config.toml", "log/other.log", "tmp/arg0 ", "auth.lock", "auth.json"):
                self.assertIn(name, text + " ", findings)
            self.assertEqual(len(findings), 5, findings)
            _, findings = s.store_check(str(c), me + 1, "linux")
            self.assertTrue(any("owner" in x for x in findings), findings)

    def test_no_store(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(s.store_check(str(Path(d, "codex")), os.getuid(), "linux"), (["no store"], []))


class L1Verdict(unittest.TestCase):
    """The L1 results join the M1 verdict: M1's answer first, then a
    finding, then a check that could not be made; PASS needs all of L1."""

    M1_OK = (0, "no sign-in verb ran the planted helper")

    def test_the_order(self):
        self.assertEqual(s.combine(self.M1_OK, ["ok: a", "ok: b"])[0], 0)
        code, msg = s.combine(self.M1_OK, ["ok: a", "finding: codex logout: started in /tmp"])
        self.assertEqual(code, 1)
        self.assertIn("L1: codex logout: started in /tmp", msg)
        code, msg = s.combine(self.M1_OK, ["ok: a", "not settled: codex login never started codex"])
        self.assertEqual(code, 1)
        self.assertIn("NOT SETTLED (L1): codex login never started codex", msg)
        code, msg = s.combine((1, "a sign-in verb ran the planted project apiKeyHelper (M1 reachable)"),
                              ["finding: x"])
        self.assertEqual(code, 1)
        self.assertTrue(msg.startswith("a sign-in verb ran"), msg)
        self.assertIn("L1: x", msg)
        self.assertEqual(s.combine(self.M1_OK, [])[0], 1)


class Cli(unittest.TestCase):
    """What steps/si1probe.sh runs: si1probe.py's commands for L1."""

    def run_cli(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-I", str(REPO / "tests/vm/si1probe.py"), *args], input=stdin,
                              capture_output=True, text=True, timeout=30)

    def test_verbout_keeps_counts_and_nothing_it_read(self):
        """M-R8-1 (round 8): the verb's output is read and only a summary
        is kept: option-error and prompt-line counts, and derm's status word
        per harness, from derm's own allow-list."""
        with tempfile.TemporaryDirectory() as d:
            out = Path(d, "said.json")
            text = (f"{CodexPrompt.TEXT}code ABCD-1234\nerror: unknown option '--setting-sources='\n"
                    f"{Words.STATUS}")
            p = self.run_cli("verbout", str(out), stdin=text)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))
            said = json.loads(out.read_text())
            self.assertEqual(said, {"errors": 1, "prompts": 1, "network": 0, "claude-code": "not signed in",
                                    "codex": "not signed in"})
            self.assertNotIn("ABCD", out.read_text())
            self.assertNotIn("WDJB", out.read_text())

    def test_verbout_stopped_still_writes_its_summary(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d, "said.json")
            p = subprocess.Popen([sys.executable, "-I", str(REPO / "tests/vm/si1probe.py"), "verbout", str(out)],
                                 stdin=subprocess.PIPE, text=True)
            p.stdin.write("Usage: x\n")
            p.stdin.flush()
            import time
            time.sleep(0.5)
            p.terminate()
            p.wait(timeout=10)
            p.stdin.close()
            self.assertEqual(json.loads(out.read_text())["errors"], 1)

    def test_judge(self):
        with tempfile.TemporaryDirectory() as d:
            said = Path(d, "said.json")
            said.write_text(json.dumps({"errors": 0, "prompts": 0, "claude-code": None, "codex": None}))
            out = self.run_cli("judge", "c_logout", "logout", "0", str(said)).stdout.splitlines()
            self.assertEqual(out, ["ok: c_logout printed no unknown-option or usage error", "ok: c_logout exited 0"])
            out = self.run_cli("judge", "c_logout", "logout", "1", str(Path(d, "none.json"))).stdout.splitlines()
            self.assertIn("not settled: c_logout: its output was not counted", out)
            self.assertIn("finding: c_logout exited 1, not 0", out)

    def test_harness_on_a_trace_and_on_none(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "x.strace")
            f.write_text("\n".join(Start.GOOD) + "\n")
            p = self.run_cli("harness", str(f), TMP, "codex", "login", "status")
            self.assertTrue(p.stdout.startswith("ok: codex login status"), p.stdout)
            p = self.run_cli("harness", str(Path(d, "none.strace")), TMP, "codex", "logout")
            self.assertTrue(p.stdout.startswith("not settled: codex logout"), p.stdout)

    def test_store_and_tmp(self):
        with tempfile.TemporaryDirectory() as d:
            c = CodexStore().store(d)
            Path(c, "config.toml").write_text("")
            out = self.run_cli("store", str(c), str(os.getuid()), "after logout").stdout.splitlines()
            self.assertIn("finding: codex store after logout: config.toml is off F1's allow-list", out)
            mode = Path(c, "tmp/arg0-linux").stat().st_mode & 0o7777
            self.assertIn(f"list: d {mode:04o} {s.owner(os.getuid())} tmp/arg0-linux", out)
            Path(c, "config.toml").unlink()
            out = self.run_cli("store", str(c), str(os.getuid()), "after login").stdout.splitlines()
            # L-R8-2: one line for L1 per listing.
            self.assertEqual([x for x in out if not x.startswith("list: ")],
                             ["ok: codex store after login: 5 names, all within F1's allow-list"])
            out = self.run_cli("store", str(Path(d, "none")), str(os.getuid()), "after status").stdout.splitlines()
            # The nit of round 9: no store settles nothing (Codex's login makes it).
            self.assertEqual(out, ["not settled: codex store after status: no store"])
            out = self.run_cli("tmp", str(Path(d, ".tmp")), str(os.getuid())).stdout
            self.assertTrue(out.startswith("finding:"), out)

    def test_verdict_reads_the_l1_file(self):
        verbs = ["0,0,yes"] * 3
        with tempfile.TemporaryDirectory() as d:
            l1 = Path(d, "l1")
            l1.write_text("ok: a\nfinding: codex login: started in /tmp, not /\n")
            p = self.run_cli("verdict", *verbs, "yes", "1", "1", "0", "0", str(l1))
            self.assertEqual(p.returncode, 1)
            self.assertIn("L1: codex login: started in /tmp, not /", p.stdout)
            l1.write_text("ok: a\n")
            self.assertEqual(self.run_cli("verdict", *verbs, "yes", "1", "1", "0", "0", str(l1)).returncode, 0)


class SplitChdir(unittest.TestCase):
    """L-R8-1 (round 8): a chdir strace splits into `<unfinished ...>` and
    its pid's `<... chdir resumed>` line. Real strace 6.8 lines, pid 7706 of
    the reviewer's /tmp/rv-r7/h2.strace (150 concurrent `cd / && exec env
    ... claude auth login`), envs cut here for length."""

    ENV = f'["OLDPWD=/tmp", "PATH=/tmp/rv-r7/a/bin:/usr/bin:/bin", "PWD=/", "TMPDIR={TMP}", "CLAUDE_CODE_TMPDIR={TMP}"]'
    LINES = [
        '7706  chdir("/" <unfinished ...>',
        "7706  <... chdir resumed>)              = 0",
        '7706  execve("/usr/bin/env", ["env", "TMPDIR=/var/lib/derm/agents/box/signin/.tmp", "CLAUDE_CODE_TMPDIR=/var/'
        'lib/derm/agents/box/signin/.tmp", "claude", "auth", "login"], ["OLDPWD=/tmp", "PATH=/tmp/rv-r7/a/bin:/usr/bin:'
        '/bin", "PWD=/"] <unfinished ...>',
        "7706  <... execve resumed>)             = 0",
        f'7706  execve("/tmp/rv-r7/a/bin/claude", ["claude", "auth", "login"], {ENV} <unfinished ...>',
        "7706  <... execve resumed>)             = 0",
    ]

    def test_a_split_chdir_is_read(self):
        got = s.harness_check(self.LINES, "claude", ["auth", "login"], TMP)
        self.assertTrue(got.startswith("ok"), got)

    def test_a_split_chdir_that_failed_is_not(self):
        failed = [self.LINES[0], "7706  <... chdir resumed>)              = -1 EACCES (Permission denied)", *self.LINES[2:]]
        self.assertTrue(s.harness_check(failed, "claude", ["auth", "login"], TMP).startswith("finding:"))
        # Another pid's resume does not finish this pid's chdir.
        other = [self.LINES[0], "7707  <... chdir resumed>)              = 0", *self.LINES[2:]]
        self.assertTrue(s.harness_check(other, "claude", ["auth", "login"], TMP).startswith("finding:"))


class KeptLines(unittest.TestCase):
    """L-R8-3 (round 8), a hard rule: no secret is kept. Every verb is
    traced with -v, and derm puts the sign-in tunnel's proxy credential in
    the harness's environment (agents/mod.rs:1836-1846, never on argv), so
    each line the step keeps (`*.hits`) is cut before its environment."""

    CRED = "http://derm:Zq8-not-a-real-token@127.0.0.1:40123"

    def test_a_kept_line_keeps_no_environment(self):
        planted = ('4100  execve("/bin/sh", ["sh", "-c", "id -u >> /tmp/si1probe.ran; echo si1probe-not-a-key"], '
                   f'["HTTPS_PROXY={self.CRED}", "https_proxy={self.CRED}", "PATH=/usr/bin:/bin", '
                   '"TMPDIR=/var/lib/derm/agents/box/signin/.tmp"]) = 0')
        split = planted.replace(") = 0", " <unfinished ...>")
        refused = planted.replace(") = 0", ")                 = -1 ENOENT (No such file or directory)")
        lines = [planted, split, "4100  <... execve resumed>)             = 0", refused,
                 '4100  chdir("/tmp")                     = 0', '4101  execve("/bin/true", ["true"], '
                 f'["HTTPS_PROXY={self.CRED}"]) = 0']
        kept = s.hits(lines)
        text = "\n".join(kept)
        for secret in ("Zq8-not-a-real-token", "HTTPS_PROXY", "https_proxy", "PATH=", "TMPDIR="):
            self.assertNotIn(secret, text)
        self.assertEqual(kept, [
            '4100  execve("/bin/sh", ["sh", "-c", "id -u >> /tmp/si1probe.ran; echo si1probe-not-a-key"], [...]) = 0',
            '4100  execve("/bin/sh", ["sh", "-c", "id -u >> /tmp/si1probe.ran; echo si1probe-not-a-key"], [...] '
            "<unfinished ...>",
            '4100  execve("/bin/sh", ["sh", "-c", "id -u >> /tmp/si1probe.ran; echo si1probe-not-a-key"], [...])'
            "                 = -1 ENOENT (No such file or directory)",
            '4100  chdir("/tmp")                     = 0',
        ])

    def test_an_env_block_that_names_the_marker_is_cut_too(self):
        line = f'4102  execve("/bin/true", ["true"], ["X=si1probe", "HTTPS_PROXY={self.CRED}"]) = 0'
        self.assertEqual(s.hits([line]), ['4102  execve("/bin/true", ["true"], [...]) = 0'])

    def test_a_line_it_cannot_cut_is_not_kept(self):
        # An execve line with no recognisable end: dropped, not kept whole.
        line = f'4103  execve("/bin/sh", ["si1probe"], ["HTTPS_PROXY={self.CRED}"'
        self.assertEqual(s.hits([line]), [])

    def test_the_step_keeps_only_through_hits(self):
        text = (REPO / "tests/vm/steps/si1probe.sh").read_text()
        self.assertNotIn(".hits\"", text.replace('"${SI1[@]}" hits "$s" "$T/$1.hits"', ""))
        self.assertIn('"${SI1[@]}" hits "$s" "$T/$1.hits"', text)


class Words(unittest.TestCase):
    """M-R8-1: derm's status prints one allow-listed word per harness
    (agents/mod.rs:1536-1600, `status_words`), on its own line (:1291-1297);
    nothing else in it is read."""

    STATUS = (
        'box ("derm VM test"): claude-code no sign-in file, codex no sign-in file\n'
        "  audit rules: /etc/audit/rules.d/50-derm-999.rules is there; loaded is root's to read\n"
        "  claude-code mode auto (default), ask for a chat with no terminal or started from inside a chat; last "
        "renewal: none in derm's records of the last 30 days; claude auth status: not signed in\n"
        "  codex mode auto (default), ask for a chat with no terminal or started from inside a chat; last renewal: "
        "none in derm's records of the last 30 days; codex login status: not signed in\n"
    )

    def test_the_words_of_each_harness(self):
        said = s.summary(self.STATUS.splitlines())
        self.assertEqual((said["claude-code"], said["codex"]), ("not signed in", "not signed in"))
        self.assertEqual(said["errors"], 0)

    def test_only_derms_own_words_are_kept(self):
        odd = self.STATUS.replace("codex login status: not signed in", "codex login status: sk-live-0123 at x")
        self.assertEqual(s.summary(odd.splitlines())["codex"], "other")
        for word in ("signed in (claude.ai)", "signed in (ChatGPT)", "unknown (exit 1)", "unknown (exit none)",
                     "no answer in 15 s"):
            got = s.summary(self.STATUS.replace("claude auth status: not signed in", "claude auth status: " + word)
                            .splitlines())
            self.assertEqual(got["claude-code"], word)
        notrun = self.STATUS.replace("claude auth status: not signed in", "claude auth status: not run (sudo: x)")
        self.assertEqual(s.summary(notrun.splitlines())["claude-code"], "not run")


class CodexPrompt(unittest.TestCase):
    """M-R8-1: a login counts as having worked when its prompt is drawn;
    the line is counted and never kept. Codex 0.167.2's device prompt
    (login/src/device_code_auth.rs:148-163, read in /home/claude/codex-src);
    Claude Code 2.1.322's "Paste code here > " (its binary)."""

    TEXT = ("\n\x1b[1mFollow these steps to sign in with ChatGPT using device code authorization:\x1b[0m\r\n"
            "\r\n2. Enter this one-time code \x1b[90m(expires in 15 minutes)\x1b[0m\r\n   \x1b[94mWDJB-MJHT\x1b[0m\r\n")

    def test_the_prompts(self):
        self.assertEqual(s.summary(self.TEXT.splitlines())["prompts"], 1)
        claude = ("Opening browser to sign in\u2026\r\nBrowser didn't open? Use the url below to sign in\r\n"
                  "\x1b[2mhttps://x\x1b[0m\r\n\x1b[1mPaste code here > \x1b[0m")
        self.assertEqual(s.summary(claude.splitlines())["prompts"], 1)
        self.assertEqual(s.summary(["Not logged in", "error sending request"])["prompts"], 0)

    def test_a_prompt_drawn_with_cursor_moves(self):
        # Ink draws a gap between words as a cursor move (g4_vm.py's
        # 2.1.322 trust screen: "Yes,\x1b[1CI\x1b[1Ctrust").
        drawn = "\x1b[1mPaste\x1b[1Ccode\x1b[1Chere\x1b[1C>\x1b[0m"
        self.assertEqual(s.summary([drawn])["prompts"], 1)
        self.assertEqual(s.summary(["2.\x1b[1CEnter\x1b[1Cthis\x1b[1Cone-time\x1b[1Ccode"])["prompts"], 1)


class DeviceRequest(unittest.TestCase):
    """L-R9-1 (round 9): Codex draws its prompt only after its POST to the
    device endpoint through derm's tunnel (login/src/device_code_auth.rs
    request_user_code, :63-97), so a login that failed there says nothing
    about its start in `/`. Its failure lines are counted, never kept:
    Codex's own (`finish_login`, cli/src/login.rs:196-206: "Error logging
    in: " with reqwest's "error sending request ..." or "device code request
    failed with status N") and derm's tunnel lines after the login
    (agents/mod.rs at eff60a77)."""

    def test_the_failure_lines(self):
        for line in ("Error logging in: error sending request for url (https://auth.openai.com/api/accounts/deviceauth/"
                     "usercode)", "Error logging in: device code request failed with status 403 Forbidden",
                     "the tunnel could not reach auth.openai.com:443 (refused)", "the tunnel refused: x.example:443",
                     "derm agents: the sign-in's tunnel did not open: no port"):
            self.assertEqual(s.summary([line])["network"], 1, line)
        self.assertEqual(s.summary(["Error logging in: config.toml is not valid"])["network"], 0)
        self.assertEqual(s.summary(CodexPrompt.TEXT.splitlines())["network"], 0)

    def test_a_login_that_never_got_through_is_not_settled(self):
        said = {"errors": 0, "prompts": 0, "network": 1, "claude-code": None, "codex": None}
        self.assertEqual(s.judge("c_login", "login", 1, said)[1],
                         "not settled: c_login: the request to the sign-in host did not get through (network or "
                         "tunnel), so the prompt says nothing")
        # The prompt drawn wins; and with no failure line it stays a finding.
        self.assertEqual(s.judge("c_login", "login", 124, {**said, "prompts": 1})[1], "ok: c_login reached its prompt")
        self.assertEqual(s.judge("c_login", "login", 1, {**said, "network": 0})[1],
                         "finding: c_login never reached its prompt")


class Refused(unittest.TestCase):
    """L-R9-2 (round 9): derm landlock refuses a sign-in with 126 before
    the harness starts (sign_in_stops: F1's busy and store checks, C47's
    .env; signin_start: the .tmp check; run/landlock/mod.rs at eff60a77),
    which derm's status shows as "unknown (exit 126)". The store's and
    .tmp's own checks give their findings; status says derm refused."""

    def test_exit_126(self):
        said = {"errors": 0, "prompts": 0, "network": 0, "claude-code": "not signed in", "codex": "unknown (exit 126)"}
        got = s.judge("status", "status", 0, said)
        self.assertIn("not settled: status: derm refused to start codex (exit 126), before the harness ran", got)
        self.assertFalse(any(x.startswith("finding: ") for x in got), got)
        said["codex"] = "unknown (exit 1)"
        self.assertTrue(any(x.startswith("finding: status: derm says codex unknown (exit 1)") for x in
                            s.judge("status", "status", 0, said)))


class RawTraces(unittest.TestCase):
    """L-R9-3 (round 9): a -v trace holds the per-command proxy credential,
    so it is written under a private folder on the VM's own tmpfs, never
    in $OUT, removed by a later run if one was killed, and deleted as soon
    as its last reader is done: none outlives its count."""

    def setUp(self):
        self.text = (REPO / "tests/vm/steps/si1probe.sh").read_text()

    def test_the_folder(self):
        self.assertIn("RAW=/run/si1probe\n", self.text)
        start = self.text.index("\nSTART=$(date")
        made = self.text.index('rm -rf "$RAW" && mkdir -m 700 "$RAW"')
        refusals = self.text.index('needs "a VM where $p is not there')
        self.assertLess(refusals, made)
        self.assertLess(made, start)
        self.assertIn('-o "$RAW/$name.strace"', self.text)
        self.assertNotIn('$T/$name.strace', self.text)
        self.assertNotIn('"$T"/*.strace', self.text)
        cleanup = self.text[self.text.index("cleanup() {"):]
        self.assertIn('"$RAW"', re.search(r"\n\trm -rf (.*)\n", cleanup)[1].split())

    def test_no_raw_trace_outlives_its_count(self):
        names = re.findall(r"^st (\S+) ", self.text, re.M)
        self.assertEqual(names, ["status", "logout", "login", "c_logout", "c_login"])
        for i, name in enumerate(names):
            begin = self.text.index(f"\nst {name} ")
            end = self.text.index(f"\nst {names[i + 1]} ") if i + 1 < len(names) else len(self.text)
            part = self.text[begin:end]
            gone = part.index(f'rm -f "$RAW/{name}.strace"\n')
            # Nothing reads it after; nothing else runs before it but its readers.
            self.assertNotIn(f"{name}.strace", part[gone + len(f'rm -f "$RAW/{name}.strace"'):], name)
            for line in part[: gone].strip().splitlines()[1:]:
                self.assertRegex(line.strip(), r"^(rc=|judge |l1 |\"\$\{SI1\[@\]\}\" extract |fail |#)", (name, line))
        # The hits go to $T, cut; the trace itself never does.
        self.assertIn('"${SI1[@]}" hits "$s" "$T/$1.hits"', self.text)


class Judge(unittest.TestCase):
    """M-R8-1: what each verb must show besides its start: status, derm's
    "not signed in" for both harnesses; logout, exit 0; login, its prompt.
    A harness that fails in `/` gives a finding, never a pass."""

    def said(self, **kw):
        return {"errors": 0, "prompts": 0, "network": 0, "claude-code": None, "codex": None, **kw}

    def test_status(self):
        good = self.said(**{"claude-code": "not signed in", "codex": "not signed in"})
        self.assertTrue(all(x.startswith("ok: ") for x in s.judge("status", "status", 0, good)))
        self.assertEqual(len(s.judge("status", "status", 0, good)), 3)
        for change in ({"claude-code": "unknown (exit 1)"}, {"codex": None}, {"codex": "other"}):
            got = s.judge("status", "status", 0, {**good, **change})
            self.assertEqual(len([x for x in got if x.startswith("finding: ")]), 1, (change, got))

    def test_logout(self):
        self.assertEqual(s.judge("logout", "logout", 0, self.said())[1], "ok: logout exited 0")
        self.assertEqual(s.judge("logout", "logout", 1, self.said())[1], "finding: logout exited 1, not 0")
        self.assertEqual(s.judge("logout", "logout", 124, self.said())[1], "finding: logout exited 124, not 0")

    def test_login(self):
        self.assertEqual(s.judge("c_login", "login", 124, self.said(prompts=1))[1], "ok: c_login reached its prompt")
        self.assertEqual(s.judge("c_login", "login", 1, self.said())[1], "finding: c_login never reached its prompt")

    def test_option_errors_and_no_summary(self):
        self.assertEqual(s.judge("login", "login", 0, self.said(errors=2, prompts=1))[0],
                         "finding: login printed 2 unknown-option or usage error lines")
        self.assertEqual(s.judge("login", "login", 0, None),
                         ["not settled: login: its output was not counted", "finding: login never reached its prompt"])


class StoreRace(unittest.TestCase):
    """L-R8-2: a name that goes between the listing and its lstat is
    skipped, as derm's own reading skips ENOENT."""

    def test_a_name_that_went(self):
        with tempfile.TemporaryDirectory() as d:
            c = CodexStore().store(d)
            real = os.lstat

            def gone(p, *a, **kw):
                if p.endswith("auth.json"):
                    raise FileNotFoundError(2, "gone", p)
                return real(p, *a, **kw)

            with mock.patch.object(s.os, "lstat", gone):
                listing, findings = s.store_check(str(c), os.getuid(), "linux")
            self.assertEqual(findings, [])
            self.assertNotIn("auth.json", " ".join(listing))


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


class ControlsAtEff60a77(unittest.TestCase):
    """r-20261214-1519 (lane/si1-signin eff60a77, suite ede4ba74): the
    verbs were clean, but control-project and control-f2 both exited 1 in a
    second with helper_ran=0, while control-f2live's flag helper ran. Two
    causes, by read of eff60a77 (docs si1probe_control_r1519.md): derm's
    line now ends `--settings <block> --setting-sources= auth status`
    (agents/mod.rs:1820-1824, :1863), which `extract` kept in
    control-project, so it ran with F2 on; and derm's spec sets
    `signinTmp`, so derm landlock starts claude in `/`
    (run/landlock/mod.rs:708-709), away from the /tmp the step plants in."""

    TMPDIR = "/var/lib/derm/agents/box/signin/.tmp"
    SPEC = '{"v":1,"signinTmp":"' + TMPDIR + '"}'
    LINE = ('1100  execve("/usr/local/bin/derm", ["/usr/local/bin/derm", "landlock", "--", "/usr/bin/env", '
            '"PATH=/usr/bin:/bin", "NO_PROXY=", "no_proxy=", "DISABLE_AUTOUPDATER=1", '
            f'"{CLAUDE}", "--settings", "{{\\"env\\": {{}}}}", "--setting-sources=", "auth", "status"], '
            '["PATH=/bin", "DERM_LANDLOCK_SPEC=' + SPEC.replace('"', '\\"') + '"]) = 0')

    def run_extract(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        Path(d, "status.strace").write_text(self.LINE + "\n", encoding="latin1")
        self.assertTrue(s.extract(str(Path(d, "status.strace")), d, "/tmp/si1cfg"))
        argv = {n: [x.decode() for x in Path(d, n + ".argv").read_bytes().split(b"\0")[:-1]]
                for n in ("project", "f2", "f2live")}
        return d, argv

    def test_control_project_runs_without_f2(self):
        _, argv = self.run_extract()
        self.assertEqual([x for x in argv["project"] if x.startswith("--setting-sources")], [])
        for name in ("f2", "f2live"):
            self.assertEqual([x for x in argv[name] if x.startswith("--setting-sources")], ["--setting-sources="], name)
        self.assertEqual(argv["project"][-2:], ["-p", "x"])
        self.assertIn("--settings", argv["project"])

    def test_the_controls_spec_starts_claude_where_the_step_plants(self):
        d, _ = self.run_extract()
        self.assertEqual(json.loads(Path(d, "spec").read_text()), {"v": 1})
        self.assertEqual(Path(d, "spec.signin_tmp").read_text(), "yes")

    def test_a_spec_with_no_signin_tmp_is_kept_as_it_is(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        Path(d, "status.strace").write_text(Extract.LINE + "\n", encoding="latin1")
        self.assertTrue(s.extract(str(Path(d, "status.strace")), d, "/tmp/si1cfg"))
        self.assertEqual(Path(d, "spec").read_text(), '{"v": 1}')
        self.assertEqual(Path(d, "spec.signin_tmp").read_text(), "no")


class ControlLine(unittest.TestCase):
    """r-20261214-1519: the step could not say why a control ended. One
    count-only line per control now does: where its claude started (its
    trace, no -v), its `--setting-sources` words, whether derm's spec had
    signinTmp, and the class of what it printed (counted, never kept):
    option, helper, auth (2.1.322's "Not logged in" / "Please run /login" /
    "Invalid API key", its binary), network, other or none."""

    def test_the_classes(self):
        for lines, want in ((["error: unknown option '--x'"], "option"),
                            (["apiKeyHelper failed: exit 1"], "helper"),
                            (["Error getting API key from apiKeyHelper: x"], "helper"),
                            (["Not logged in \u00b7 Please run /login"], "auth"),
                            (["Invalid API key \u00b7 Please run /login"], "auth"),
                            (["API Error: Connection error. (ECONNREFUSED)"], "network"),
                            (["something the account wrote: sk-secret"], "other"), ([], "none")):
            self.assertEqual(s.exit_class(s.control_summary(lines)), want, lines)

    def test_the_line_keeps_no_text(self):
        said = s.control_summary(["Not logged in", "account text sk-secret-1"])
        self.assertNotIn("sk-secret", json.dumps(said))

    def test_the_line(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        trace = Path(d, "ctl.strace")
        trace.write_text("\n".join([
            '5000  chdir("/tmp")                     = 0',
            '5000  execve("/usr/bin/sudo", ["sudo", "-n"], 0x7ffd /* 3 vars */) = 0',
            '5001  chdir("/")                        = 0',
            f'5001  execve("{CLAUDE}", ["{CLAUDE}", "--settings", "{{}}", "--setting-sources=", "-p", "x"], '
            "0x7ffd /* 9 vars */) = 0"]) + "\n")
        argv = Path(d, "f2.argv")
        argv.write_bytes(b"\0".join(x.encode() for x in [CLAUDE, "--settings", "{}", "--setting-sources=", "-p", "x"])
                         + b"\0")
        Path(d, "spec.signin_tmp").write_text("yes")
        said = Path(d, "said.json")
        said.write_text(json.dumps(s.control_summary(["Not logged in"])))
        line = s.control_line(trace.read_text().splitlines(), CLAUDE, str(argv), "yes", json.loads(said.read_text()))
        self.assertEqual(line, "start_dir=/ setting_sources=1 spec_had_signin_tmp=yes spec_used=without_signin_tmp "
                               "exit_class=auth")
        self.assertEqual(s.control_line([], CLAUDE, str(argv), "no", None),
                         "start_dir=- setting_sources=1 spec_had_signin_tmp=no spec_used=as_derms exit_class=uncounted")
        self.assertIn(" spec_used=unknown ", s.control_line([], CLAUDE, str(argv), "-", None))
        # Review round 11's L2: started with no chdir in its own process,
        # as the controls' claude does (r-20261214-1544): "inherited".
        lines = [x for x in trace.read_text().splitlines() if 'chdir("/")' not in x]
        self.assertTrue(s.control_line(lines, CLAUDE, str(argv), "yes", None).startswith("start_dir=inherited "))

    def test_the_step_logs_it_for_each_control(self):
        text = (REPO / "tests/vm/steps/si1probe.sh").read_text()
        dom = text[text.index("\ndom() {"):]
        dom = dom[: dom.index("\n}\n")]
        self.assertIn('-o "$RAW/ctl_$1.strace"', dom)
        self.assertIn('| ctlout "$1"', dom)
        self.assertIn('"${SI1[@]}" ctlline "$RAW/ctl_$1.strace"', dom)
        self.assertLess(dom.index("ctlline"), dom.index('rm -f "$RAW/ctl_$1.strace" "$T/ctl_$1.said"'))
        self.assertIn('DERM_LANDLOCK_SPEC="$(cat "$T/spec")"', dom)


class MainAsTheStepCallsIt(unittest.TestCase):
    """r-20261214-1544 (eff60a77, suite e2f622a1): `si1probe.py trace` died
    with "UnboundLocalError: cannot access local variable 'trace'": ctlline's
    unpacking made `trace` a local of main(), shadowing the function, so
    the verbs' counts were empty and the verdict could not parse them. Each
    subcommand runs here through main(), as steps/si1probe.sh calls it,
    with that run's argument forms."""

    def cli(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-I", str(REPO / "tests/vm/si1probe.py"), *args], input=stdin,
                              capture_output=True, text=True, timeout=30)

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)

    def test_trace(self):
        # count(): `"${SI1[@]}" trace "$s" "${4:--}"`, a verb's and a control's.
        f = self.d / "status.strace"
        f.write_text("\n".join([STATUS_OK, '1234 chdir("/var/lib/derm") = 0']) + "\n")
        p = self.cli("trace", str(f), "status")
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertEqual(p.stdout, "0 yes 1 0\n")
        p = self.cli("trace", str(f), "-")
        self.assertEqual((p.returncode, p.stderr, p.stdout), (0, "", "0 - - -\n"))

    def test_extract(self):
        f = self.d / "status.strace"
        f.write_text(ControlsAtEff60a77.LINE + "\n", encoding="latin1")
        p = self.cli("extract", str(f), str(self.d), "/tmp/si1cfg")
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertTrue((self.d / "project.argv").exists())

    def test_verdict(self):
        l1 = self.d / "l1"
        l1.write_text("ok: a\n")
        p = self.cli("verdict", "0,0,yes", "0,0,yes", "0,0,yes", "yes", "1", "1", "0", "0", str(l1))
        self.assertEqual((p.returncode, p.stderr), (0, ""))

    def test_harness(self):
        f = self.d / "x.strace"
        f.write_text("\n".join(Start.GOOD) + "\n")
        p = self.cli("harness", str(f), TMP, "codex", "login", "status")
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertTrue(p.stdout.startswith("ok: "), p.stdout)

    def test_verbout_and_judge(self):
        said = self.d / "status.said"
        p = self.cli("verbout", str(said), stdin=Words.STATUS)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        p = self.cli("judge", "status", "status", "0", str(said))
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertEqual(len(p.stdout.splitlines()), 3)

    def test_no_name_in_main_shadows_a_function(self):
        import inspect
        funcs = {n for n, v in vars(s).items() if inspect.isfunction(v)}
        self.assertEqual(sorted(set(s.main.__code__.co_varnames) & funcs), [])

    def test_no_local_anywhere_shadows_a_module_name(self):
        """R12-L1 (round 12): no local or parameter of any function, nested
        ones too, is named like a module-level name (a function, module or
        constant): `harness_start`'s `changed` and `select`'s `stat` were."""
        import inspect
        import types
        names = {n for n in vars(s) if not n.startswith("__")}

        def codes(code, owner):
            yield owner, code
            for c in code.co_consts:
                if isinstance(c, types.CodeType):
                    yield from codes(c, f"{owner}.{c.co_name}")

        hits = {owner: sorted(set(code.co_varnames) & names)
                for n, f in vars(s).items() if inspect.isfunction(f) and f.__module__ == s.__name__
                for owner, code in codes(f.__code__, n) if set(code.co_varnames) & names}
        self.assertEqual(hits, {})

    @unittest.skipUnless(shutil.which("ruff"), "ruff is not installed here; CI's auto job installs it "
                                               "(ci.yml: pip install ruff==0.16.9), so it runs there")
    def test_ruff_finds_no_name_used_before_it_is_bound(self):
        """R12-L1: pyflakes' checks (ruff F) over tests/vm, F823 among them,
        which names e2f622a1's `trace` at main:591."""
        p = subprocess.run(["ruff", "check", "--isolated", "--select", "F", str(REPO / "tests/vm")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    # R12-L2: the rest of the subcommands the step calls, through main().
    def test_hashes_and_changed(self):
        home, tmp = self.d / "home", self.d / "tmp"
        home.mkdir()
        tmp.mkdir()
        (home / "a").write_text("a")
        (tmp / "b").write_text("b")
        p = self.cli("hashes", str(home), str(tmp))  # cleanup_hashes: hashes "$ACCOUNT_HOME" /tmp
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        before = self.d / "hash.before"
        before.write_text(p.stdout)
        self.assertEqual(sorted(json.loads(p.stdout)), [str(home / "a"), str(tmp / "b")])
        (home / "a").write_text("rewritten")
        p = self.cli("changed", str(before), str(home), str(tmp))
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertEqual(p.stdout.splitlines()[-1], "of 2 files there before: rewritten=1 gone=0; none restored")

    def test_cleanup(self):
        home = self.d / "home"
        (home / "new").mkdir(parents=True)
        inv_before, inv_after = self.d / "inv.before", self.d / "inv.after"
        inv_before.write_text(f"{home}\n")
        inv_after.write_text(f"{home}\n{home / 'new'}\n")
        p = self.cli("cleanup", str(inv_before), str(inv_after), str(home), str(os.getuid()), "1765000000.123456789")
        self.assertEqual((p.returncode, p.stderr, p.stdout), (0, "", "1\n"))
        self.assertFalse((home / "new").exists())

    def test_hits(self):
        f = self.d / "logout.strace"
        f.write_text("\n".join([
            '4100  execve("/bin/sh", ["sh", "-c", "id -u >> /tmp/si1probe.ran"], ["HTTPS_PROXY=x"]) = 0',
            '4100  chdir("/tmp")                     = 0']) + "\n")
        out = self.d / "logout.hits"
        p = self.cli("hits", str(f), str(out))
        self.assertEqual((p.returncode, p.stderr, p.stdout), (0, "", ""))
        self.assertEqual(out.read_text().splitlines(), [
            '4100  execve("/bin/sh", ["sh", "-c", "id -u >> /tmp/si1probe.ran"], [...]) = 0',
            '4100  chdir("/tmp")                     = 0'])

    def test_ctlout_and_ctlline(self):
        said = self.d / "ctl_project.said"
        p = self.cli("ctlout", str(said), stdin="Not logged in \u00b7 Please run /login\n")
        self.assertEqual((p.returncode, p.stderr, p.stdout), (0, "", ""))
        argv = self.d / "project.argv"
        argv.write_bytes(b"\0".join(x.encode() for x in [CLAUDE, "--settings", "{}", "-p", "x"]) + b"\0")
        had = self.d / "spec.signin_tmp"
        had.write_text("yes")
        trace = self.d / "ctl_project.strace"
        trace.write_text(f'5001  execve("{CLAUDE}", ["{CLAUDE}", "--settings", "{{}}", "-p", "x"], '
                         "0x7ffd /* 9 vars */) = 0\n")
        p = self.cli("ctlline", str(trace), CLAUDE, str(argv), str(had), str(said))
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertEqual(p.stdout, "start_dir=inherited setting_sources=0 spec_had_signin_tmp=yes "
                                   "spec_used=without_signin_tmp exit_class=auth\n")
        # Every file missing: nothing counted, and said so (R12-N2: unknown).
        none = str(self.d / "none")
        p = self.cli("ctlline", none, CLAUDE, none, none, none)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertEqual(p.stdout, "start_dir=- setting_sources=0 spec_had_signin_tmp=- spec_used=unknown "
                                   "exit_class=uncounted\n")

    def test_a_verdict_on_counts_that_were_not_made(self):
        """R12-N1: a verb with no trace prints "-" for its counts (and
        r-20261214-1544 gave empty ones); the verdict reads either as never
        started, NOT SETTLED, and never dies."""
        l1 = self.d / "l1"
        l1.write_text("ok: a\n")
        for bad in ("0,-,-", "0,,"):
            p = self.cli("verdict", bad, "0,0,yes", "0,0,yes", "yes", "1", "1", "0", "0", str(l1))
            self.assertEqual((p.returncode, p.stderr), (1, ""), bad)
            self.assertIn("NOT SETTLED: status never started claude", p.stdout, bad)

    def test_a_helper_count_not_made_is_not_settled(self):
        """R13-L1 (round 13): a helper_ran that is not digits was never
        counted, so it never reads as 0 (the helper did not run): NOT
        SETTLED, with the verbs' trace counts as they are."""
        l1 = self.d / "l1"
        l1.write_text("ok: a\n")
        for bad in ("-,0,yes", ",0,yes"):
            p = self.cli("verdict", "0,0,yes", bad, "0,0,yes", "yes", "1", "1", "0", "0", str(l1))
            self.assertEqual((p.returncode, p.stderr), (1, ""), bad)
            self.assertIn("NOT SETTLED: logout: helper_ran was not counted", p.stdout, bad)
        # A helper counted as run elsewhere still reads M1 first.
        p = self.cli("verdict", "1,0,yes", "-,0,yes", "0,0,yes", "yes", "1", "1", "0", "0", str(l1))
        self.assertIn("M1 reachable", p.stdout)

    def test_a_count_with_no_trace_prints_dashes(self):
        """R12-N1: a control's line has no trace to count, so its
        execve_with_helper is "-", not 0."""
        text = (REPO / "tests/vm/steps/si1probe.sh").read_text()
        self.assertIn('local n=0 s="$RAW/$1.strace" t="- - - -"', text)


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
        self.assertEqual((head["tag"], head["harness"], head["signin"], head["qwen"]), ("auto", "claude-code,codex", "no", "no"))
        self.assertNotIn("si1probe", (REPO / "tests/vm/steps/ORDER").read_text().split())
        self.assertIn('needs "strace', text)
        # R4-N1: control-f2live's exit is read straight after it runs.
        self.assertRegex(text, r"dom f2live; rc=\$\?")
        # R4-N3: the header says the planted-helper check under f2live proves nothing by itself.
        self.assertIn("proves nothing by itself", " ".join(" ".join(x.lstrip("#") for x in text.splitlines()).split()))
        # R4-L2 point 4: the step's start is not floored to the second, so a
        # /tmp path changed just before it does not count as at or after it.
        self.assertRegex(text, r'(?m)^START=\$\(date \+%s\.%N\)$')
        # L-R7-3: the header says what the clean-up does not restore, and
        # the hashes are taken before the plant.
        flat = " ".join(" ".join(x.lstrip("#") for x in text.splitlines()).split())
        self.assertIn("restores no file the verbs deleted or rewrote", flat)
        self.assertLess(text.index('cleanup_hashes >"$T/hash.before"'), text.index("as_account mkdir -p /tmp/.claude"))
        # R4-L2 point 2: no claim that no link is followed.
        self.assertNotIn("no link followed", text)
        self.assertNotIn("no link is followed", text)

    def test_a_name_the_step_makes_and_removes_must_not_be_there_before(self):
        """L-R7-2: each fixed name the clean-up removes is refused, before
        the step's start, when it is already there."""
        text = (REPO / "tests/vm/steps/si1probe.sh").read_text()
        start = text.index("\nSTART=$(date")
        refusal = re.search(r'for p in (.*); do\n\t\{ \[ -e "\$p" \] \|\| \[ -L "\$p" \]; \} &&\n\t\tneeds ', text)
        self.assertIsNotNone(refusal)
        self.assertLess(refusal.start(), start)
        for name in ("/tmp/.claude", '"$RAN"', '"$LIVE"', '"$CTL"', '"$CH"', '"$CFG"'):
            self.assertIn(name, refusal[1].split())
            self.assertIn(name, re.search(r"\n\trm -rf (.*)\n", text)[1].split())

    def test_each_control_ends_with_the_accounts_matching_processes(self):
        """L-R7-4: timeout's SIGKILL reaches sudo, not the claude it
        started, so dom kills the account's matching processes once its run
        ends, and still returns the run's exit (R4-N1); so does the flag
        control."""
        text = (REPO / "tests/vm/steps/si1probe.sh").read_text()
        dom = text[text.index("\ndom() {"):]
        dom = dom[: dom.index("\n}\n")]
        run, kill = dom.index("/usr/bin/sudo -n -u"), dom.index('pkill -KILL -u "$ACCOUNT_USER" -f "$KILL"')
        self.assertLess(run, kill)
        self.assertRegex(dom[run:kill], r"\n\tlocal rc=\$\{PIPESTATUS\[0\]\}\n")
        self.assertTrue(dom.rstrip().endswith('return "$rc"'))
        flag = text[text.index("# The flag control"):text.index("flag_ran=no")]
        self.assertIn('pkill -KILL -u "$ACCOUNT_USER" -f "$KILL"', flag)


class StepL1(unittest.TestCase):
    """L1 of the SI-1 build review, in the step: Claude Code's and Codex's
    verbs, each traced with -v (its environment), checked before its trace
    is deleted; each verb's output counted for option errors and never
    kept; the Codex store listed after each verb that runs Codex; .tmp
    checked; the L1 lines given to the verdict."""

    def setUp(self):
        self.text = (REPO / "tests/vm/steps/si1probe.sh").read_text()

    def test_header(self):
        head = dict(re.findall(r"^# (harness|timeout): (.*)$", self.text, re.M))
        self.assertEqual(head["harness"], "claude-code,codex")
        self.assertGreaterEqual(int(head["timeout"]), 1500)
        flat = " ".join(" ".join(x.lstrip("#") for x in self.text.splitlines()).split())
        self.assertIn("eff60a77", flat)

    def test_every_verb_is_traced_with_its_environment_and_counted_not_kept(self):
        runs = re.findall(r"^st (\S+)(.*)$", self.text, re.M)
        self.assertEqual([n for n, _ in runs], ["status", "logout", "login", "c_logout", "c_login"])
        for name, rest in runs:
            self.assertIn(" -v --", rest, name)
            self.assertRegex(rest, r"</dev/null 2>&1 \| words ", name)
            self.assertNotIn(">/dev/null", rest, name)
        self.assertEqual(len(re.findall(r"\| words [^\n]*\n\s*rc=\$\{PIPESTATUS\[0\]\}", self.text)), 5)
        # M-R8-1: each verb is judged by its kind, with its exit.
        for name, kind in (("status", "status"), ("logout", "logout"), ("login", "login"), ("c_logout", "logout"),
                           ("c_login", "login")):
            self.assertRegex(self.text, rf'\| words {name}\n\s*rc=\$\{{PIPESTATUS\[0\]\}}[^\n]*\njudge {name} {kind} '
                                        r'"\$rc"\n')
        self.assertIn("agents logout codex", self.text)
        self.assertIn("agents login codex", self.text)

    def test_each_harness_check_comes_before_its_trace_is_deleted(self):
        for name, program, words in (("status", "claude", "auth status"), ("status", "codex", "login status"),
                                     ("logout", "claude", "auth logout"), ("login", "claude", "auth login"),
                                     ("c_logout", "codex", "logout"), ("c_login", "codex", "login --device-auth")):
            call = f"l1 {name} {program} {words}\n"
            self.assertIn(call, self.text)
            self.assertLess(self.text.index(call), self.text.index(f'rm -f "$RAW/{name}.strace"'), call)

    def test_every_account_process_ends_before_each_codex_verb(self):
        """The nit of round 8: F1 refuses a Codex sign-in while any process
        of the account runs, so when the account had none before the step,
        all of them end before each Codex verb, as in the clean-up."""
        for name in ("c_logout", "c_login"):
            before = self.text[: self.text.index(f"\nst {name} ")]
            self.assertTrue(before.rstrip().endswith("end_account"), name)
        self.assertIn('if [ "$ACCT_BEFORE" = 0 ]', self.text[self.text.index("end_account() {"):])

    def test_the_worst_case_in_the_header(self):
        flat = " ".join(" ".join(x.lstrip("#") for x in self.text.splitlines()).split())
        self.assertIn("about 1140 s", flat)
        self.assertNotIn("under 1100 s", flat)

    def test_the_store_after_each_codex_verb_and_tmp_once(self):
        self.assertEqual(len(re.findall(r"^\s*codex_store ", self.text, re.M)), 3)
        self.assertIn('"${SI1[@]}" tmp "$STORE/.tmp"', self.text)
        self.assertRegex(self.text, r'verdict "\$v_status" .* "\$T/l1"\)')
        self.assertIn("codex", self.text[self.text.index("KILL="):].split("\n")[0])


class Refusal(unittest.TestCase):
    """L-R7-2: a refused run (here, a store that is a mount point) exits 78
    and neither kills nor removes anything. The step runs for real with
    stubs first in PATH that only record their calls."""

    def test_a_refusal_kills_and_removes_nothing(self):
        if os.path.exists("/srv/signin"):
            self.skipTest("/srv/signin is here")
        with tempfile.TemporaryDirectory() as d:
            calls = Path(d, "calls")
            bin_ = Path(d, "bin")
            bin_.mkdir()
            for name, code in (("mountpoint", 0), ("pkill", 1), ("pgrep", 1), ("rm", 0)):
                stub = bin_ / name
                stub.write_text(f'#!/bin/sh\necho "{name} $*" >>"{calls}"\nexit {code}\n')
                stub.chmod(0o755)
            env = {"PATH": f"{bin_}:/usr/bin:/bin", "DERM_VM_OUT": str(Path(d, "out")), "HOME": d}
            p = subprocess.run(["bash", str(REPO / "tests/vm/steps/si1probe.sh")], env=env, capture_output=True,
                               text=True, timeout=60)
            self.assertEqual(p.returncode, 78, p.stdout + p.stderr)
            self.assertIn("NEEDS: an unbound store", p.stdout)
            said = calls.read_text().splitlines() if calls.exists() else []
            self.assertEqual([x for x in said if x.split()[0] in ("pkill", "rm")], [], said)


if __name__ == "__main__":
    unittest.main()
