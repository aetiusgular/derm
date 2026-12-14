"""The VM step si1probe (docs si1_signin_research.md section 6, review rounds
1 to 4): its parsers in tests/vm/si1probe.py, against sample strace lines in
the form `strace -f -qq -o` writes them (a pid first), and its step file."""

import hashlib
import os
import re
import subprocess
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

    def test_optwords_prints_a_count_and_nothing_it_read(self):
        p = self.run_cli("optwords", stdin="code ABCD-1234\nerror: unknown option '--setting-sources='\n")
        self.assertEqual((p.returncode, p.stdout), (0, "1\n"))
        self.assertNotIn("ABCD", p.stdout + p.stderr)

    def test_optwords_stopped_still_prints_its_count(self):
        p = subprocess.Popen([sys.executable, "-I", str(REPO / "tests/vm/si1probe.py"), "optwords"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        p.stdin.write("Usage: x\n")
        p.stdin.flush()
        import time
        time.sleep(0.5)
        p.terminate()
        out, _ = p.communicate(timeout=10)
        p.stdin.close()
        self.assertEqual(out, "1\n")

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
            out = self.run_cli("store", str(c), str(os.getuid())).stdout.splitlines()
            self.assertIn("finding: config.toml is off F1's allow-list", out)
            self.assertTrue(any(x.endswith(" tmp/arg0-linux") for x in out), out)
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
        self.assertRegex(dom[run:kill], r"\n\tlocal rc=\$\?\n")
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
        self.assertIn("agents logout codex", self.text)
        self.assertIn("agents login codex", self.text)

    def test_each_harness_check_comes_before_its_trace_is_deleted(self):
        for name, program, words in (("status", "claude", "auth status"), ("status", "codex", "login status"),
                                     ("logout", "claude", "auth logout"), ("login", "claude", "auth login"),
                                     ("c_logout", "codex", "logout"), ("c_login", "codex", "login --device-auth")):
            call = f"l1 {name} {program} {words}\n"
            self.assertIn(call, self.text)
            self.assertLess(self.text.index(call), self.text.index(f'rm -f "$T/{name}.strace"'), call)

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
