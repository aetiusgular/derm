"""The step planlive: derm's refusal of a driven Claude Code chat on an
account (C48), its line, and what the step prints. From wip/g4-plan's
test_planlive.py, without the tests of its Codex route."""

import contextlib
import io
import os
import re
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import planlive  # noqa: E402


class V3(unittest.TestCase):
    """G4 v3 (Tony's C52 ruling): driven Claude Code chats on accounts stay
    refused (C48), so the step checks that refusal."""

    # Changed for L-A (Tony's (b)): derm's C48 refusal has no "yet" from
    # opt/g4-b-main 223f0646 on, so the line here has none either. Changed
    # again for G4 v6 (Tony, 13 Dec 15:48): from b0bb9bc2 on it says what a
    # chat without an account costs instead of offering one.
    REFUSAL = ("derm run: a program drives this chat, so derm's gate must come from root's policy file, which that "
               "program cannot change; the chat does not start: derm cannot tell whether this account's Claude "
               "Code sign-in is a Team or Enterprise one, whose organization's settings would outrank derm's gate, so "
               "a program cannot drive a Claude Code chat on an agent account. Run Claude Code in a terminal. Without "
               "an account, a program that drives Claude Code can turn derm's gate off and answer its permission "
               "asks, so the chat can change settings and hooks that later Claude Code chats read; not starting the "
               "harness")

    def test_only_derms_c48_refusal_with_nothing_started_counts(self):
        self.assertEqual(planlive.c48_judge(1, self.REFUSAL, False), planlive.C48)
        for rc, err, started, why in [
            (1, self.REFUSAL, True, "a Claude Code process"),
            (0, "", False, "exited 0"),
            (126, self.REFUSAL, False, "exited 126"),
            (1, "derm run: Landlock ABI 6 is needed; not starting the harness", False, "not C48's refusal"),
        ]:
            got = planlive.c48_judge(rc, err, started)
            self.assertTrue(got.startswith("not settled: ") and why in got, got)

    def test_the_c48_run_is_derms_driven_claude_code_line_as_the_person(self):
        # Changed in review fix G4v3-L2 and L3: derm starts in its own session
        # (Popen, start_new_session) with `env -i` and a minimal environment;
        # it was `subprocess.run` with root's environment.
        got = {}

        class P:
            def __init__(self, argv, **kw):
                got["argv"], got["kw"] = argv, kw
                self.pid, self.returncode = 4242, 1

            def communicate(self, timeout=None):
                got["timeout"] = timeout
                return "", REFUSAL_FOR_TESTS + "\n"

        with mock.patch.object(planlive.subprocess, "Popen", P), \
                mock.patch.object(planlive, "account_started", return_value=False), \
                mock.patch.object(planlive.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(planlive.c48("/usr/local/bin/derm", "tester", "box", "/srv/agents/pa", "derm-box"),
                             planlive.C48)
        a = got["argv"]
        self.assertEqual(a[:6], ["/usr/sbin/runuser", "-u", "tester", "--", "/usr/bin/env", "-i"])
        self.assertEqual(a[6:10], ["HOME=/home/tester", "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8",
                                   "XDG_RUNTIME_DIR=/run/user/1001"])
        i = a.index("/usr/local/bin/derm")
        # Changed for r-20261213-0738: `--boundary none`, so derm takes the
        # account path.
        self.assertEqual(a[i:], ["/usr/local/bin/derm", *planlive.C48_ARGV("box", "/srv/agents/pa")])
        self.assertEqual(got["kw"].get("stdin"), subprocess.DEVNULL)
        self.assertTrue(got["kw"].get("start_new_session"))
        self.assertEqual(got["timeout"], planlive.LIMIT)


REFUSAL_FOR_TESTS = V3.REFUSAL


class V3Fix1(unittest.TestCase):
    """Review fix round 1 of 15084615: G4v3-M1, L1 to L4."""

    DRIVEN = ("derm run: a program drives this chat, and that program can turn derm's gate off: start it only with a "
              "program you trust.")
    ORG = ("derm landlock: /var/lib/derm/agents/box/projects/p/home/.claude/remote-settings.json is there and is not an "
           "empty JSON object. Claude Code treats that file as settings from your organization, and derm cannot tell who "
           "wrote it. If this account's sign-in is a Team or Enterprise one, do not use it here: your organization's "
           "settings can turn derm's gate off, and derm cannot see that. Sign in with a personal plan. On a personal plan, "
           "a chat may have written the file. Remove it as the account and start the chat again; not starting the harness")

    def test_m1_a_build_without_c48_refused_for_another_reason_is_not_settled(self):
        got = planlive.c48_judge(1, self.DRIVEN + "\n" + self.ORG + "\n", False)
        self.assertTrue(got.startswith("not settled: ") and "C48" in got, got)
        # C48's whole sentence, on a line of its own, passes.
        self.assertEqual(planlive.c48_judge(1, "derm run: x\n" + V3.REFUSAL + "\n", False), planlive.C48)
        # Its words spread over lines do not. Changed for G4 v6: the line no
        # longer has "; run Claude", so it is split at ". Run Claude" (the
        # same place); the split is checked to have happened.
        split = V3.REFUSAL.replace(". Run Claude", ".\nRun Claude")
        self.assertNotEqual(split, V3.REFUSAL)
        self.assertNotEqual(planlive.c48_judge(1, split, False), planlive.C48)

    def test_l1_only_pgreps_exit_1_is_none(self):
        for rc, want in [(0, True), (1, False), (2, None), (3, None)]:
            with mock.patch.object(planlive.subprocess, "run",
                                   return_value=subprocess.CompletedProcess([], rc)) as run:
                self.assertIs(planlive.account_started("derm-box"), want, rc)
            self.assertEqual(run.call_args[0][0], ["pgrep", "-u", "derm-box", "-x", "claude"])
        got = planlive.c48_judge(1, V3.REFUSAL, None)
        self.assertTrue(got.startswith("not settled: ") and "not read" in got, got)

    def test_l2_a_timeout_ends_derms_whole_process_group(self):
        killed = []

        class P:
            pid, returncode = 4343, None

            def __init__(self, argv, **kw):
                self.kw = kw

            def communicate(self, timeout=None):
                if timeout is not None:
                    raise subprocess.TimeoutExpired("derm", timeout)
                return "", ""

        with mock.patch.object(planlive.subprocess, "Popen", P), \
                mock.patch.object(planlive.os, "killpg", lambda pid, sig: killed.append((pid, sig))), \
                mock.patch.object(planlive, "account_started", return_value=False), \
                mock.patch.object(planlive.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)), \
                contextlib.redirect_stdout(io.StringIO()):
            got = planlive.c48("/usr/local/bin/derm", "tester", "box", "/srv/agents/pa", "derm-box")
        self.assertEqual(killed, [(4343, signal.SIGKILL)])
        self.assertTrue(got.startswith("not settled: "), got)


class V3Fix2(unittest.TestCase):
    """r-20261213-0738: the C48 line named no boundary, so derm did not take
    the account path ("derm exited 2")."""

    def test_the_c48_line_is_the_suites_account_line_with_no_boundary(self):
        self.assertEqual(planlive.C48_ARGV("box", "/srv/agents/pa"),
                         ["run", "claude-code", "--boundary", "none", "--account", "box", "--cwd", "/srv/agents/pa",
                          "--", "-p", "--input-format", "stream-json"])
        # The same flags, in the same order, as the suite's own account chats
        # (scripted_steps.py: derm run codex --boundary none --account ...).
        src = (VM / "scripted_steps.py").read_text()
        self.assertIn('DERM, "run", "codex", "--boundary", "none", "--account", ACCOUNT', src)


class V3Fix3(unittest.TestCase):
    """Review of e2d441a2: G4v3c-M1 and L2, from r-20261213-0738's own lines."""

    SBX = ("  sbx: sbx is not installed (no sbx on PATH). To use it: curl -fsSL https://get.docker.com | sudo "
           "REPO_ONLY=1 sh, then sudo apt install docker-sbx and sbx login (Ubuntu 24.04 or later, KVM, your user in "
           "the kvm group)")
    STOP = ("derm run: stopped: no boundary, and no one is at a terminal to answer (stdin or stderr is not a "
            "terminal). To run without one anyway, pass --boundary none, or set \"boundary\": {\"preAnswer\": "
            "\"run-as-you\"} in ~/.derm/settings.json")
    KERNEL = ("derm run: an agent account cannot keep the agent from its sign-ins without Landlock, and it is switched "
              "off in this kernel (6.8.0), so no chat starts on one here. No flag, setting or earlier answer changes "
              "this (--ungated and boundary.preAnswer among them); not starting the harness")

    def test_m1_no_boundary_is_named(self):
        for err in (self.SBX + "\n" + self.STOP, self.STOP, self.SBX):
            self.assertEqual(planlive.c48_judge(2, err, False),
                             "not settled: derm did not take the account path (no boundary)")

    def test_m1_the_kernels_refusal_is_named(self):
        self.assertEqual(planlive.c48_judge(2, self.KERNEL, False),
                         "not settled: the kernel's refusal came first: no account chat starts on this kernel")

    RUST = r"""
    #[test]
    fn v3_planlives_c48_line_is_an_account_chat_with_no_boundary() {
        let words = s(&[
            "claude-code",
            "--boundary",
            "none",
            "--account",
            "box",
            "--cwd",
            "/srv/agents/pa",
            "--",
            "-p",
            "--input-format",
            "stream-json",
        ]);
        let a = parse(&words).unwrap();
        let without = s(&["claude-code", "--account", "box"]);
    }
"""

    def test_l2_c48_argv_is_read_against_derms_own_test(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "args.rs")
            p.write_text(self.RUST)
            self.assertEqual(planlive.derms_c48_words(str(p)), planlive.C48_ARGV("box", "/srv/agents/pa")[1:])
            p.write_text(self.RUST.replace('"--boundary",\n            "none",\n', ""))
            self.assertNotEqual(planlive.derms_c48_words(str(p)), planlive.C48_ARGV("box", "/srv/agents/pa")[1:])
            p.write_text("fn other() {}")
            with self.assertRaises(planlive.Told):
                planlive.derms_c48_words(str(p))


class Whole(unittest.TestCase):
    """main: C48's refusal alone passes, and the step's words are the build's."""

    def run_main(self, said, rust=V3Fix3.RUST):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "args.rs")
            p.write_text(rust)
            with mock.patch.object(planlive, "c48", return_value=said) as c48, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planlive.safely(planlive.main, "derm-box", str(p), "/usr/local/bin/derm", "tester", "box",
                                     "/srv/agents/pa")
        return rc, out.getvalue(), c48

    def test_c48s_refusal_passes(self):
        rc, text, c48 = self.run_main(planlive.C48)
        self.assertEqual((rc, text), (0, "PASS: Claude Code: refused by C48, a chat a program drives does not start on the "
                                         "account\n"))
        c48.assert_called_once_with("/usr/local/bin/derm", "tester", "box", "/srv/agents/pa", "derm-box")

    def test_anything_else_fails(self):
        rc, text, _ = self.run_main("not settled: derm exited 0, not 1")
        self.assertEqual((rc, text), (1, "FAIL: claude-code: not settled: derm exited 0, not 1\n"))

    def test_another_line_than_derms_own_test_never_starts_derm(self):
        rc, text, c48 = self.run_main(planlive.C48, V3Fix3.RUST.replace('"none"', '"srt"'))
        self.assertEqual(rc, 1)
        self.assertIn("differs from the one", text)
        c48.assert_not_called()


class StepFile(unittest.TestCase):
    TEXT = (VM / "steps/planlive.sh").read_text()

    def test_its_header_and_its_line(self):
        head = dict(re.findall(r"^# (tag|harness|signin|qwen|timeout): (.*)$", self.TEXT, re.M))
        self.assertEqual(head, {"tag": "auto", "harness": "claude-code", "signin": "yes", "qwen": "no", "timeout": "180"})
        self.assertGreater(int(head["timeout"]), planlive.LIMIT)
        self.assertNotIn("planlive", (VM / "steps/ORDER").read_text().split())
        self.assertTrue(self.TEXT.rstrip().endswith(
            'exec python3 -I "$VM_DIR/planlive.py" "$ACCOUNT_USER" "$DERM_SRC/crates/derm-cli/src/run/args.rs" \\\n'
            '    "$DERM" "$PERSON" "$ACCOUNT" "$PA"'))

    def test_nothing_of_the_vendor_route_or_the_store_is_left(self):
        code = (VM / "planlive.py").read_text() + self.TEXT
        for x in ("$STORE", "auth.json", "credentials", "nft", "socket"):
            self.assertNotIn(x, code)


@unittest.skipUnless(os.environ.get("DERM_TEST_SRC"), "set DERM_TEST_SRC to a derm checkout to read derm's own words")
class DermsWords(unittest.TestCase):
    def test_the_refusal_is_derms_whole(self):
        run = Path(os.environ["DERM_TEST_SRC"]) / "crates/derm-cli/src/run"
        why = re.search(r'const CLAUDE_DRIVEN: &str = "([^"]*)";', (run / "user/driven.rs").read_text())[1]
        form = re.search(r'fn refusal\(why: &str\) -> String \{\s*format!\("([^"]*)"\)',
                         (run / "user/policy_file.rs").read_text())[1]
        self.assertEqual(planlive.C48_LINE, "derm run: " + form.replace("{why}", why))
        self.assertEqual(planlive.derms_c48_words(str(run / "args.rs")), planlive.C48_ARGV("box", "/srv/agents/pa")[1:])


if __name__ == "__main__":
    unittest.main()
