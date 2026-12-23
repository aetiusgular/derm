#!/usr/bin/env python3
"""Checks that need no Mac of the runs a person starts by hand: with sudo from a
terminal, so that the work runs as derm-runner in an audit session the Mac
runner's step opened, with no terminal (scripts/auto/mac/steps/g2a-bridge,
open_session). launchd knows nothing of such a session, and Apple's nohup, which
first leaves its console session, ends there with 127 (shell_cmds, nohup.c).

test_bridge_mac.py, which CI runs on Linux and on macOS (bash 3.2), loads these
classes; the whole runs are for Linux alone. What only a Mac shows is in
by-hand.sh, on the macOS runners.

    python3 scripts/auto/ci/test_by_hand.py
"""

import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import test_g2b_mac
import test_g2b_turns

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# The words of the Mac's first run by hand (macOS 27.2.1), and of CI's chats on
# macOS 27.0.1 (run 51228546160).
NOHUP = "#!/bin/sh\necho \"nohup: can't detach from console: No such process\" >&2\nexit 127\n"
# In the daemon's place: says whether a hangup would end it, then stays.
SAYS = """#!/usr/bin/perl
open(my $f, ">", "$ENV{SAID}.new") or die;
print $f "$$ HUP ", $SIG{HUP} // "DEFAULT", " @ARGV\\n";
close $f;
rename("$ENV{SAID}.new", $ENV{SAID});
sleep 60;
"""


def alone(cls):
    """Of a class whose set-up is borrowed, the borrowed tests are not run again."""
    for n in dir(cls):
        if n.startswith("test_") and n not in cls.__dict__:
            setattr(cls, n, None)
    return cls


def code_of(path):
    return "\n".join(x for x in path.read_text(encoding="utf-8").splitlines() if not x.lstrip().startswith("#"))


class DaemonStart(unittest.TestCase):
    """The line with which each script starts derm-daemon, as it stands, with a
    nohup that cannot detach."""

    SCRIPTS = ("bridge-mac.sh", "g2b-mac.sh", "g2b/turns.sh", "root-macos-chat.sh")

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))
        for n, text in (("built/derm-daemon", SAYS), ("nohup", NOHUP)):
            (self.d / n).parent.mkdir(exist_ok=True)
            (self.d / n).write_text(text)
            (self.d / n).chmod(0o755)
        self.said = self.d / "said"

    def start(self, script, before="", after="wait"):
        """Runs the line in a shell of its own process group. Returns the shell,
        and the daemon's pid and words once it has said them."""
        lines = [x.strip() for x in code_of(HERE / script).splitlines() if "--foreground" in x]
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].endswith(" &"), lines[0])
        for f in ("said", "log"):
            (self.d / f).unlink(missing_ok=True)
        # Its log is a file of root's; here one name for all four.
        line = re.sub(r'(>+) ?"\$S/log/daemon"', r'\1"$S/log"', lines[0]).replace("/usr/bin/nohup", '"$S/nohup"')
        prog = '%s\nP=derm-runner S="$1" DERM_CI_DAEMON="$1/built/derm-daemon"\nas() { shift; "$@"; }\n%s\n%s\n' % (before, line, after)
        p = subprocess.Popen(["/bin/bash", "-c", prog, "_", str(self.d)], start_new_session=True, stdin=subprocess.DEVNULL,
                             env={"PATH": "/usr/bin:/bin", "SAID": str(self.said)})
        self.addCleanup(p.wait)
        self.addCleanup(self.end, p.pid)
        for _ in range(200):
            if self.said.exists():
                pid, _, words = self.said.read_text().strip().partition(" ")
                return p, int(pid), words
            time.sleep(0.05)
        self.fail("%s: no daemon: %s" % (script, (self.d / "log").read_text().strip()))

    @staticmethod
    def end(group):
        try:
            os.killpg(group, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    @staticmethod
    def runs(pid):
        said = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
        return bool(said) and not said.startswith("Z")

    def test_it_starts_where_nohup_cannot_detach_and_no_hangup_ends_it(self):
        # However the script was started: by hand hangups are ignored from the
        # start (open_session), over CI's own way they are not.
        for script in self.SCRIPTS:
            for before in ("", "trap '' HUP"):
                with self.subTest(script=script, before=before):
                    self.assertEqual(self.start(script, before)[2], "HUP IGNORE --foreground")

    def test_it_outlives_its_shell_and_ends_at_term(self):
        for script in self.SCRIPTS:
            with self.subTest(script=script):
                shell, pid, _ = self.start(script, after="while :; do sleep 1; done")
                shell.kill()
                shell.wait()
                # As when a terminal closes: a hangup for all that is left.
                os.killpg(shell.pid, signal.SIGHUP)
                time.sleep(0.5)
                self.assertTrue(self.runs(pid), "the daemon went with its shell")
                # Every clean-up ends it with a TERM (pkill).
                os.kill(pid, signal.SIGTERM)
                for _ in range(100):
                    if not self.runs(pid):
                        break
                    time.sleep(0.05)
                self.assertFalse(self.runs(pid), "TERM did not end the daemon")

    def test_nothing_the_mac_runs_outside_a_chat_calls_nohup(self):
        # Inside one, the stand-in harness asks what nohup does there (M1 step 8).
        for f in [*[HERE / x for x in (*self.SCRIPTS, "root-macos.sh", "macos-accounts-off.sh", "g2b-exit.sh")],
                  *(ROOT / "packaging/macos/agent-user").glob("*.sh"), *(ROOT / "scripts/auto/mac/steps").iterdir()]:
            self.assertNotRegex(code_of(f), r"(?m)(/usr/bin/|^\s*|[;&|(]\s*)nohup\s", str(f))


class Session:
    """The set-up of a whole run by hand on Linux: derm-runner is the person,
    SIP is off as on CI's images, and nohup cannot detach."""

    def moved(self, text):
        return super().moved(text).replace("/usr/bin/nohup", "%s/fake/nohup" % self.d)

    def setUp(self):
        super().setUp()
        self.write("fake/nohup", NOHUP).chmod(0o755)
        self.write("users", (self.d / "users").read_text() + "derm-runner 501\n")


@alone
@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the scripts themselves on macOS")
class RunByHand(Session, test_g2b_mac.Run):
    """g2b-mac.sh and g2b-exit.sh, whole."""

    def test_the_checks_and_their_way_out(self):
        code, out = self.sh("g2b-mac.sh", SUDO_USER="derm-runner")
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"g2b-mac: \d+ passed, 0 failed, 0 NF with SIP on: PASS\n")
        self.assertIn("  pass: derm-daemon runs as derm-runner\n", out)
        # Its daemon was started twice, and has ended.
        self.assertEqual(self.running(), [])
        self.way_out()
        self.nothing_changed()


@alone
@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the script itself on macOS")
class BridgeStops(Session, test_g2b_mac.Run):
    """bridge-mac.sh with a daemon that does not start, as on the Mac's first
    run by hand: what the step reads of it then."""

    def setUp(self):
        super().setUp()
        # As install.sh: only through sudo, as a person who is one.
        install = self.d / "b/packaging/macos/agent-user/install.sh"
        head, rest = install.read_text().split("\n", 1)
        install.write_text(head + '\n[ "${SUDO_USER:-root}" != root ] && id -u "$SUDO_USER" >/dev/null || { echo "install.sh: run through sudo as the person"; exit 1; }\n' + rest)
        self.write("b/bin/derm-daemon", "#!/bin/sh\necho 'derm-daemon: no socket' >&2\nexit 1\n")

    def test_a_daemon_that_does_not_start_is_counted_and_undone(self):
        code, out = self.sh("bridge-mac.sh", SUDO_USER="derm-runner")
        self.assertEqual(code, 1, out)
        lines = out.splitlines()
        passed = [x for x in lines if x.startswith("  pass: ")]
        self.assertEqual(len(passed), 3, out)
        # The stop is a failed check of its own, and the counts come once, before the undo.
        at = lines.index("  FAIL: no daemon: derm-daemon: no socket")
        self.assertEqual(lines[at:at + 4], [lines[at], "  FAIL: the script stopped here: no check after this one ran", "", "bridge-mac: 3 passed, 2 failed"])
        self.assertEqual(out.count("bridge-mac: "), 1)
        self.assertEqual(self.undone(), ["cim15 as derm-runner"])
        self.assertFalse(self.installed() or (self.d / "private/tmp/derm-m15").is_symlink())


@alone
@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the script itself on macOS")
class TurnsByHand(Session, test_g2b_turns.Turns):
    """turns.sh, whole."""

    def setUp(self):
        super().setUp()
        self.state.write_text(self.state.read_text().replace("person runner", "person derm-runner"))

    def test_the_macs_own_user_rehearses_only_where_sip_is_off(self):
        out = self.turns(SUDO_USER="derm-runner")
        self.assertIn("g2b-stage1: REHEARSAL OK\n", out)
        self.clean()

    def test_and_nowhere_else(self):
        for sip in (test_g2b_turns.SIP_ON, "", "System Integrity Protection status: unknown"):
            with self.subTest(sip):
                self.write("sip", sip + "\n")
                self.assertIn("rehearsal is not for derm-runner", self.turns(code=64, SUDO_USER="derm-runner"))
                self.assertEqual(self.ran(), [])


class Job(unittest.TestCase):
    """ci.yml's job by-hand, and what by-hand.sh takes from the installed step."""

    CI = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8") if (ROOT / ".github").exists() else ""
    SH = (HERE / "by-hand.sh").read_text(encoding="utf-8")

    def job(self, name):
        return re.search(r"(?ms)^  %s:\n(.*?)(?=^  \S|\Z)" % re.escape(name), self.CI).group(1)

    def test_it_runs_on_both_images_from_the_uploaded_bundle(self):
        job = self.job("by-hand")
        images = re.search(r"image: \[(.*)\]", self.job("root-macos")).group(0)
        self.assertIn(images, job)
        self.assertIn("needs: root-macos\n", job)
        # Whatever else root-macos found, its bundle is run.
        self.assertIn("if: ${{ !cancelled() && github.event_name == 'push' }}\n", job)
        self.assertIn("uses: actions/download-artifact@v4\n        with:\n          name: bridge-mac-${{ matrix.image }}\n", job)
        runs = re.findall(r"run: sudo DERM_ROOT_MACOS_TEST=1 scripts/auto/ci/by-hand\.sh (\S+) bridge-mac\.tar\n(?:\s+if: .*\n)?\s+timeout-minutes: (\d+)\n", job)
        self.assertEqual([x for x, _ in runs], ["bridge", "g2b"])
        # The second runs whatever the first did.
        self.assertRegex(job, r"by-hand\.sh g2b bridge-mac\.tar\n\s+if: \$\{\{ !cancelled\(\) \}\}\n")
        # Each limit has room for what the script itself waits for.
        block, front, late = 300, int(re.search(r"lim (\d+) /usr/bin/sudo -n -u \"\$WHO\"", self.SH).group(1)), 600
        self.assertGreater(int(runs[0][1]) * 60, block + front + late)
        limits = [int(a) + int(b) for a, b in re.findall(r"(?m)^\tpart \S+ (\d+) (\d+) ", self.SH)]
        self.assertEqual(len(limits), 3)
        self.assertGreater(int(runs[1][1]) * 60, block + sum(limits))

    def test_nothing_waits_for_it(self):
        # The bundle and its pin's five lines come without it.
        self.assertNotRegex(self.CI, r"needs:[^\n]*by-hand")
        self.assertIn("needs: root-macos\n", self.job("bridge-artifact"))
        for name in ("root-macos", "bridge-artifact"):
            self.assertNotIn("by-hand.sh", self.job(name))

    def test_the_session_is_the_steps_own_and_not_written_again(self):
        code = "\n".join(x for x in self.SH.splitlines() if not x.lstrip().startswith("#"))
        self.assertNotRegex(code, r"syscall|setaudit|getpwnam|POSIX")
        step = ROOT / "scripts/auto/mac/steps/g2a-bridge"
        p = subprocess.run(["/bin/bash", "-c", '. "$1" && session_of "$2"', "_", str(HERE / "by-hand.sh"), str(step)], capture_output=True, text=True, timeout=30)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        text = step.read_text(encoding="utf-8")
        own = re.search(r"(?ms)^open_session\(\) \{\n.*?^\}\n", text).group(0)
        self.assertEqual(p.stdout, re.search(r"(?m)^AUDIT_PERL=.*\n", text).group(0) + own + 'open_session "$@"\n')

    def test_run_where_it_does_not_belong_it_stops_before_anything(self):
        for env, words in (({}, "set DERM_ROOT_MACOS_TEST=1"), ({"DERM_ROOT_MACOS_TEST": "1"}, "run as root on macOS|SIP is not off")):
            if sys.platform == "darwin" and os.geteuid() == 0 and env:
                continue
            p = subprocess.run(["/bin/bash", str(HERE / "by-hand.sh"), "bridge", "x"], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", **env})
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertRegex(p.stderr, words)


if __name__ == "__main__":
    unittest.main()
