#!/usr/bin/env python3
"""Checks that need no Mac of the runs a person starts by hand: with sudo from a
terminal, so that the work runs as derm-runner in an audit session the Mac
runner's step opened, with no terminal (scripts/auto/mac/steps/g2a-bridge,
open_session). Apple's nohup first leaves its console session, and ends with 127
for a user whose session launchd does not know, as derm-runner is (shell_cmds,
nohup.c).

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
CANNOT = "nohup: can't detach from console: No such process\n"
NOHUP = "#!/bin/sh\necho \"%s\" >&2\nexit 127\n" % CANNOT.strip()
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
        for n, text in (("built/derm-daemon", SAYS), ("bin/nohup", NOHUP)):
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
        line = re.sub(r'(>+) ?"\$S/log/daemon"', r'\1"$S/log"', lines[0]).replace("/usr/bin/nohup", "nohup")
        prog = '%s\nP=derm-runner S="$1" DERM_CI_DAEMON="$1/built/derm-daemon"\nas() { shift; "$@"; }\n%s\n%s\n' % (before, line, after)
        p = subprocess.Popen(["/bin/bash", "-c", prog, "_", str(self.d)], start_new_session=True, stdin=subprocess.DEVNULL,
                             env={"PATH": "%s/bin:/usr/bin:/bin" % self.d, "SAID": str(self.said)})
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

    @staticmethod
    def calls_nohup(code):
        """The lines that run nohup: the word outside of quotes, or as the first
        word of a quoted command."""
        return [x for x in code.splitlines()
                if re.search(r"(?<![\w.-])nohup(?![\w.-])", re.sub(r"\"[^\"]*\"|'[^']*'", '""', x)) or re.search(r"[\"'(;&|] *(exec +)?(/usr/bin/)?nohup +[\"$/]", x)]

    def test_nothing_the_mac_runs_outside_a_chat_calls_nohup(self):
        # Inside one, the stand-in harness asks what nohup does there (M1 step 8).
        for f in [*[HERE / x for x in (*self.SCRIPTS, "root-macos.sh", "macos-accounts-off.sh", "g2b-exit.sh")],
                  *(ROOT / "packaging/macos/agent-user").glob("*.sh"), *(ROOT / "scripts/auto/mac/steps").iterdir()]:
            self.assertEqual(self.calls_nohup(code_of(f)), [], str(f))
        for line in ('as "$P" nohup "$D" &', 'as "$P" /usr/bin/nohup "$D" &', "nohup x", "\tnohup x", "a; nohup x", "a && exec nohup x", "x=$(nohup y)",
                     "sh -c 'nohup \"$1\"' _ x", 'sh -c "exec /usr/bin/nohup $x"', 'env A=b nohup'):
            self.assertEqual(self.calls_nohup(line), [line])
        for line in ('ok "a job kept by nohup runs on"', "NOHUP_SAID=x", "nohup.out", '"m1-8-nohup=running$"'):
            self.assertEqual(self.calls_nohup(line), [])


class Session:
    """The set-up of a whole run by hand on Linux: derm-runner is the person,
    SIP is off as on CI's images, nohup cannot detach, and who starts it is in a
    folder of their own, as a home is, and names the script from there. sudo's
    stand-in (test_g2b_mac.py) says what becomes of another user's program that
    is started in that folder: nine checks of CI's first whole run by hand failed
    for it (job 158420536004, macOS 27.0.1)."""

    def moved(self, text):
        return super().moved(text).replace("/usr/bin/nohup", "%s/fake/nohup" % self.d)

    def setUp(self):
        super().setUp()
        self.write("fake/nohup", NOHUP).chmod(0o755)
        self.write("users", (self.d / "users").read_text() + "derm-runner 501\n")
        # As install.sh: only through sudo, as a person who is one.
        install = self.d / "b/packaging/macos/agent-user/install.sh"
        head, rest = install.read_text().split("\n", 1)
        install.write_text(head + '\n[ "${SUDO_USER:-root}" != root ] && id -u "$SUDO_USER" >/dev/null || { echo "install.sh: run through sudo as the person"; exit 1; }\n' + rest)
        self.start = self.d / "start"
        self.start.mkdir(mode=0o700)

    def named(self, script):
        return os.path.relpath(self.ci / script, self.start)

    def started_there(self):
        """What ran as another user in the folder the script was started in."""
        f = self.d / "started-there"
        return f.read_text().splitlines() if f.exists() else []


@alone
@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the scripts themselves on macOS")
class RunByHand(Session, test_g2b_mac.Run):
    """g2b-mac.sh and g2b-exit.sh, whole."""

    def setUp(self):
        super().setUp()
        # This block's own lines: it goes into a folder of the person's on purpose.
        self.block("login-folder", self.moved(re.search(r"(?ms)^# g2b-mac: begin login-folder\n(.*?)^# g2b-mac: end login-folder\n", (HERE / "root-macos.sh").read_text(encoding="utf-8")).group(1)))
        req = self.ci / "g2b/g2b-required"
        ids = [x for x in req.read_text().splitlines()[1:] if x != "old login-folder"]
        ids += ["a sign-in run from %s: cwd=%s/private/var/empty list= file=cat: ./f: No such file or directory write=no fd9=closed" % (d, self.d) for d in ("persons", "persons/open")]
        req.write_text("\n".join(["required %d" % len(ids)] + ids) + "\n")

    def test_the_checks_and_their_way_out(self):
        code, out = self.sh("g2b-mac.sh", SUDO_USER="derm-runner")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started_there(), [])
        self.assertRegex(out, r"g2b-mac: \d+ passed, 0 failed, 0 NF with SIP on: PASS\n")
        self.assertIn("  pass: derm-daemon runs as derm-runner\n", out)
        # Its daemon was started twice, and has ended.
        self.assertEqual(self.running(), [])
        self.way_out()
        self.nothing_changed()
        self.assertEqual(self.started_there(), [])


@alone
@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the script itself on macOS")
class BridgeStops(Session, test_g2b_mac.Run):
    """bridge-mac.sh with a daemon that does not start, as on the Mac's first
    run by hand: what the step reads of it then."""

    def setUp(self):
        super().setUp()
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
        self.assertEqual(self.started_there(), [])


# In derm's place at its socket: a chat's token, its screen, and a hello that only
# that token passes.
DAEMON_SAYS = """import sys
a, token = sys.argv[1:], "0123456789abcdef" * 4
if a[0] == "mint": print(token)
if a[0] == "screen": print('{"ok":true}')
if a[0] == "chat": print('{"ok":true,"result":{"messages":[]}}' if a[2] == token else "hello refused: {'ok': False, 'error': 'bad token'}")
"""


@alone
@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the script itself on macOS")
class BridgeByHand(Session, test_g2b_mac.Run):
    """bridge-mac.sh, whole, with chats that do nothing, so that most of its checks
    fail. It shows what the script reads of the daemon's answers."""

    READ = ["  pass: a chat of another project is registered (test 9's set-up)", "  pass: the other project's chat serves a screen (test 9's set-up, review M1)",
            "  pass: round base: the other project's chat holds no message (test 9)"]

    def setUp(self):
        super().setUp()
        self.write("b/scripts/auto/ci/daemon_client.py", DAEMON_SAYS)
        # Its waits for a chat are for one that says something.
        self.write("fake/seq", '#!/bin/sh\n[ "$2" -le 100 ] || set -- 1 3\nexec /usr/bin/seq "$@"\n').chmod(0o755)

    def answers(self):
        code, out = self.sh("bridge-mac.sh", SUDO_USER="derm-runner")
        self.assertEqual(code, 1, out)
        self.assertEqual([x for x in out.splitlines() if re.search(r": (a chat of another project is|the other project's chat (serves|holds)|token\.mint|round base: the other chat's msg\.take)", x)], self.READ, out)

    def test_the_daemons_answers_are_read_wherever_it_was_started(self):
        self.answers()
        self.assertEqual(self.started_there(), [])

    def test_what_python_says_when_a_user_first_runs_it_is_no_part_of_the_token(self):
        # Apple's python3 looks for the real one then, and may say so on stderr. In
        # the job's own session, and in g2b-mac.sh, an earlier call had that done.
        self.write("first-words", "xcodebuild: a line of its own\n")
        self.answers()
        lines = [x for x in code_of(HERE / "bridge-mac.sh").splitlines() if "OTOK=" in x or "{#OTOK}" in x]
        self.assertEqual(len(lines), 2)
        for x in lines:
            self.assertIn("\n%s\n" % x, code_of(HERE / "root-macos-chat.sh"))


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
        self.assertEqual(self.started_there(), [])

    def test_and_nowhere_else(self):
        for sip in (test_g2b_turns.SIP_ON, "", "System Integrity Protection status: unknown"):
            with self.subTest(sip):
                self.write("sip", sip + "\n")
                self.assertIn("rehearsal is not for derm-runner", self.turns(code=64, SUDO_USER="derm-runner"))
                self.assertEqual(self.ran(), [])


# by-hand.sh's machine, made up. In the installed step's place, a program that
# asks for its artifact, says and leaves what the test has it say, and has the
# lines by-hand.sh reads or changes in the real one.
STEP = """#!/bin/sh
AUDIT_PERL=/usr/bin/perl
PATH=/usr/bin:/bin:/usr/sbin:/sbin
sip_on() {
	false
}
open_session() {
	exec "$AUDIT_PERL" -e 'use POSIX (); $ENV{AUID} = 1234; POSIX::setsid(); $SIG{HUP} = "IGNORE"; exec @ARGV' "$@"
}
rm -f "@R@/private/var/db/derm-g2a-bridge.txt"
for u in $(cat "@R@/asks"); do curl --output "@R@/got" --header @"@R@/asks" "$u"; done >/dev/null
cat "@R@/says"
echo "$PWD $(/usr/bin/stat -c %a .)" >>"@R@/started-in"
cat "@R@/flag-after" >"@R@/flag"
[ ! -e "@R@/record" ] || cp "@R@/record" "@R@/private/var/db/derm-g2a-bridge.txt"
exit "$(cat "@R@/exit")"
"""
ZIP_URL = "https://api.github.com/repos/aetiusgular/derm/actions/artifacts/1/zip"
END = "g2a-bridge: end: PASS (tests 6 to 12: PASS, 21 passed, 0 failed, exit 0; inventory: equal)"
WENT = "note: @R@/private/var/at/cron.deny: flag compressed went (macOS's own, not compared)\n"
MACHINE = {
    "id": """case "$*" in
-u) echo 0 ;;
-A) echo "auid=${AUID:-501}"; echo mask.success=0x0 ;;
"-u derm-runner") echo 1234 ;;
derm-runner) echo "uid=1234(derm-runner)" ;;
*) grep -qx "$1" "@R@/users" ;;
esac""",
    "uname": "echo Darwin",
    "csrutil": "echo 'System Integrity Protection status: disabled.'",
    "sudo": 'while :; do case "$1" in -n) shift ;; -u) shift 2 ;; *) break ;; esac; done; exec "$@"',
    "nohup": """[ -z "${AUID:-}" ] || [ -e "@R@/nohup-works" ] || { cat "@R@/nohup-says" >&2; exit "$(cat "@R@/nohup-exit")"; }
exec "$@\"""",
    "pgrep": 'cat "@R@/programs" | grep .',
    "zip": 'cat "$4" >"$3"',
    "stat": '[ "$1 $2 $3" = "-f %Sf @R@/private/var/at/cron.deny" ] && cat "@R@/flag"',
    "chown": "exit 0",
    "dscl": "exit 0",
    "ssh-keygen": "exit 1",
    "install": test_g2b_mac.FAKES["install"],
    "sleep": "exec /bin/sleep 0.02",
}


@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the script itself on macOS")
class ByHandItself(test_g2b_mac.Folder):
    """by-hand.sh, whole, on a made-up machine. It shows what the script calls a
    pass and a fail, and nothing about macOS, the step or stage 1."""

    BRIDGE = ["this script's audit user (501) is a person's", "the step's session: ", "as at the Mac, nohup cannot detach in the step's session: ", "the copy is the installed step but for two lines",
              "the step by hand, from its first check to its last line: " + END, "runner started it, ", "it fetched once, ", "g2a-bridge-result gives ",
              "cron.deny came compressed, derm's write dropped that, and the record notes it", "after the step nothing "]
    G2B = [*BRIDGE[:3], "g2b-mac.sh, by hand: ", "turns.sh, by hand: ", "g2b-exit.sh, by hand: ", "after stage 1's parts nothing "]
    PARTS = {"g2b-mac.sh": "g2b-mac: 210 passed, 0 failed, 0 NF with SIP on: PASS", "g2b/turns.sh": "g2b-stage1: REHEARSAL OK",
             "g2b-exit.sh": "g2b-exit: PASS: everything this run installed is gone"}

    def setUp(self):
        super().setUp()
        for d in ("private/var/root", "private/tmp", "private/var/db", "private/etc/ssh/sshd_config.d", "private/etc/sudoers.d", "Library/LaunchDaemons",
                  "usr/local/etc/derm-auto", "usr/local/lib"):
            (self.d / d).mkdir(parents=True)
        for n, body in MACHINE.items():
            self.write("fake/" + n, "#!/bin/bash\n%s\n" % body.replace("@R@", str(self.d))).chmod(0o755)
        text = (HERE / "by-hand.sh").read_text(encoding="utf-8")
        for a in ("/private/", "/Library/", "/usr/local/"):
            text = re.sub(r"(?<![\w$/}])" + a, "%s%s" % (self.d, a), text)
        for a in ("sudo", "nohup", "id"):
            text = text.replace("/usr/bin/" + a, "%s/fake/%s" % (self.d, a))
        self.sh = self.write("co/scripts/auto/ci/by-hand.sh", text.replace("PATH=/usr/bin:/bin:/usr/sbin:/sbin", "PATH=%s/fake:/usr/bin:/bin" % self.d))
        self.write("co/scripts/auto/mac/lib/inventory.sh", (ROOT / "scripts/auto/mac/lib/inventory.sh").read_text(encoding="utf-8"))
        self.steps = "usr/local/lib/derm-auto/steps/"
        self.step()
        self.write(self.steps + "g2a-bridge-result", "#!/bin/sh\ncat %s/private/var/db/derm-g2a-bridge.txt\ncat %s/result-more\n" % (self.d, self.d)).chmod(0o755)
        for n, text in (("asks", ZIP_URL), ("says", "g2a-bridge: started by hand (audit user 501), 99 GB free (floor 0); the work runs\n"), ("exit", "0"),
                        ("record", self.record(END)), ("flag-after", "-\n"), ("users", ""), ("programs", ""), ("result-more", ""), ("nohup-says", CANNOT), ("nohup-exit", "127")):
            self.write(n, text)
        self.write("bundle/MANIFEST", "commit %s\n" % ("1" * 40))
        self.write("bundle/scripts/auto/ci/g2b/g2b-required", "required 1\nx\n")
        self.write("bundle/scripts/auto/ci/g2b/limited.pl", (HERE / "g2b/limited.pl").read_text(encoding="utf-8"))
        for n, last in self.PARTS.items():
            self.part(n, last)
        self.pack()

    def record(self, last, auid=1234):
        return "derm g2a-bridge\naudit user: %d (derm-runner is 1234)\n%s%s\n" % (auid, WENT.replace("@R@", str(self.d)), last)

    def step(self, **change):
        text = STEP.replace("@R@", str(self.d))
        for a, b in change.values():
            self.assertEqual(text.count(a), 1, a)
            text = text.replace(a, b)
        self.write(self.steps + "g2a-bridge", text).chmod(0o755)

    def part(self, name, last, code=0, first=""):
        self.write("bundle/scripts/auto/ci/" + name, "#!/bin/bash\necho \"$PWD $(/usr/bin/stat -c %%a .)\" >>'%s/started-in'\n%s\necho 'some line'\necho '%s'\nexit %d\n" % (self.d, first, last, code))

    def pack(self):
        subprocess.run(["tar", "-cf", str(self.d / "bridge-mac.tar"), "-C", str(self.d / "bundle"), "."], check=True, timeout=60)

    # What stat says of cron.deny's flags before a run; "flag-after" has the rest.
    FLAG = "compressed\n"

    def run_it(self, kind):
        self.write("flag", self.FLAG)
        p = subprocess.run(["/bin/bash", str(self.sh), kind, str(self.d / "bridge-mac.tar")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120,
                           stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "SUDO_USER": "runner", "DERM_ROOT_MACOS_TEST": "1"})
        # Its own folders went with it, whatever it found.
        self.assertEqual([x.name for x in (self.d / "private").glob("*/**/derm-by-hand.*")] + [x.name for x in (self.d / "private/tmp").glob("derm-by-hand.*")], [])
        out = p.stdout
        said = {w: [x[8:] for x in out.splitlines() if x.startswith("  %s: " % w)] for w in ("pass", "FAIL")}
        self.assertEqual(out.splitlines()[-1], "by-hand (%s): %d passed, %d failed" % (kind, len(said["pass"]), len(said["FAIL"])), out)
        return p.returncode, said["pass"], said["FAIL"], out

    def right(self, kind, names):
        code, passed, failed, out = self.run_it(kind)
        self.assertEqual((code, failed), (0, []), out)
        self.assertEqual(len(passed), len(names), passed)
        for have, want in zip(passed, names):
            self.assertTrue(have.startswith(want), "%s: not %s" % (have, want))

    def wrong(self, kind, *words):
        """These checks failed and no other, and with them the run."""
        code, _, failed, out = self.run_it(kind)
        self.assertEqual(code, 1, out)
        self.assertEqual(len(failed), len(words), out)
        for have, want in zip(failed, words):
            self.assertIn(want, have)

    def test_a_run_where_all_is_right_passes_every_check(self):
        self.right("bridge", self.BRIDGE)
        self.right("g2b", self.G2B)
        # The step and each part were started in a folder that only its owner may
        # enter, as a person's home is.
        where = (self.d / "started-in").read_text().splitlines()
        self.assertEqual([re.sub(r"by-hand\.\w+ ", "by-hand.x ", x) for x in where], ["%s/private/tmp/derm-by-hand.x 700" % self.d] * 4)

    def test_the_step_has_to_end_well_in_every_word(self):
        self.write("exit", "1")
        self.wrong("bridge", "the step by hand: exit 1: " + END)
        self.write("exit", "0")
        for a, b in (("end: PASS", "end: FAIL"), ("12: PASS", "12: FAIL"), ("21 passed", "0 passed"), ("0 failed", "1 failed"), ("exit 0", "exit 1"), ("inventory: equal", "inventory: NOT equal"),
                     ("equal)", "equal) or not"), ("g2a-bridge:", "x g2a-bridge:")):
            with self.subTest(b):
                self.write("record", self.record(END.replace(a, b)))
                self.wrong("bridge", "the step by hand: exit 0: " + END.replace(a, b))
        (self.d / "record").unlink()
        self.wrong("bridge", "the step by hand: exit 0: no record", "whose sessions these were: ", "g2a-bridge-result: ", "cron.deny came compressed")

    def test_whose_sessions_what_it_fetched_and_what_the_result_step_gives(self):
        for name, text, words in (("says", "g2a-bridge: started by hand (audit user 1234), 99 GB free\n", "whose sessions these were: "),
                                  ("record", self.record(END, auid=501), "whose sessions these were: "),
                                  ("asks", "", "what it asked of curl: "), ("asks", ZIP_URL + "\n" + ZIP_URL, "what it asked of curl: "),
                                  ("asks", ZIP_URL.replace("/1/", "/2/"), "what it asked of curl: "), ("result-more", "x\n", "g2a-bridge-result: ")):
            was = (self.d / name).read_text()
            with self.subTest(name=name, text=text):
                self.write(name, text)
                self.wrong("bridge", words)
            self.write(name, was)
        self.step(sip=("sip_on() {\n", "sip_on() { # so\n"))
        self.wrong("bridge", "the copy differs from the installed step in other than two lines")

    def test_the_compares_note_on_a_flag_that_went(self):
        # As a machine comes from Apple cron.deny is compressed (macOS 27.0.1, run 51261296503).
        for was, now in (("went", "came"), ("note: ", "x note: "), ("compared)", "compared) or so")):
            with self.subTest(now):
                self.write("record", self.record(END).replace(was, now))
                self.wrong("bridge", "cron.deny came compressed and is not now, and the record has no note of it")
        # Where it was not, or still is, there is nothing to look for.
        rest = [x for x in self.BRIDGE if not x.startswith("cron.deny")]
        for self.FLAG in ("-\n", "compressed\n"):
            self.write("flag-after", self.FLAG)
            self.right("bridge", rest)

    def test_a_session_that_is_not_as_at_the_mac_is_a_fail(self):
        for change, words in ((("POSIX::setsid(); ", ""), "process group not new"), (('$SIG{HUP} = "IGNORE"; ', ""), "HUP DEFAULT"), (("AUID} = 1234", "AUID} = 502"), "auid=502")):
            with self.subTest(change):
                self.step(x=change)
                self.wrong("bridge", words)
        self.step()
        # Review of the by-hand path, low 4: where nohup works, a green run
        # would not show what stopped the Mac's.
        no = "nohup does not fail in the step's session as it does at the Mac: exit "
        for code, said in (("1", CANNOT), ("127", "nohup: /usr/bin/true: No such file or directory\n")):
            with self.subTest(code=code, said=said):
                self.write("nohup-exit", code)
                self.write("nohup-says", said)
                self.wrong("bridge", no + code + ", " + said.strip())
        self.write("nohup-works", "")
        for kind in ("bridge", "g2b"):
            self.wrong(kind, no + "0")

    def test_anything_left_is_a_fail_and_named(self):
        left = ["usr/local/lib/derm", "private/etc/derm", "private/var/lib/derm", "private/var/db/derm", "private/etc/ssh/sshd_config.d/100-derm.conf", "private/etc/sudoers.d/derm-x",
                "Library/LaunchDaemons/io.github.aetiusgular.derm.agents-pf.plist", "private/var/root/derm-g2a-bridge.x", "private/tmp/derm-g2a-bridge.x", "private/tmp/derm-m15", "private/tmp/derm-m15.x",
                "private/var/db/derm-g2a-bridge.lock", "private/var/db/derm-g2b-stage1.state"]
        for n in left:
            # A link to nothing is left too.
            (self.d / n).symlink_to(self.d / "none") if n.endswith("m15") else (self.d / n).mkdir(parents=True)
        self.write("users", "derm-cim15\nderm-cim15b\n")
        self.write("programs", "77 derm-daemon\n")
        all_of_it = "this is left: " + " ".join([str(self.d / n) for n in left] + ["the user derm-cim15 the user derm-cim15b programs of derm-runner's: 77 derm-daemon"])
        self.wrong("bridge", "after the step " + all_of_it)
        self.wrong("g2b", "after stage 1's parts " + all_of_it)
        for n in left:
            (self.d / n).unlink() if n.endswith("m15") else (self.d / n).rmdir()
        self.write("programs", "")
        self.write("users", "derm-cim15b\n")
        self.wrong("bridge", "after the step this is left: the user derm-cim15b")

    def test_each_part_has_to_end_well_and_with_its_own_last_line(self):
        for name, last in self.PARTS.items():
            short = name.split("/")[-1]
            for code, line in ((1, last), (124, last), (0, "something else"), (0, "x " + last), (0, last + " or not"),
                               *[(0, last.replace(*r)) for r in ((": PASS", ": FAIL"), ("210", "0"), ("0 failed", "1 failed"), ("0 NF", "2 NF"), ("OK", "FAILED")) if r[0] in last]):
                with self.subTest(part=short, code=code, line=line):
                    self.part(name, line, code)
                    self.pack()
                    # And why, in that part's own words.
                    self.wrong("g2b", "%s, by hand: exit %d: %s" % (short, code, line if re.match("g2b-", line) else ""))
            self.part(name, last)
        # What stops all three leaves none of them a pass.
        self.part("g2b-mac.sh", self.PARTS["g2b-mac.sh"], first='kill -KILL "$(ps -o ppid= -p "$PPID" | tr -d " ")"')
        self.pack()
        self.wrong("g2b", *["%s, by hand: exit unread: " % n for n in ("g2b-mac.sh", "turns.sh", "g2b-exit.sh")])
        (self.d / "bundle/scripts/auto/ci/g2b/g2b-required").unlink()
        self.pack()
        self.wrong("g2b", "the bundle holds no part of stage 1")

    def test_a_run_that_checked_nothing_is_no_pass(self):
        # No runner here, and no key for its block.
        (self.d / self.steps / "g2a-bridge").unlink()
        code, passed, failed, out = self.run_it("bridge")
        self.assertEqual((code, passed, failed), (1, [], []), out)


class StartFolder(unittest.TestCase):
    """Each script that a person or a step can start by itself finds its own files,
    whatever name it was started by, and then leaves the folder it was started in,
    before it runs anything as another user (why: steps/g2a-bridge)."""

    SOURCED = ("bridge-mac.sh", "g2b-exit.sh", "g2b-mac.sh", "g2b/turns.sh")
    CIS_OWN = ("root-macos.sh", "root-macos-chat.sh")
    LEAVES = re.compile(r"(?m)^(HERE=.* && )?cd / \|\| exit \d+$")

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))

    def test_each_leaves_before_another_users_first_program_and_asks_no_more_where_it_is(self):
        for n in (*self.SOURCED, *self.CIS_OWN):
            with self.subTest(n):
                code = code_of(HERE / n)
                self.assertEqual(len(self.LEAVES.findall(code)), 1, "cd /, once")
                at = self.LEAVES.search(code)
                # What a function holds runs when it is called.
                first = re.sub(r"(?m)^\w+\(\) \{.*(\}|\n(?s:.*?)^\})$", "", code[:at.start()])
                self.assertNotRegex(first, r"(?<![\w.-])(as|sudo|su)(?![\w.-])")
                self.assertNotRegex(code[at.end():], r"(?<!\\)\$(\{?(0|BASH_SOURCE)\b|\(pwd)")

    def test_cis_own_two_find_their_files_by_a_short_name(self):
        # The others run whole here, from such a folder (Session).
        for n in self.CIS_OWN:
            with self.subTest(n):
                lines = re.findall(r"(?m)^(?:HERE|PKG|SA)=.*$", code_of(HERE / n))
                f = self.d / "co/scripts/auto/ci" / n
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("\n".join([*lines, 'printf "%s\\n" "$PWD" "$PKG" "$SA"\n']))
                (self.d / "persons").mkdir(mode=0o700, exist_ok=True)
                p = subprocess.run(["/bin/bash", "../co/scripts/auto/ci/" + n], cwd=self.d / "persons", capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
                self.assertEqual((p.stdout, p.stderr), ("/\n%s/co/packaging/macos/agent-user\n%s/co/scripts/auto/ci/standin\n" % (self.d, self.d), ""))

    def test_sourced_they_leave_their_caller_where_it_is(self):
        for n in self.SOURCED:
            with self.subTest(n):
                p = subprocess.run(["/bin/bash", "-c", '. "$1" && pwd -P', "_", os.path.relpath(HERE / n, self.d)], cwd=self.d, capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "%s\n" % self.d, ""))

    @staticmethod
    def as_another(code):
        """The lines that run a program as another user: the word outside of quotes."""
        return [x for x in code.splitlines() if re.search(r"(?<![\w.-])(sudo|su|asuser)(?![\w.-])", re.sub(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'", '""', x))]

    def test_derms_own_installer_and_its_undo_run_nothing_as_another_user(self):
        # So it is no matter where a person starts them. What derm's root copy runs
        # as an account it starts in macOS's empty folder (stage.rs, leave_folder).
        for n in ("install.sh", "uninstall.sh"):
            self.assertEqual(self.as_another(code_of(ROOT / "packaging/macos/agent-user" / n)), [], n)
        for x in ('sudo -u "$P" ls', '/usr/bin/sudo -n x', 'a; su - x', 'launchctl asuser 501 x', 'out="$(x)" && sudo -n x'):
            self.assertEqual(self.as_another(x), [x])
        for x in ('echo "Undo: sudo $ROOT_UNDO"', "die 'run it with sudo'", 'PERSON="${SUDO_USER:-}"', "issue result", 'left "x \\"sudo\\" y" "sudo rm"'):
            self.assertEqual(self.as_another(x), [])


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
