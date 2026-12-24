"""The Mac runner's own tests that need no Mac and no root (goal G2a,
acceptance 1 (b), (c) in part, and the free-space floor). They run mac-run
from a copy whose constant lines point into a temporary folder, on Linux or
macOS:

    python3 -m unittest discover -s scripts/auto/mac -p 'test_*.py'

What only a Mac shows (sshd, sudo, the user, Remote Login) is in
scripts/auto/ci/mac-runner.sh for GitHub's macOS runner, and in the research
note's list of Mac-only checks (auto_G2a_P1b.md).
"""

import ctypes
import hashlib
import os
import pty
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIB = HERE / "lib/inventory.sh"


def setUpModule():
    # Review N-1: the block makes a user and rewrites sshd and sudoers when it
    # runs as root on a Mac. These tests never run it past its input checks,
    # and they refuse root outright, so a slip cannot reach the real effects.
    if os.geteuid() == 0:
        raise RuntimeError("test_mac_runner refuses to run as root")


# A stand-in for macOS's `ls -ldn`: on macOS a link's mode is 0755, where
# Linux shows 0777 (I; the shape of `ls -ldn` as BSD ls prints it). It says
# every path is root's, so only the link check can refuse (review R-1).
# FAKE_OTHER and FAKE_WRITE (paths separated by :) make one part another
# user's, or writable by others, so the tests need nothing of the host's own
# folders (review C-3).
FAKE_LS = """#!/bin/sh
p=$3 u=0 m=r-x
case ":${FAKE_OTHER-}:" in *":$p:"*) u=501 ;; esac
case ":${FAKE_WRITE-}:" in *":$p:"*) m=rwt ;; esac
if [ -L "$p" ]; then echo "lrwxr-xr-x 1 $u 0 7 Jan 1 00:00 $p -> x"
elif [ -d "$p" ]; then echo "drwxr-x$m 2 $u 0 64 Jan 1 00:00 $p"
elif [ -e "$p" ]; then echo "-rwxr-x$m 1 $u 0 64 Jan 1 00:00 $p"
else exit 1; fi
"""

# Apple's readers of a deny file as deny_files calls them (file_cmds
# stat/stat.c; ls/print.c printlong, printxattr, printacl; xattr/xattr.c): the
# file's own mode and size, and what a file of its name in the folder @MARKS@
# gives it, a line each: "flag <name>", "bits <n>" (flags with no name), "owner
# <user>:<group>", "attribute <name>", "holds <hex> <name>" (an attribute's
# value, else one x), "access <entry>", or "refused <reader>".
MARKED_STAT = """[ "$1 $2" = "-f %Sp %Su:%Sg %z %f %Sf" ] && {
m="@MARKS@/${3##*/}"; [ -e "$m" ] || m=/dev/null
grep -q "^refused stat" "$m" && { echo "stat: $3: Operation not permitted" >&2; exit 1; }
n=0 names=""
for f in $(sed -n "s/^flag //p" "$m"); do
	case $f in compressed) n=$((n + 32)) ;; uchg) n=$((n + 2)) ;; hidden) n=$((n + 32768)) ;; *) n=$((n + 1)) ;; esac
	names="$names,$f"
done
for f in $(sed -n "s/^bits //p" "$m"); do n=$((n + f)); done
names=${names#,}
who=$(sed -n "s/^owner //p" "$m")
echo "$(/usr/bin/stat -c %A "$3" 2>/dev/null || /usr/bin/stat -f %Sp "$3") ${who:-root:wheel} $(wc -c <"$3" | tr -d ' ') $n ${names:--}"
exit
}
"""
MARKED_LS = """[ "$1" = -lde@ ] && {
m="@MARKS@/${2##*/}"; [ -e "$m" ] || m=/dev/null
grep -q "^refused ls" "$m" && { echo "ls: $2: Operation not permitted" >&2; exit 1; }
s=" "; grep -q "^access " "$m" && s="+"; grep -q "^attribute " "$m" && s="@"
echo "-rw-r--r--$s 1 root  wheel  6 Dec 22 20:31 $2"
sed -n "s/^attribute \\(.*\\)/	\\1	  11 /p" "$m"
sed -n "s/^access / /p" "$m"
exit
}
"""
MARKED_XATTR = """[ "$1" = -px ] && [ $# = 3 ] && exec /usr/bin/perl -e '
	my ($marks, $name, $file) = @ARGV;
	my ($there, $hex) = (0, "78");
	open(my $f, "<", $marks) or $file = "$file (no marks)";
	while (<$f>) {
		chomp;
		die "xattr: [Errno 1] Operation not permitted: $file\\n" if $_ eq "refused xattr";
		$there = 1 if $_ eq "attribute $name";
		$hex = $1 if /^holds ([0-9A-F]*) (.*)$/s && $2 eq $name;
	}
	$there or die "xattr: $file: No such xattr: $name\\n";
	my @b = $hex =~ /../g;
	while (my @l = splice @b, 0, 16) { print map("$_ ", @l), "\\n" }' "@MARKS@/${3##*/}" "$2" "$3"
"""

# df -Pk with this many KB free, and the edges of a floor of 23 GB: the KB, the
# whole GB they are, and whether anything starts.
DF = """#!/bin/sh
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "/dev/disk3s5 239362496 1 %d 90%% /System/Volumes/Data"
"""
EDGES = ((25 * 1048576 + 4096, 25, True), (23 * 1048576, 23, True), (23 * 1048576 - 1, 22, False), (0, 0, False))


# Review R11-1: the line that, on a second run, offers the undo before step 2.
R11_EARLY = (
    '[ -f "$LIB/inventory.before" ] && root_only "$LIB/steps/undo" >/dev/null &&\n'
    '\troot_only "$LIB/lib/inventory.sh" >/dev/null && undo_ready=1\n'
)


def shells():
    """Each shell the paste must work in that this host has, and any named in
    DERM_TEST_SHELLS (paths separated by :, e.g. a bash 3.2 built for the
    test)."""
    out = [(n, shutil.which(n)) for n in ("bash", "sh", "zsh", "dash") if shutil.which(n)]
    out += [(p, p) for p in os.environ.get("DERM_TEST_SHELLS", "").split(":") if p]
    return out


def lib(script, stdin="", path="/usr/bin:/bin", **fake):
    """A shell with the shared functions sourced: (exit, stdout)."""
    p = subprocess.run(
        ["/bin/sh", "-c", f". {LIB}; {script}"],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=30,
        env={"PATH": path, "LC_ALL": "C", **fake},
    )
    return p.returncode, p.stdout


class MacRun(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = Path(os.path.realpath(t.name))
        os.chmod(self.top, 0o755)
        self.root = self.top / "lib"
        (self.root / "steps").mkdir(parents=True)
        self.put(
            "steps/versions", '#!/bin/sh\necho versions-ran "$#" "$HOME" "${SSH_ORIGINAL_COMMAND-unset}"\n', 0o755
        )
        self.put("steps/undo", "#!/bin/sh\necho undo-ran\n", 0o755)
        self.put("floor-gb", "0\n")
        self.put("steps.list", f"versions runner {self.root}/steps/versions\nundo root {self.root}/steps/undo\n")
        # A stand-in sudo: says what it was given.
        self.sudo = self.top / "sudo"
        self.sudo.write_text('#!/bin/sh\necho "sudo-args: $*"\n')
        self.sudo.chmod(0o755)
        text = (HERE / "mac-run").read_text()
        for name, value in (
            ("ROOT", self.root),
            ("OWNER", os.getuid()),
            ("TOP", self.top),
            ("SPACE", self.top),
            ("SUDO", self.sudo),
            ("SELF", self.top / "bin/mac-run"),
        ):
            text, n = re.subn(rf"(?m)^{name}=.*$", f"{name}={value}", text)
            self.assertEqual(n, 1, name)
        (self.top / "bin").mkdir(mode=0o755)
        self.run_copy = self.top / "bin/mac-run"
        self.run_copy.write_text(text)
        self.run_copy.chmod(0o755)

    def put(self, rel, text, mode=0o644):
        p = self.root / rel
        p.write_text(text)
        p.chmod(mode)
        return p

    def ask(self, command, **env):
        e = {"PATH": "/usr/bin:/bin", "LANG": "C"}
        if command is not None:
            e["SSH_ORIGINAL_COMMAND"] = command
        e.update(env)
        p = subprocess.run(
            ["/bin/sh", str(self.run_copy)],
            env=e,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return p.returncode, p.stdout + p.stderr

    def test_a_listed_step_runs_with_no_argument_and_a_fixed_environment(self):
        rc, out = self.ask("versions", HOME="/home/someone", EVIL="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("versions-ran 0 /var/empty unset", out)
        self.assertRegex(
            out, r"mac-run: step versions as runner, program sha256 [0-9a-f]{64}, \d+ GB free \(floor 0\)"
        )
        self.assertTrue(out.rstrip().endswith("mac-run: step versions exit 0"), out)

    def test_a_root_step_goes_through_sudo_n_with_no_argument(self):
        rc, out = self.ask("undo")
        self.assertEqual(rc, 0, out)
        self.assertIn(f"sudo-args: -n {self.root}/steps/undo\n", out)

    def test_b_anything_but_one_listed_name_is_refused_and_nothing_runs(self):
        for command in (
            None,
            "",
            "sh",
            "versions extra",
            "versions;id",
            "versions && id",
            "/bin/sh -c id",
            "versions\nid",
            "Versions",
            "-versions",
            "x" * 33,
            "undo --finish",
            "/usr/libexec/sftp-server",
            "internal-sftp",
            "../versions",
            "versions ",
        ):
            with self.subTest(command=command):
                rc, out = self.ask(command)
                self.assertEqual(rc, 64, out)
                self.assertIn("mac-run: refused: ", out)
                self.assertNotIn("-ran", out)
                self.assertNotIn("sudo-args", out)

    def test_b_a_list_line_that_points_elsewhere_is_refused(self):
        self.put("other", "#!/bin/sh\necho other-ran\n", 0o755)
        for line in (
            f"versions runner {self.root}/steps/../other",
            "versions runner /bin/sh",
            f"versions runner {self.root}/steps/../../sh",
            f"versions root {self.root}/steps/versions extra",
            "versions runner",
        ):
            with self.subTest(line=line):
                self.put("steps.list", line + "\n")
                rc, out = self.ask("versions")
                self.assertEqual(rc, 64, out)
                self.assertNotIn("-ran", out)

    def test_a_name_listed_twice_is_refused(self):
        self.put("steps.list", f"versions runner {self.root}/steps/versions\n" * 2)
        self.assertEqual(self.ask("versions")[0], 64)

    def test_c_a_list_or_program_that_is_not_roots_alone_is_refused(self):
        for rel in ("steps.list", "steps/versions", "steps", "floor-gb", "."):
            with self.subTest(rel=rel):
                p = self.root / rel
                old = stat.S_IMODE(p.stat().st_mode)
                p.chmod(old | 0o020)
                try:
                    rc, out = self.ask("versions")
                finally:
                    p.chmod(old)
                self.assertEqual(rc, 64, out)
                self.assertIn("not root's alone", out)
                self.assertNotIn("-ran", out)

    def test_floor_below_it_no_step_runs_and_the_free_space_is_said(self):
        self.put("floor-gb", "999999999\n")
        # "undo" left out since Tony's answer of 12 Dec 21:52: it is exempt
        # (test_floor_the_undo_runs_below_it_and_says_so).
        for command in ("versions", "nonesuch"):
            with self.subTest(command=command):
                rc, out = self.ask(command)
                self.assertEqual(rc, 75, out)
                self.assertRegex(
                    out, r"^mac-run: refused: \d+ GB free on .*, below the floor of 999999999 GB; no step run\n$"
                )
        # The floor is read before the step name is.
        self.assertIn("below the floor", self.ask(None)[1])

    def test_floor_at_its_edges(self):
        # A Mac a little above its floor runs a step, and so does one at it.
        df = self.top / "df-bin/df"
        df.parent.mkdir(mode=0o755)
        text, n = re.subn(r"(?m)^PATH=.*$", f"PATH={df.parent}:/usr/bin:/bin:/usr/sbin:/sbin", self.run_copy.read_text())
        self.assertEqual(n, 1)
        self.run_copy.write_text(text)
        self.put("floor-gb", "23\n")
        for free, gb, runs in EDGES:
            with self.subTest(free=free):
                df.write_text(DF % free)
                df.chmod(0o755)
                rc, out = self.ask("versions")
                self.assertEqual("versions-ran" in out, runs, out)
                self.assertEqual(rc, 0 if runs else 75, out)
                self.assertIn(f", {gb} GB free (floor 23)\n" if runs else f"mac-run: refused: {gb} GB free on {self.top}, below the floor of 23 GB; no step run\n", out)

    def test_floor_the_undo_runs_below_it_and_says_so(self):
        """Tony, 12 Dec 21:52: the undo is exempt from the floor."""
        self.put("floor-gb", "999999999\n")
        rc, out = self.ask("undo")
        self.assertEqual(rc, 0, out)
        self.assertRegex(
            out, r"^mac-run: \d+ GB free on .*, below the floor of 999999999 GB; undo runs all the same\n"
        )
        self.assertIn(f"sudo-args: -n {self.root}/steps/undo\n", out)
        # Only the exact name: nothing that merely starts with it.
        for command in ("undo ", "undo2", "undo;versions", " undo"):
            with self.subTest(command=command):
                self.assertEqual(self.ask(command)[0], 75)

    def test_l2_only_the_name_pattern_refuses_an_escaped_name(self):
        """awk -v reads backslash escapes: without the pattern, version\\163
        would be looked up as versions."""
        rc, out = self.ask("version\\163")
        self.assertEqual(rc, 64, out)
        self.assertIn("a step is one name of a-z", out)
        self.assertNotIn("-ran", out)

    def test_l2_only_the_cap_refuses_a_listed_name_of_33_characters(self):
        long = "a" * 33
        self.put("steps.list", f"{long} runner {self.root}/steps/versions\n")
        rc, out = self.ask(long)
        self.assertEqual(rc, 64, out)
        self.assertIn("at most 32 characters", out)
        self.assertNotIn("-ran", out)

    def test_l2_a_terminal_is_refused(self):
        main, other = pty.openpty()
        self.addCleanup(os.close, main)
        e = {"PATH": "/usr/bin:/bin", "LANG": "C", "SSH_ORIGINAL_COMMAND": "versions"}
        p = subprocess.run(
            ["/bin/sh", str(self.run_copy)],
            env=e,
            stdin=other,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=30,
        )
        os.close(other)
        self.assertEqual(p.returncode, 64, p.stdout)
        self.assertIn("a terminal", p.stdout)
        self.assertNotIn("-ran", p.stdout)

    def test_l1_the_locale_is_c_whatever_the_caller_sent(self):
        self.assertRegex((HERE / "mac-run").read_text(), r"(?m)^export PATH LC_ALL$")
        self.assertRegex((HERE / "mac-run").read_text(), r"(?m)^LC_ALL=C$")
        rc, out = self.ask("versions", LC_ALL="en_US.UTF-8", LANG="tr_TR.UTF-8")
        self.assertEqual(rc, 0, out)

    def test_h2_mac_run_refuses_when_its_own_folders_are_not_roots_alone(self):
        # Its own folder only: the list, the floor and the steps are as before.
        (self.top / "bin").chmod(0o775)
        try:
            rc, out = self.ask("versions")
        finally:
            (self.top / "bin").chmod(0o755)
        self.assertEqual(rc, 64, out)
        self.assertIn("mac-run's own folders are not root's alone", out)

    def test_r1_mac_run_refuses_a_link_on_the_way_up(self):
        """With macOS's link mode (0755, the stand-in ls) and every path
        root's, only the link check refuses a step folder that is a link."""
        fake = self.top / "fakebin"
        fake.mkdir()
        (fake / "ls").write_text(FAKE_LS)
        (fake / "ls").chmod(0o755)
        text = self.run_copy.read_text()
        text = re.sub(r"(?m)^PATH=.*$", f"PATH={fake}:/usr/bin:/bin:/usr/sbin:/sbin", text)
        text = re.sub(r"(?m)^OWNER=.*$", "OWNER=0", text)
        self.run_copy.write_text(text)
        rc, out = self.ask("versions")
        self.assertEqual(rc, 0, out)
        real = self.root / "steps-real"
        (self.root / "steps").rename(real)
        (self.root / "steps").symlink_to(real)
        rc, out = self.ask("versions")
        self.assertEqual(rc, 64, out)
        self.assertIn("program is not root's alone", out)
        self.assertNotIn("-ran", out)

    def test_floor_that_cannot_be_read_refuses(self):
        for text in ("", "ten\n", "-1\n", "1.5\n"):
            with self.subTest(text=text):
                self.put("floor-gb", text)
                rc, out = self.ask("versions")
                self.assertEqual(rc, 64, out)
                self.assertNotIn("-ran", out)
        self.put("floor-gb", "0\n")
        (self.root / "floor-gb").unlink()
        self.assertEqual(self.ask("versions")[0], 64)

    def test_free_space_that_cannot_be_read_refuses(self):
        text = self.run_copy.read_text().replace(f"SPACE={self.top}", "SPACE=/nonesuch/x")
        self.run_copy.write_text(text)
        rc, out = self.ask("versions")
        self.assertEqual(rc, 64, out)
        self.assertIn("could not be read", out)


class Lib(unittest.TestCase):
    def test_h1_remote_login_is_on_or_off_exactly_or_nothing(self):
        for text, want in (
            ("Remote Login: On\n", "On\n"),
            ("Remote Login: Off\n", "Off\n"),
            ("Remote Login: Off", "Off\n"),
        ):
            with self.subTest(text=text):
                self.assertEqual(lib("remote_login_state", text), (0, want))
        fda = "You need administrator access to run this tool... exiting!\n"
        for text in (
            "",
            fda,
            "Remote Login: on\n",
            "Remote Login: On\nRemote Login: Off\n",
            " Remote Login: On\n",
            "Remote Login: Onn\n",
            "Turning Remote Login on or off requires Full Disk Access privileges.\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(lib("remote_login_state", text), (1, ""))

    def test_n3_the_password_ends_even_with_sigpipe_ignored(self):
        """Apple's tr -d checks for a write error only after its input ends
        (text_cmds tr/tr.c, the -d loop and its ferror(stdout) after it), so
        with SIGPIPE ignored, as a CI step may run, `tr ... </dev/urandom |
        head` never ends (review N-3). The stand-in tr is that loop: it reads
        on and drops what it cannot write until its input ends."""
        stand_in = (
            "#!/usr/bin/env python3\nimport os, sys\n"
            "keep = set(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')\n"
            "while True:\n    b = sys.stdin.buffer.read1(4096)\n    if not b:\n        break\n"
            "    try:\n        os.write(1, bytes(c for c in b if c in keep))\n    except OSError:\n        pass\n"
        )
        with tempfile.TemporaryDirectory() as d:
            Path(d, "tr").write_text(stand_in)
            Path(d, "tr").chmod(0o755)
            for path in (f"{d}:/usr/bin:/bin", "/usr/bin:/bin"):
                with self.subTest(tr="stand-in" if d in path else "this host's"):
                    p = subprocess.run(
                        ["/bin/sh", "-c", f'. {LIB}; pw=$(random_password) && printf %s "$pw" | wc -c'],
                        capture_output=True,
                        text=True,
                        timeout=20,
                        env={"PATH": path, "LC_ALL": "C"},
                        preexec_fn=lambda: signal.signal(signal.SIGPIPE, signal.SIG_IGN),
                    )
                    self.assertEqual((p.returncode, p.stdout.strip()), (0, "40"), p.stderr)
            out = lib("random_password; random_password")[1].split()
            self.assertEqual(len(out), 2)
            self.assertNotEqual(out[0], out[1])
            self.assertTrue(all(re.fullmatch(r"[A-Za-z0-9]{40}", x) for x in out))
        body = (HERE / "block-body.sh").read_text()
        self.assertNotIn("/dev/urandom |", body)
        self.assertIn("pw=$(random_password) || stop", body)

    def test_p1_every_attribute_reads_the_same_in_both_of_dscls_forms(self):
        """dscl prints a value with white space on the next line, indented
        (CI run 49081454986: RealName came back as " derm runner (rig)"). One
        reader takes both forms, for every attribute the block reads."""
        stand_in = '#!/bin/sh\nprintf "%b" "$FAKE_DSCL_OUT"\nexit "${FAKE_DSCL_RC:-0}"\n'
        with tempfile.TemporaryDirectory() as d:
            Path(d, "dscl").write_text(stand_in)
            Path(d, "dscl").chmod(0o755)
            fake = f"{d}:/usr/bin:/bin"
            for key, value in (
                ("RealName", "derm runner (rig)"),
                ("UserShell", "/bin/sh"),
                ("NFSHomeDirectory", "/Users/derm-runner"),
                ("PrimaryGroupID", "510"),
                ("GroupMembership", "derm-runner"),
                ("NestedGroups", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"),
            ):
                for form in (f"{key}: {value}\\n", f"{key}:\\n {value}\\n", f"{key}:\\n  {value}\\n"):
                    with self.subTest(key=key, form=form):
                        got = lib(f"dscl_read /X {key}", path=fake, FAKE_DSCL_OUT=form)
                        self.assertEqual(got, (0, f"{value}\n"))
                for none in ("", f"No such key: {key}\\n", f"{key}:\\n"):
                    with self.subTest(key=key, none=none):
                        self.assertEqual(lib(f"dscl_read /X {key}", path=fake, FAKE_DSCL_OUT=none), (0, ""))
            # Several names on one line stay as dscl gives them.
            got = lib("dscl_read /X GroupMembership", path=fake, FAKE_DSCL_OUT="GroupMembership: a b\\n")
            self.assertEqual(got, (0, "a b\n"))
        # No dscl read is parsed anywhere but in the reader.
        for f in (HERE / "block-body.sh", HERE / "steps/undo", LIB, HERE.parent / "ci/mac-runner.sh"):
            text = f.read_text()
            if f == LIB:
                head, rest = text.split("dscl_read() {", 1)
                text = head + rest.split("\n}\n", 1)[1]
            for line in text.splitlines():
                after = line.split("dscl . -read", 1)[-1]
                if "dscl . -read" in line and re.search(r"(?<!\|)\|(?!\|)", after) and "said=$(" not in line:
                    self.fail(f"{f.name}: {line.strip()}")

    def test_h3_nested_groups_by_their_value_not_dscls_exit(self):
        """dscl's answer for a missing attribute on macOS 26 is NF in source;
        CI run 49077245930 shows a read that exits 0 after the attribute was
        deleted. So only a value counts (review H-3)."""
        stand_in = '#!/bin/sh\nprintf "%b" "$FAKE_DSCL_OUT"\nexit "${FAKE_DSCL_RC:-0}"\n'
        with tempfile.TemporaryDirectory() as d:
            Path(d, "dscl").write_text(stand_in)
            Path(d, "dscl").chmod(0o755)
            fake = f"{d}:/usr/bin:/bin"
            guid = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"
            for out, rc, want in (
                ("", "0", ""),
                ("No such key: NestedGroups\\n", "0", ""),
                ("NestedGroups:\\n", "0", ""),
                ("NestedGroups: \\n", "0", ""),
                ("eDSRecordNotFound\\n", "56", ""),
                (f"NestedGroups: {guid}\\n", "0", f"{guid}\n"),
                (f"NestedGroups:\\n {guid}\\n", "0", f"{guid}\n"),
                (f"NestedGroups: {guid} {guid[:-1]}1\\n", "0", f"{guid} {guid[:-1]}1\n"),
            ):
                with self.subTest(out=out, rc=rc):
                    self.assertEqual(lib("nested_groups", path=fake, FAKE_DSCL_OUT=out, FAKE_DSCL_RC=rc), (0, want))

    def test_h2_root_only_needs_every_folder_up_to_root_to_be_roots_alone(self):
        # Changed with review C-3: a tree of its own under the temp folder's
        # real path, with the stand-in ls answering for every part, so no
        # host folder (/usr/share on ubuntu-24.04, /var on macOS) decides.
        with tempfile.TemporaryDirectory() as t:
            d = os.path.realpath(t)
            Path(d, "bin").mkdir()
            Path(d, "bin/ls").write_text(FAKE_LS)
            Path(d, "bin/ls").chmod(0o755)
            Path(d, "usr/lib").mkdir(parents=True)
            Path(d, "usr/lib/env").write_text("")
            fake = f"{d}/bin:/usr/bin:/bin"
            self.assertEqual(lib(f"root_only {d}/usr/lib/env", path=fake), (0, ""))
            # A part that is not there yet: its folder decides.
            self.assertEqual(lib(f"root_only {d}/usr/lib/not-here/x", path=fake), (0, ""))
            # Another user's folder.
            self.assertEqual(lib(f"root_only {d}/usr/lib/env", path=fake, FAKE_OTHER=f"{d}/usr"), (1, f"{d}/usr\n"))
            # Root's, but others may write (as /tmp).
            self.assertEqual(
                lib(f"root_only {d}/usr/lib/x", path=fake, FAKE_WRITE=f"{d}/usr/lib"), (1, f"{d}/usr/lib\n")
            )

    def test_r1_root_only_refuses_any_link_on_the_way_up(self):
        with tempfile.TemporaryDirectory() as t:
            # Changed with review C-3: the real path (on macOS the temp folder
            # is under /var, itself a link).
            d = os.path.realpath(t)
            Path(d, "bin").mkdir()
            Path(d, "bin/ls").write_text(FAKE_LS)
            Path(d, "bin/ls").chmod(0o755)
            Path(d, "real").mkdir()
            Path(d, "link").symlink_to(Path(d, "real"))
            fake = f"{d}/bin:/usr/bin:/bin"
            self.assertEqual(lib(f"root_only {d}/real/x", path=fake), (0, ""))
            self.assertEqual(lib(f"root_only {d}/link/x", path=fake), (1, f"{d}/link\n"))
            Path(d, "real/file").write_text("")
            Path(d, "real/flink").symlink_to(Path(d, "real/file"))
            self.assertEqual(lib(f"root_only {d}/real/flink", path=fake), (1, f"{d}/real/flink\n"))

    def test_h2_each_root_step_is_pinned_by_its_sha256_with_no_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            prog = Path(d, "undo")
            prog.write_text("#!/bin/sh\necho undo\n")
            other = Path(d, "versions")
            other.write_text("#!/bin/sh\n")
            Path(d, "list").write_text(f"# a comment\nversions runner {other}\nundo root {prog}\nbad root\n")
            import hashlib

            want = hashlib.sha256(prog.read_bytes()).hexdigest()
            self.assertEqual(
                lib(f"sudo_rules {d}/list"), (0, f'derm-runner ALL=(root) NOPASSWD: sha256:{want} {prog} ""\n')
            )
            Path(d, "list").write_text(f"undo root {d}/gone\n")
            self.assertNotEqual(lib(f"sudo_rules {d}/list")[0], 0)

    # Review round 8 (CI run 49082461611): sshd -T for derm-runner printed no
    # forcecommand line, and sshd -T always prints one when it dumps at all
    # (OpenSSH 10.2p1 servconf.c dump_cfg_string, "none" when unset; Apple's
    # OpenSSH-354.120.2 the same). So the read-back now says what sshd said.
    FAKE_SSHD = '#!/bin/sh\necho "$*" >>"$SSHD_ARGS"\nprintf "%b" "$SSHD_ERR" >&2\nprintf "%b" "$SSHD_DUMP"\nexit "${SSHD_RC:-0}"\n'
    DUMP = (
        "port 22\\nallowusers derm-runner@100.64.0.1\\nforcecommand /x/mac-run\\nauthorizedkeysfile /x/keys\\n"
        "authenticationmethods publickey\\npasswordauthentication no\\nkbdinteractiveauthentication no\\n"
        "disableforwarding yes\\npermittty no\\npermituserrc no\\npermittunnel no\\n"
    )

    def sshd(self, dump=None, err="", rc="0"):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        Path(d.name, "sshd").write_text(self.FAKE_SSHD)
        Path(d.name, "sshd").chmod(0o755)
        args = Path(d.name, "args")
        rcode, out = lib(
            'sshd_readback derm-runner 100.64.0.1 /x/mac-run /x/keys "derm-runner@100.64.0.1"',
            path=f"{d.name}:/usr/bin:/bin",
            SSHD_ARGS=str(args),
            SSHD_DUMP=self.DUMP if dump is None else dump,
            SSHD_ERR=err,
            SSHD_RC=rc,
        )
        return rcode, out, args.read_text() if args.exists() else ""

    def test_r8_the_read_back_asks_sshd_for_the_rigs_address_and_for_a_wrong_one(self):
        """The spec names the user and RIG_ADDR as addr and as host: with
        UseDNS no (the default, sshd_config.5 UseDNS) sshd takes the address
        as the host name (auth.c:663-668). A wrong address (192.0.2.1, RFC
        5737) is asked too: the forced command holds, and AllowUsers names no
        entry it could match."""
        rc, out, args = self.sshd()
        self.assertEqual(rc, 0, out)
        self.assertEqual(
            args.splitlines(),
            [
                "-T -C user=derm-runner,host=100.64.0.1,addr=100.64.0.1",
                "-T -C user=derm-runner,host=192.0.2.1,addr=192.0.2.1",
            ],
        )
        self.assertIn("forcecommand /x/mac-run\n", out)
        self.assertIn("allowusers derm-runner@100.64.0.1\n", out)
        self.assertIn("from 192.0.2.1: AllowUsers refuses derm-runner", out)

    def test_r8_no_configuration_from_sshd_says_what_sshd_said(self):
        rc, out, _ = self.sshd(dump="", err="a warning from sshd\\n")
        self.assertEqual(rc, 1)
        self.assertIn("sshd -T -C user=derm-runner,host=100.64.0.1,addr=100.64.0.1: exit 0, 0 lines", out)
        self.assertIn("  sshd said: a warning from sshd\n", out)
        self.assertIn("  sshd -T alone: exit 0, 0 lines", out)
        rc, out, _ = self.sshd(rc="255", err="fatal here\\n")
        self.assertEqual(rc, 1)
        self.assertIn(": exit 255, ", out)
        self.assertIn("  sshd said: fatal here\n", out)

    def test_r9_sshds_keywords_in_either_case(self):
        """OpenSSH 10.2p1 prints sshd -T keywords in lower case (servconf.c
        keywords[], Apple's OpenSSH-354.120.2 the same); 10.5 prints them in
        mixed case ("Port 22", "ForceCommand none": upstream f6acdce6 and the
        SSHCONF_KW table, servconf.c of V_10_5_P1). sshd reads keywords in any
        case, so the read-back takes either; the values stay exact."""
        mixed = self.DUMP
        for low, cam in (
            ("port", "Port"),
            ("allowusers", "AllowUsers"),
            ("forcecommand", "ForceCommand"),
            ("authorizedkeysfile", "AuthorizedKeysFile"),
            ("authenticationmethods", "AuthenticationMethods"),
            ("passwordauthentication", "PasswordAuthentication"),
            ("kbdinteractiveauthentication", "KbdInteractiveAuthentication"),
            ("disableforwarding", "DisableForwarding"),
            ("permittty", "PermitTTY"),
            ("permituserrc", "PermitUserRC"),
            ("permittunnel", "PermitTunnel"),
        ):
            mixed = mixed.replace(f"{low} ", f"{cam} ")
        self.assertNotIn("forcecommand", mixed)
        rc, out, _ = self.sshd(dump=mixed)
        self.assertEqual(rc, 0, out)
        self.assertIn("forcecommand /x/mac-run\n", out)
        self.assertIn("from 192.0.2.1: AllowUsers refuses derm-runner", out)
        rc, out, _ = self.sshd(dump=mixed.replace("PermitTTY no", "PermitTTY yes"))
        self.assertEqual(rc, 1, out)
        rc, out, _ = self.sshd(dump=mixed.replace("ForceCommand /x/mac-run", "ForceCommand /x/mac-run-not"))
        self.assertEqual(rc, 1, out)

    def test_r9_no_configuration_prints_sshds_lines_and_their_keywords(self):
        """Review R9-1: sshd -T holds no secret, so on a failure its first 20
        lines go out as printed, and the first word of every line, sorted."""
        dump = "".join(f"Odd{i:03d} v{i}\\n" for i in range(30))
        rc, out, _ = self.sshd(dump=dump)
        self.assertEqual(rc, 1, out)
        lines = out.splitlines()
        start = lines.index("sshd -T's first 20 lines, as printed:")
        self.assertEqual(lines[start + 1 : start + 21], [f"Odd{i:03d} v{i}" for i in range(20)])
        self.assertNotIn("Odd020 v20", out)
        self.assertIn("sshd -T's keywords: " + " ".join(f"Odd{i:03d}" for i in range(30)) + "\n", out)

    def test_r8_each_value_and_allowusers_must_be_exact(self):
        for old, new in (
            ("forcecommand /x/mac-run", "forcecommand none"),
            ("permittty no", "permittty yes"),
            (
                "allowusers derm-runner@100.64.0.1",
                "allowusers derm-runner@100.64.0.1\\nallowusers derm-runner@192.0.2.1",
            ),
            ("allowusers derm-runner@100.64.0.1", "allowusers derm-runner@*"),
            ("allowusers derm-runner@100.64.0.1", "allowusers derm-runner"),
        ):
            with self.subTest(new=new):
                rc, out, _ = self.sshd(dump=self.DUMP.replace(old, new))
                self.assertEqual(rc, 1, out)
                self.assertIn("STOP: ", out)

    def test_r8_a_wildcard_allowusers_entry_is_not_judged_refusing(self):
        # Even when the list is what was asked for, an entry that is not a
        # literal address is not one this check can call refusing.
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        Path(d.name, "sshd").write_text(self.FAKE_SSHD)
        Path(d.name, "sshd").chmod(0o755)
        rc, out = lib(
            'sshd_readback derm-runner 100.64.0.1 /x/mac-run /x/keys "derm-runner@100.64.*"',
            path=f"{d.name}:/usr/bin:/bin",
            SSHD_ARGS=str(Path(d.name, "args")),
            SSHD_DUMP=self.DUMP.replace("derm-runner@100.64.0.1", "derm-runner@100.64.*"),
        )
        self.assertEqual(rc, 1, out)
        self.assertIn("is not one address", out)

    def test_r8_the_include_and_match_lines_of_sshds_files(self):
        """Tony's layout (12 Dec): sshd_config's line 18 is the Include, the
        folder holds Apple's 100-macos.conf, and there is no Match but the
        drop-in's. Apple's sshd_config has a commented Match (OpenSSH-354.120.2
        openssh/sshd_config:114), which is not one."""
        with tempfile.TemporaryDirectory() as d:
            ssh = Path(d)
            (ssh / "sshd_config.d").mkdir()
            main = ["# line"] * 17 + [
                "Include /etc/ssh/sshd_config.d/*",
                "#PasswordAuthentication yes",
                "#Match User anoncvs",
            ]
            (ssh / "sshd_config").write_text("\n".join(main) + "\n")
            (ssh / "sshd_config.d/100-macos.conf").write_text(
                "UsePAM yes\nAcceptEnv LANG LC_*\nInclude /etc/ssh/crypto.conf\n"
            )
            (ssh / "sshd_config.d/200-derm-runner.conf").write_text(
                "# x\nAllowUsers derm-runner@100.64.0.1\nMatch User derm-runner\n\tForceCommand /x\n  match=all\n"
            )
            rc, out = lib(f"sshd_layout {d}")
        self.assertEqual(rc, 0)
        self.assertEqual(
            out.splitlines(),
            [
                f"{d}/sshd_config:18: Include /etc/ssh/sshd_config.d/*",
                f"{d}/sshd_config.d/100-macos.conf:3: Include /etc/ssh/crypto.conf",
                f"{d}/sshd_config.d/200-derm-runner.conf:3: Match User derm-runner",
                f"{d}/sshd_config.d/200-derm-runner.conf:5: match=all",
            ],
        )

    def test_p5_the_host_keys_by_name_alone(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ("ssh_host_ed25519_key", "ssh_host_ed25519_key.pub", "ssh_host_rsa_key", "sshd_config"):
                Path(d, n).write_text("SECRET-CONTENT\n")
            rc, out = lib(f"host_key_names {d}")
        self.assertEqual(rc, 0)
        self.assertEqual(
            out.splitlines(),
            [f"{d}/ssh_host_ed25519_key", f"{d}/ssh_host_ed25519_key.pub", f"{d}/ssh_host_rsa_key"],
        )
        self.assertNotIn("SECRET", out)
        inv = LIB.read_text().split("inventory() {")[1]
        self.assertIn("printf '== ssh host keys\\n'\n\thost_key_names /private/etc/ssh\n", inv)


class DenyFiles(unittest.TestCase):
    """What of cron's and at's deny files an install, which writes them, and its
    undo, which writes them back, may leave otherwise (inventory.sh, deny_files
    and same_lists). Two things, by name, each said in a note, since macOS
    changes them itself and no program can put them back:

    - the flag compressed: how macOS stored the file's bytes, and nothing else.
      Any write drops it (V by run on macOS 26.7.3 and 27.0.1, CI run
      51256675637; xnu bsd/kern/decmpfs.c), and no program may set it
      (chflags(2), UF_COMPRESSED);
    - the attribute com.apple.provenance: a file gets it that a program started
      from an app wrote, or only renamed, and xattr -d does not take it off (V
      by run on a Mac, macOS 27.2.1, SIP on; no source of Apple's was found).

    Everything else counts. In CI the attribute never comes, so these tests hold
    that half by themselves. The flag is on cron.deny until something writes to it:
    so on the machines of the job by-hand (macOS 26.7.3 and 27.0.1, run
    51261296503), whose record then has the note, and no longer on root-macos's.
    Apple's stat, ls and xattr are stand-ins here, from their source
    (file_cmds)."""

    COMPRESSED = "flag compressed\n"
    PROVENANCE = "attribute com.apple.provenance\n"

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))
        self.f = self.d / "at/cron.deny"
        for n in ("at", "bin", "marks"):
            (self.d / n).mkdir()
        for name, text in (("stat", MARKED_STAT), ("ls", MARKED_LS), ("xattr", MARKED_XATTR)):
            p = self.d / "bin" / name
            p.write_text("#!/bin/sh\n" + text.replace("@MARKS@", str(self.d / "marks")) + "exit 9\n")
            p.chmod(0o755)

    def lines(self, marks="", text="Guest\n", mode=0o644):
        """deny_files's lines on a file as described; no text, no file."""
        if self.f.is_dir():
            self.f.rmdir()
        self.f.unlink(missing_ok=True)
        if text is not None:
            self.f.write_text(text)
            self.f.chmod(mode)
        (self.d / "marks/cron.deny").write_bytes(marks.encode())
        return self.read()

    def read(self):
        rc, out = lib(f'deny_files "{self.f}"', path=f"{self.d}/bin:/usr/bin:/bin")
        self.assertEqual(rc, 0, out)
        return out

    def same(self, before, after):
        """Whether same_lists says so, and its lines, the file's path left out."""
        (self.d / "a").write_text(before)
        (self.d / "b").write_text(after)
        rc, out = lib(f'same_lists "{self.d}/a" "{self.d}/b"')
        self.assertIn(rc, (0, 1), out)
        return rc == 0, out.replace(str(self.f), "F").splitlines()

    def note(self, what):
        return f"note: F: {what} (macOS's own, not compared)"

    def test_each_fact_has_a_line(self):
        text = "Guest\nsecret-user\n"
        held = b"0083;secret-value;" + bytes(range(40))
        out = self.lines(self.COMPRESSED + "flag uchg\nbits 64\n" + self.PROVENANCE + self.quarantine(held) + "access 0: group:everyone deny write\n", text)
        sha = hashlib.sha256(text.encode()).hexdigest()
        self.assertEqual(out.replace(str(self.f), "F").splitlines(), [
            f"F -rw-r--r-- root:wheel 18 bytes, flags 66, sha256 {sha}",
            "F access 0: group:everyone deny write",
            "F attribute com.apple.provenance",
            f"F attribute com.apple.quarantine 58 bytes, sha256 {hashlib.sha256(held).hexdigest()}",
            "F flag compressed",
            "F flag uchg",
        ])
        # No line of the file, and nothing an attribute holds.
        self.assertNotRegex(out, "secret|" + held.hex())
        self.assertEqual(self.lines(text="").count("\n"), 1)
        self.assertEqual(self.lines(text=None), f"{self.f} absent\n")

    def quarantine(self, held):
        return f"attribute com.apple.quarantine\nholds {held.hex().upper()} com.apple.quarantine\n"

    def test_an_attribute_counts_by_its_size_and_its_bytes_too(self):
        """Review of the by-hand path, low 1: by name alone, a value that went
        from 57 to 91 bytes was the same."""
        was = self.quarantine(b"q" * 57)
        self.assertEqual(self.same(self.lines(was), self.lines(was)), (True, []))
        for held in (b"q" * 91, b"q" * 56 + b"r", b"", b"q" * 57 + b"\n"):
            for own in ("", self.PROVENANCE):
                with self.subTest(held=held, own=own):
                    same, said = self.same(self.lines(was), self.lines(own + self.quarantine(held)))
                    self.assertFalse(same, said)
                    self.assertEqual([x for x in said if x.startswith("diff ")], [
                        f"diff {way} F attribute com.apple.quarantine {len(v)} bytes, sha256 {hashlib.sha256(v).hexdigest()}"
                        for way, v in (("<", b"q" * 57), (">", held))
                    ])
        # The one that is let off is let off by its name: what it holds is not read.
        a, b = (self.lines(self.PROVENANCE + f"holds {x} com.apple.provenance\n") for x in ("0102", "01020304"))
        self.assertEqual(self.same(a, b), (True, []))
        self.assertIn(" attribute com.apple.provenance\n", self.lines(self.PROVENANCE + "refused xattr\n"))
        for name in ("com.apple.provenance2", "com.apple.provenance ", "x.com.apple.provenance"):
            with self.subTest(name=name):
                a, b = (self.lines(f"attribute {name}\nholds {x} {name}\n") for x in ("01", "02"))
                self.assertFalse(self.same(a, b)[0])
        # Any other that cannot be read is never the same.
        out = self.lines(was + "refused xattr\n")
        self.assertIn(f"{self.f} attribute com.apple.quarantine not read\n", out)
        self.assertEqual(self.same(out, out), (False, ["F attribute com.apple.quarantine not read"] * 2))

    def test_what_macos_itself_changes_is_a_note(self):
        for before, after, notes in (
            ("", "", []),
            (self.COMPRESSED + self.PROVENANCE, self.COMPRESSED + self.PROVENANCE, []),
            # Each alone, either way; then both, as the Mac's own run had them.
            (self.COMPRESSED, "", ["flag compressed went"]),
            ("", self.COMPRESSED, ["flag compressed came"]),
            ("", self.PROVENANCE, ["attribute com.apple.provenance came"]),
            (self.PROVENANCE, "", ["attribute com.apple.provenance went"]),
            (self.COMPRESSED, self.PROVENANCE, ["flag compressed went", "attribute com.apple.provenance came"]),
            (self.PROVENANCE, self.COMPRESSED, ["attribute com.apple.provenance went", "flag compressed came"]),
            # Beside something that stays as it was.
            (self.COMPRESSED + "flag uchg\naccess 0: user:nobody deny write\nattribute x\n",
             self.PROVENANCE + "flag uchg\naccess 0: user:nobody deny write\nattribute x\n",
             ["flag compressed went", "attribute com.apple.provenance came"]),
        ):
            with self.subTest(before=before, after=after):
                same, said = self.same(self.lines(before), self.lines(after))
                self.assertTrue(same, said)
                self.assertEqual(sorted(said), sorted(map(self.note, notes)))

    def test_with_anything_else_changed_it_is_not_the_same(self):
        others = (
            (dict(marks="flag uchg\n"), "diff > F flag uchg"),
            (dict(marks="flag hidden\n"), "diff > F flag hidden"),
            # A flag stat has no name for (UF_TRACKED, 64).
            (dict(marks="bits 64\n"), "flags 64, "),
            (dict(marks="attribute com.apple.quarantine\n"), "diff > F attribute com.apple.quarantine"),
            (dict(marks="access 0: group:everyone deny write\n"), "diff > F access 0: group:everyone deny write"),
            (dict(marks="owner daemon:wheel\n"), "diff > F -rw-r--r-- daemon:wheel 6 bytes, "),
            (dict(marks="owner root:staff\n"), "diff > F -rw-r--r-- root:staff 6 bytes, "),
            (dict(mode=0o600), "diff > F -rw------- root:wheel 6 bytes, "),
            (dict(text="Guest\nderm-cim15\n"), "diff > F -rw-r--r-- root:wheel 17 bytes, "),
            (dict(text="guest\n"), "diff > F -rw-r--r-- root:wheel 6 bytes, "),
            (dict(text=None), "diff > F absent"),
        )
        for was, now, notes in (
            ("", "", []),
            (self.COMPRESSED, "", ["flag compressed went"]),
            ("", self.PROVENANCE, ["attribute com.apple.provenance came"]),
            (self.COMPRESSED, self.PROVENANCE, ["flag compressed went", "attribute com.apple.provenance came"]),
        ):
            before = self.lines(was)
            for change, words in others:
                with self.subTest(was=was, now=now, change=change):
                    after = self.lines(**{**change, "marks": now + change.get("marks", "")})
                    same, said = self.same(before, after)
                    self.assertFalse(same, said)
                    self.assertIn(words, "\n".join(said))
                    if change.get("text", "") is not None:
                        self.assertEqual(sorted(x for x in said if x.startswith("note: ")), sorted(map(self.note, notes)))
                    # And back again: what went counts as what came does.
                    self.assertFalse(self.same(after, before)[0])

    def test_a_name_that_only_looks_like_one_of_the_two_counts(self):
        names = ["com.apple.provenance2", "com.apple.provenance.x", "com.apple.provenanc", "x.com.apple.provenance", "com.apple.provenance ",
                 " com.apple.provenance", "com.apple.provenance x", "COM.APPLE.PROVENANCE", "com.apple.provenance\x01", "com.apple.provenance\t",
                 "com.apple.\u200bprovenance", "com.apple", "provenance", ""]
        for name in names:
            for beside in ("", self.PROVENANCE):
                with self.subTest(name=name, beside=beside):
                    same, said = self.same(self.lines(), self.lines(f"attribute {name}\n{beside}"))
                    self.assertFalse(same, said)
                    self.assertEqual([x for x in said if x.startswith("note: ")], [self.note("attribute com.apple.provenance came")] if beside else [])
                    self.assertEqual(len([x for x in said if x.startswith("diff > F attribute")]), 1, said)
        # A character that is not printed is still one.
        self.assertFalse(self.same(self.lines("attribute x\x01\n"), self.lines("attribute x\n"))[0])
        for flag in ("compressed2", "uncompressed", "compressed "):
            with self.subTest(flag=flag):
                self.assertEqual(self.same("x\n", f"x\n{self.f} flag {flag}\n"), (False, [f"diff > F flag {flag}"]))

    def test_only_a_deny_file_is_let_off(self):
        for path in ("/private/etc/ssh/sshd_config.d/x.conf", "/private/var/at/acron.deny", "/private/var/at/at.deny.derm-tmp", "/private/var/at"):
            for what in ("flag compressed", "attribute com.apple.provenance"):
                with self.subTest(path=path, what=what):
                    self.assertEqual(self.same("x\n", f"x\n{path} {what}\n"), (False, [f"diff > {path} {what}"]))
        for path in ("/private/var/at/at.deny", "/usr/lib/cron/cron.deny"):
            same, said = self.same("x\n", f"x\n{path} flag compressed\n")
            self.assertEqual((same, said), (True, [f"note: {path}: flag compressed came (macOS's own, not compared)"]))

    def test_what_was_not_read_is_never_the_same(self):
        for marks in ("refused stat\n", "refused ls\n"):
            with self.subTest(marks):
                was, now = self.lines(marks), self.lines(marks)
                self.assertEqual((was, now), (f"{self.f} not read\n",) * 2)
                self.assertEqual(self.same(was, now), (False, ["F not read", "F not read"]))
        was = self.lines()
        self.f.unlink()
        self.f.mkdir()
        self.assertEqual(self.read(), f"{self.f} not read\n")
        self.assertFalse(self.same(was, self.read())[0])
        # A list that is missing is no answer.
        rc, _ = lib(f'same_lists "{self.d}/a" "{self.d}/none"')
        self.assertEqual(rc, 1)

    def test_a_file_that_may_not_be_looked_up_is_not_absent(self):
        """Low 2: refused before and after, it read "absent" twice, the same."""
        self.f.write_text("Guest\n")
        self.f.parent.chmod(0)
        self.addCleanup(self.f.parent.chmod, 0o755)
        out = self.read()
        self.assertEqual(out, f"{self.f} not read\n")
        self.assertEqual(self.same(out, out), (False, ["F not read"] * 2))
        self.f.parent.chmod(0o755)
        self.f.unlink()
        self.assertEqual(self.read(), f"{self.f} absent\n")
        # A link to nothing is there.
        self.f.symlink_to(self.d / "none")
        self.assertNotIn("absent", self.read())

    def test_a_file_that_goes_between_the_reads_is_absent_and_no_error_is_said(self):
        # stat still had it: its words are not five, or shasum finds nothing.
        self.lines(text=None)
        for said in ("derm-cim15", "-rw-r--r-- root:wheel 6 0 -"):
            with self.subTest(said):
                (self.d / "bin/stat").write_text(f"#!/bin/sh\necho '{said}'\n")
                p = subprocess.run(["/bin/sh", "-c", f'. {LIB}; deny_files "{self.f}"'], capture_output=True, text=True, timeout=30,
                                   env={"PATH": f"{self.d}/bin:/usr/bin:/bin", "LC_ALL": "C"})
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0, f"{self.f} absent\n", ""))

    def test_lists_with_nothing_in_them_are_never_the_same(self):
        """Low 3: a list that could not be written is empty, and so is its pair."""
        for a, b in (("", ""), ("\n", "\n"), ("", "x\n"), ("x\n", "")):
            with self.subTest(a=a, b=b):
                self.assertEqual(self.same(a, b), (False, ["diff: a list is empty"]))

    def test_every_other_line_of_a_list_counts(self):
        a = "== users\nroot 0\nann 501\n== pf\nStatus: Disabled\n"
        self.assertEqual(self.same(a, a), (True, []))
        self.assertEqual(self.same(a, a.replace("ann", "bob")), (False, ["diff < ann 501", "diff > bob 501"]))
        self.assertEqual(self.same(a, a + "\n"), (False, ["diff > "]))
        # Two lists that differ and of which diff shows no line, as it does not of bytes.
        self.assertFalse(self.same(a + "\0a\n", a + "\0b\n")[0])

    def test_every_compare_of_the_two_files_has_this_rule(self):
        ci = HERE.parent / "ci"
        for f in ci.rglob("*.sh"):
            self.assertNotRegex(f.read_text(), r"(?m)^\s*(function +)?(deny_files|same_lists)\b *(\(\)|\{)", f"{f.name} has a rule of its own")
        for f in (HERE / "steps/g2a-bridge", ci / "g2b-exit.sh", ci / "root-macos.sh"):
            text = f.read_text()
            self.assertRegex(text, r'(?m)^\. "[^\n]*lib/inventory\.sh"', f.name)
            for name in ("deny_files", "same_lists"):
                self.assertRegex(text, rf"(?m)^[^#\n]*\b{name} ", f.name)
            # Only the CI script that tries the rule out names the two things.
            if f.name != "root-macos.sh":
                self.assertNotRegex(text, r"compressed|provenance", f.name)


class Block(unittest.TestCase):
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBk5u5b7c0bWq0n8m2C8bXo1d0nQd8Bh6x0aVZ3hJ9zE rig"

    def inputs(self, key=None, addr="100.101.102.103", floor="23"):
        """The block with DERM_RUNNER_INPUTS_ONLY=1, which stops after its input
        checks (review N-1): its last line."""
        body = (HERE / "block-body.sh").read_text()
        for name, value in (("RIG_KEY", key or self.KEY), ("RIG_ADDR", addr), ("FLOOR_GB", floor)):
            body, n = re.subn(rf"(?m)^{name}=.*$", f"{name}='{value}'", body)
            self.assertEqual(n, 1, name)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "b.sh").write_text(body)
            p = subprocess.run(
                ["bash", f"{d}/b.sh"],
                capture_output=True,
                text=True,
                env={"PATH": "/usr/bin:/bin", "DERM_RUNNER_INPUTS_ONLY": "1"},
            )
        return (p.stdout + p.stderr).strip().splitlines()[-1]

    def test_rig_addr_only_the_rigs_tailnet_address_is_taken(self):
        """Tony, 12 Dec 21:52: from= is the rig's address alone."""
        for addr in (
            "PASTE-THE-RIG-TAILNET-ADDRESS",
            "",
            "100.64.0.0/10",
            "100.63.255.255",
            "100.128.0.1",
            "10.0.0.5",
            "100.101.102.103,0.0.0.0/0",
            "100.101.102.103 ",
            "*",
            "fd7a:115c:a1e0::/48",
            "::1",
            "100.101.102",
        ):
            with self.subTest(addr=addr):
                self.assertIn("RIG_ADDR", self.inputs(addr=addr))
        for addr in ("100.64.0.1", "100.101.102.103", "100.127.255.254", "fd7a:115c:a1e0:ab12:4843:cd96:6258:b240"):
            with self.subTest(addr=addr):
                # Changed with review N-1: the switch ends the block here.
                self.assertEqual(self.inputs(addr=addr), "derm-runner block: inputs ok; nothing changed")

    def test_the_inputs_are_checked_before_anything_else(self):
        self.assertIn("FLOOR_GB", self.inputs(floor="ten"))
        self.assertIn("RIG_KEY", self.inputs(key="ssh-rsa AAAAB3 x"))
        self.assertEqual(self.inputs(), "derm-runner block: inputs ok; nothing changed")

    def test_n2_an_octet_with_a_leading_zero_is_refused(self):
        for addr in ("100.064.1.1", "100.100.01.1", "100.100.1.010", "0100.100.1.1"):
            with self.subTest(addr=addr):
                self.assertIn("RIG_ADDR", self.inputs(addr=addr))
        self.assertIn("inputs ok", self.inputs(addr="100.100.0.1"))

    def test_n1_the_switch_stops_before_the_root_check(self):
        body = (HERE / "block-body.sh").read_text()
        switch = body.index('[ "${DERM_RUNNER_INPUTS_ONLY:-}" = 1 ]')
        self.assertLess(switch, body.index('[ "$(id -u)" = 0 ] || stop'))
        self.assertLess(body.index("RIG_ADDR is not one tailnet address"), switch)

    def test_m1_the_paste_runs_the_body_with_no_file_of_tonys(self):
        """The paste gives sudo the body as one argument: no temp file, and
        the body arrives byte for byte, in every shell this host has (review
        C-1: bash 3.2 and its sh failed on CI with a heredoc inside $( ))."""
        paste = (HERE / "root-block.sh").read_text()
        head, tail = paste.splitlines()[:2], paste.splitlines()[-3:]
        # Changed with review R-6: cat and sudo by full path.
        self.assertEqual(head, ["derm_runner_block() {", "/bin/cat <<'DERM_RUNNER_BLOCK'"])
        self.assertEqual(tail[:2], ["DERM_RUNNER_BLOCK", "}"])
        self.assertTrue(
            tail[2].startswith('b=$(derm_runner_block) && [ -n "$b" ] && /usr/bin/sudo /bin/bash -c "$b"')
        )
        self.assertNotIn("<<", tail[2])  # no heredoc inside $( )
        self.assertNotIn("mktemp", "\n".join(head + tail))
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d, "sudo")
            stub.write_text(
                '#!/bin/sh\n[ "$1" = /bin/bash ] && [ "$2" = -c ] && [ $# -eq 3 ] || exit 9\n'
                f'printf %s "$3" >{d}/got\n'
            )
            stub.chmod(0o755)
            # The real /usr/bin/sudo is the stand-in's in this copy alone; and
            # aliases for cat and sudo, as an interactive shell may have, must
            # change nothing (review R-6).
            aliases = "shopt -s expand_aliases 2>/dev/null; alias cat='echo ALIASED' sudo='echo ALIASED'\n"
            Path(d, "paste.sh").write_text(aliases + paste.replace(" /usr/bin/sudo ", f" {d}/sudo "))
            ran = []
            for shell, path in shells():
                with self.subTest(shell=shell):
                    ran.append(shell)
                    Path(d, "got").unlink(missing_ok=True)
                    p = subprocess.run(
                        [path, f"{d}/paste.sh"],
                        capture_output=True,
                        text=True,
                        env={"PATH": f"{d}:/usr/bin:/bin"},
                    )
                    self.assertEqual(p.returncode, 0, p.stderr)
                    got = Path(d, "got").read_text()
                    self.assertIn("derm-runner block: done", got)
                    self.assertIn("cat >\"$t/mac-run\" <<'DERM_EOF'\n" + (HERE / "mac-run").read_text(), got)
                    # The whole body, byte for byte: the paste less its first
                    # two lines and its last three, less the newline $( )
                    # drops (R-2).
                    self.assertEqual(got, "".join(paste.splitlines(True)[2:-3]).rstrip("\n"))
            self.assertIn("bash", ran)

    def test_c1_a_paste_cut_anywhere_never_reaches_sudo(self):
        """Tony's shell reads a cut paste up to the cut (Ctrl-D): sudo is
        never run, in every shell this host has."""
        lines = (HERE / "root-block.sh").read_text().splitlines(True)
        n = len(lines)
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d, "sudo")
            stub.write_text(f"#!/bin/sh\ntouch {d}/ran\n")
            stub.chmod(0o755)
            for cut in sorted({1, 2, 3, 40, n // 2, n - 4, n - 3, n - 2, n - 1}):
                Path(d, "cut.sh").write_text("".join(lines[:cut]).replace(" /usr/bin/sudo ", f" {d}/sudo "))
                for shell, path in shells():
                    with self.subTest(cut=cut, of=n, shell=shell):
                        subprocess.run(
                            [path, f"{d}/cut.sh"],
                            capture_output=True,
                            text=True,
                            timeout=30,
                            env={"PATH": f"{d}:/usr/bin:/bin"},
                        )
                        self.assertFalse(Path(d, "ran").exists(), "sudo ran")

    def test_h3_the_block_stops_on_a_nested_group_by_its_value_alone(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertNotIn("NestedGroups >/dev/null 2>&1", body)
        self.assertEqual(body.count('[ -n "$(nested_groups)" ]'), 2)
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        self.assertIn('echo "    after the delete: dscl -read NestedGroups said', ci)

    def test_n3_the_block_says_each_step_before_it_runs(self):
        body = (HERE / "block-body.sh").read_text()
        steps = re.findall(r"(?m)^# (\d+a?)\. ", body)
        self.assertGreaterEqual(len(steps), 9)
        for n in steps:
            self.assertRegex(body, rf'(?ms)^# {n}\. .*?^step "{n}: ', n)
        self.assertIn('step() { echo "derm-runner block: $(date -u +%H:%M:%S) step $*"; }', body)

    def test_n3_ci_bounds_every_command_and_gives_ssh_no_stdin(self):
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        self.assertIn("limit() {", ci)
        self.assertIn("TIMED OUT after", ci)
        key = re.search(r"(?ms)^key\(\) \{.*?; \}$", ci)[0]
        self.assertIn("limit 60 ssh ", key)
        self.assertIn('"$@" </dev/null', key)
        self.assertIn('as_runner() { limit 60 sudo -n -u derm-runner "$@" </dev/null; }', ci)
        for line in ci.splitlines():
            code = line.split(" #")[0].strip()
            if code.startswith(("#", "key()", "echo", "log ", "case ")):
                continue
            if re.search(r"\b(sysadminctl|systemsetup|dseditgroup|sftp|ssh-keygen)\b|\bssh -i\b", code):
                self.assertRegex(code, r"\blimit \d+ ", line)
            if re.search(r"\bsftp -b\b|\bssh -i\b", code):
                self.assertIn("</dev/null", line + ci.split(line, 1)[1].split("\n", 2)[1], line)
        # Changed with review round 7: macOS ps has no sigignore (perl reads it).
        self.assertRegex(ci, r"limit \d+ /bin/bash \"\$S/block.sh\" </dev/null 2>&1 \| tee")
        wf = (HERE.parents[2] / ".github/workflows/ci.yml").read_text()
        self.assertRegex(
            wf,
            r"- run: sudo DERM_ROOT_MACOS_TEST=1 scripts/auto/ci/mac-runner.sh\n\s+if: .*\n\s+timeout-minutes: \d+\n",
        )

    def test_n3_lim_ends_a_command_that_runs_too_long_and_its_children(self):
        t = subprocess.run(
            ["/bin/sh", "-c", f". {LIB}; lim 1 /bin/sh -c 'sleep 30 & sleep 30'; echo rc=$?"],
            capture_output=True,
            text=True,
            timeout=20,
            env={"PATH": "/usr/bin:/bin"},
        )
        self.assertIn("rc=124", t.stdout)
        self.assertIn("TIMED OUT after 1s: /bin/sh -c", t.stderr)
        self.assertEqual(lib("lim 5 /bin/sh -c 'exit 3'; echo rc=$?"), (0, "rc=3\n"))
        body = (HERE / "block-body.sh").read_text()
        for c in (
            "lim 300 sysadminctl -addUser",
            "lim 120 createhomedir",
            "lim 120 systemsetup -f -setremotelogin on",
        ):
            self.assertIn(c, body)
        undo = (HERE / "steps/undo").read_text()
        self.assertRegex(undo, r"lim \d+ sysadminctl -deleteUser")
        self.assertIn("lim 120 systemsetup -f -setremotelogin", undo)

    def test_sweep_what_the_block_makes_the_undo_unmakes(self):
        """Host keys (a Mac whose Remote Login was never on has none, and
        sshd -t refuses), parent folders install -d made, and groups the
        user's creation added: each recorded, and the undo removes it."""
        body = (HERE / "block-body.sh").read_text()
        undo = (HERE / "steps/undo").read_text()
        for made in ("hostkeys.made", "parents.made", "groups.made"):
            self.assertIn(f'"$LIB/{made}"', body)
            self.assertIn(f'"$LIB/{made}"', undo)
        self.assertIn("lim 120 ssh-keygen -A", body)
        self.assertLess(body.index("lim 120 ssh-keygen -A"), body.index("sshd -t ||"))
        self.assertNotIn("-secure", undo)
        self.assertIn("id -Gn \"$R\" | tr ' ' '\\n' | grep -qx admin", body)
        self.assertNotIn("checkmember", body)

    def test_p3_the_limits_fit_the_steps_budget(self):
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        undo = (HERE / "steps/undo").read_text()
        undo_limit = int(re.search(r"lim (\d+) sysadminctl -deleteUser", undo)[1])
        m = re.search(r"for _ in \$\(seq (\d+)\); do \[ -f \"\$RESULT\" \] && break; sleep ([0-9.]+)", ci)
        wait = int(m[1]) * float(m[2])
        self.assertGreaterEqual(wait, undo_limit + 30)
        blocks = [int(x) for x in re.findall(r"limit (\d+) /bin/bash \"\$S/block.sh\"", ci)]
        ssh = len(re.findall(r"\bkey ", ci)) * 60
        wf = (HERE.parents[2] / ".github/workflows/ci.yml").read_text()
        minutes = int(re.search(r"scripts/auto/ci/mac-runner.sh\n\s+if: .*\n\s+timeout-minutes: (\d+)", wf)[1])
        self.assertGreater(minutes * 60, sum(blocks) + wait + ssh)
        self.assertIn("/usr/bin/perl -e 'print $SIG{PIPE} // \"DEFAULT\"'", ci)
        self.assertNotIn("sigignore", ci)

    def test_m2_sshd_lets_in_derm_runner_from_the_rig_alone(self):
        body = (HERE / "block-body.sh").read_text()
        allow = body.index("AllowUsers")
        self.assertLess(allow, body.index("Match User derm-runner"))
        self.assertIn('allow="derm-runner@$RIG_ADDR"', body)
        self.assertIn("printf 'AllowUsers %s\\n' \"$allow\"", body)

    def test_m3_every_read_back_stops_the_block_on_a_mismatch(self):
        # Changed with review round 8: sshd's values are checked in the lib's
        # sshd_readback (its tests: Lib.test_r8_*), and the block stops when
        # that fails; the keys are looked for there, not in the block.
        body = (HERE / "block-body.sh").read_text()
        for want in (
            "stop \"sshd's answer for derm-runner is not the drop-in's",
            'stop "com.apple.access_ssh holds',
            'stop "sudo -l -U derm-runner',
            'stop "derm-runner can write',
            'stop "Remote Login reads',
            'stop "installed $f differs',
        ):
            self.assertIn(want, body)
        self.assertNotIn('echo "WRITABLE', body)
        for k in (
            "forcecommand",
            "authorizedkeysfile",
            "authenticationmethods",
            "passwordauthentication",
            "kbdinteractiveauthentication",
            "disableforwarding",
            "permittty",
            "permituserrc",
            "permittunnel",
        ):
            self.assertIn(f"{k} ", LIB.read_text().split("sshd_readback() {")[1])

    def test_h1_the_block_and_the_undo_hold_remote_logins_state_exactly(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertIn(
            "LOGIN_BEFORE=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state) ||", body
        )
        self.assertIn("systemsetup -f -setremotelogin on", body)
        undo = (HERE / "steps/undo").read_text()
        self.assertIn('want=$(echo "$login_before" | tr A-Z a-z)', undo)
        self.assertIn('said=$(lim 120 systemsetup -f -setremotelogin "$want" 2>&1 </dev/null | sed -n 1p)', undo)
        self.assertNotIn("yes yes", undo)
        self.assertIn('it was $login_before before the block. Turn it $want by hand:', undo)

    def _remote_login_part(self, text, start, end):
        a = text.index(start)
        return text[a:text.index(end, a) + len(end)]

    def _systemsetup_that_refuses(self, d):
        """A systemsetup stand-in that reads $STATE and refuses to set it,
        with the words CI run 49181352743 showed for a caller without Full
        Disk Access (auto_G2a_P1b.md:766-770)."""
        f = Path(d) / "systemsetup"
        f.write_text(
            '#!/bin/sh\ncase "$*" in -getremotelogin) echo "Remote Login: $STATE" ;;\n'
            '*) echo "setremotelogin: Turning Remote Login on or off requires Full Disk Access privileges."; exit 1 ;;\n'
            "esac\n"
        )
        f.chmod(0o755)

    def test_b2_the_undo_says_plainly_when_remote_login_is_not_back_and_names_the_switch(self):
        """Tony's 27.2.1 run (install_tony_27.2.1.txt): step 7's setter did
        not take, and systemsetup(8) says -setremotelogin "Requires Full
        Disk Access privileges"; the undo runs over SSH with none (2.7w).
        When Remote Login is not back as before, the result says so plainly,
        names the switch in System Settings, and keeps systemsetup's words."""
        part = self._remote_login_part((HERE / "steps/undo").read_text(), "case $login_before in", "\nesac")
        with tempfile.TemporaryDirectory() as d:
            self._systemsetup_that_refuses(d)
            for before, state, want in (
                ("Off", "On", "LEFT: Remote Login is still On; it was Off before the block. Turn it off by hand: "
                 "System Settings, General, Sharing, Remote Login off."),
                ("On", "Off", "LEFT: Remote Login is Off; it was On before the block. Turn it on by hand: "
                 "System Settings, General, Sharing, Remote Login on."),
                ("Off", "Maybe", "LEFT: Remote Login reads neither On nor Off; it was Off before the block. "
                 "Turn it off by hand: System Settings, General, Sharing, Remote Login off."),
            ):
                with self.subTest(before=before, state=state):
                    script = (
                        f'. "{LIB}"\nlim() {{ shift; "$@"; }}\nleft=""\nnote() {{ left="$left\nLEFT: $*"; }}\n'
                        f"login_before={before}\n{part}\nprintf '%s\\n' \"$left\""
                    )
                    out = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30,
                                         env={"PATH": f"{d}:/usr/bin:/bin", "LC_ALL": "C", "STATE": state}).stdout
                    self.assertIn(want, out)
                    self.assertIn("systemsetup said: setremotelogin: Turning Remote Login on or off requires Full "
                                  "Disk Access privileges.", out)
            with self.subTest("back as before: no line"):
                script = (f'. "{LIB}"\nlim() {{ shift; "$@"; }}\nleft=""\nnote() {{ left="$left\nLEFT: $*"; }}\n'
                          f"login_before=On\n{part}\nprintf '%s\\n' \"$left\"")
                out = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30,
                                     env={"PATH": f"{d}:/usr/bin:/bin", "LC_ALL": "C", "STATE": "On"}).stdout
                self.assertNotIn("LEFT:", out)

    def _undo_group_part(self, ssh_before, state, members=None):
        """The undo's Remote Login and access group parts, run with
        login_before=Off, a systemsetup that reads $STATE and refuses to set
        it, and a dseditgroup that logs its calls: (log, LEFT lines). With
        members, a dscl stand-in answers GroupMembership with them, as a
        take-out that did not take would leave it."""
        undo = (HERE / "steps/undo").read_text()
        part = self._remote_login_part(undo, "case $login_before in", "\nesac")
        group = self._remote_login_part(undo, "# Who may use Remote Login", "\nfi")
        with tempfile.TemporaryDirectory() as d:
            self._systemsetup_that_refuses(d)
            log = Path(d) / "dseditgroup.log"
            (Path(d) / "dseditgroup").write_text(f'#!/bin/sh\necho "$*" >>"{log}"\n')
            (Path(d) / "dseditgroup").chmod(0o755)
            if members is not None:
                (Path(d) / "dscl").write_text(
                    '#!/bin/sh\ncase "$*" in *com.apple.access_ssh*GroupMembership*) '
                    f'echo "GroupMembership: {members}" ;; *) exit 56 ;; esac\n'
                )
                (Path(d) / "dscl").chmod(0o755)
            script = (
                f'. "{LIB}"\nlim() {{ shift; "$@"; }}\nleft=""\nnote() {{ left="$left\nLEFT: $*"; }}\n'
                f"login_before=Off\nssh_before='{ssh_before}'\n{part}\n{group}\nprintf '%s\\n' \"$left\""
            )
            out = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30,
                                 env={"PATH": f"{d}:/usr/bin:/bin", "LC_ALL": "C", "STATE": state}).stdout
            return (log.read_text() if log.exists() else ""), out

    def test_b2_1_the_undo_keeps_the_access_group_while_remote_login_is_on(self):
        """Review round 36, B2-1: with no com.apple.access_ssh group every
        account may log in over SSH ("All users"), so an undo whose setter
        did not take keeps the group it would delete, takes derm-runner out,
        and says why. It deletes the group only when Remote Login reads Off."""
        for state in ("On", "Maybe"):
            with self.subTest(state=state):
                log, out = self._undo_group_part("absent", state)
                self.assertNotIn("-o delete", log)
                self.assertIn("-o edit -d derm-runner -t user com.apple.access_ssh", log)
                self.assertIn(
                    "LEFT: com.apple.access_ssh kept, without derm-runner: Remote Login reads "
                    + ("On" if state == "On" else "unreadable")
                    + ", and without the group every account could log in over SSH; turn Remote Login off, "
                    "then delete the group in System Settings if you want",
                    out,
                )
        with self.subTest("Off after the setter: the group goes, as before"):
            log, out = self._undo_group_part("absent", "Off")
            self.assertIn("-o delete com.apple.access_ssh", log)
            self.assertNotIn("access_ssh kept", out)
        with self.subTest("a group before: members back, no delete"):
            log, out = self._undo_group_part("tony ", "On")
            self.assertNotIn("-o delete", log)
            self.assertIn("-o edit -a tony -t user com.apple.access_ssh", log)
            self.assertNotIn("access_ssh kept", out)

    def test_b2_2_the_undo_says_when_derm_runner_is_still_in_the_access_group(self):
        """Review round 37, B2-2: dseditgroup's take-out of derm-runner was
        unchecked in both branches, so "kept, without derm-runner" could be
        false. After it, the undo reads GroupMembership by value and notes
        it when derm-runner is still there."""
        still = "LEFT: derm-runner is still in com.apple.access_ssh"
        for ssh_before in ("absent", "tony "):
            with self.subTest(ssh_before=ssh_before, took="no"):
                log, out = self._undo_group_part(ssh_before, "On", members="tony derm-runner")
                self.assertIn("-o edit -d derm-runner -t user com.apple.access_ssh", log)
                self.assertIn(still, out)
                self.assertNotIn("kept, without derm-runner", out)
                if ssh_before == "absent":
                    self.assertIn("LEFT: com.apple.access_ssh kept: Remote Login reads On, and without the group", out)
            for members in ("tony", "", "derm-runner-old tony"):
                with self.subTest(ssh_before=ssh_before, took="yes", members=members):
                    log, out = self._undo_group_part(ssh_before, "On", members=members)
                    self.assertNotIn(still, out)
                    if ssh_before == "absent":
                        self.assertIn("LEFT: com.apple.access_ssh kept, without derm-runner: Remote Login reads On", out)

    def test_b2_step_8s_stop_says_the_setter_did_not_run_when_step_7_read_on(self):
        """Review round 37, nit: step 7 read On, so its setter did not run,
        and step 8 then reads Off; the stop says the setter did not run."""
        body = (HERE / "block-body.sh").read_text()
        s7 = body.index('step "7: Remote Login"')
        seven = body[body.index("now=$(systemsetup -getremotelogin", s7):body.index("# 8. Read back.", s7)]
        eight = self._remote_login_part(body, 'echo "== Remote Login"', 'echo "Remote Login: On; members: $m"')
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "systemsetup"
            f.write_text(
                f'#!/bin/sh\nc="{d}/count"\nn=$(cat "$c" 2>/dev/null || echo 0)\necho $((n + 1)) >"$c"\n'
                'case "$*" in -getremotelogin) [ "$n" = 0 ] && echo "Remote Login: On" || echo "Remote Login: Off" ;;\n'
                f'*) echo set >"{d}/set-ran" ;; esac\n'
            )
            f.chmod(0o755)
            script = (
                f'set -u\n. "{LIB}"\nlim() {{ shift; "$@"; }}\nR=derm-runner\ndscl_read() {{ echo derm-runner; }}\n'
                f'nested_groups() {{ :; }}\nstop() {{ echo "STOPPED: $*"; exit 1; }}\n{seven}\n{eight}\n'
            )
            p = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30,
                               env={"PATH": f"{d}:/usr/bin:/bin", "LC_ALL": "C"})
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertFalse((Path(d) / "set-ran").exists())
            self.assertIn(
                "STOPPED: Remote Login reads Off: turn it on in System Settings, General, Sharing (Only these users: "
                "derm-runner; Allow full disk access for remote users: off), then run this again. Step 7's systemsetup "
                "-setremotelogin on: not run: Remote Login read On",
                p.stdout,
            )

    def test_b2_step_8s_stop_says_why_step_7s_setter_failed(self):
        """Tony's 27.2.1 run threw the setter's words away (block-body.sh
        step 7, >/dev/null 2>&1), so what systemsetup said is not known
        (2.7w). Step 7 keeps its exit status and first line, and step 8's
        stop prints them; when step 7 read On it says the setter did not run."""
        body = (HERE / "block-body.sh").read_text()
        s7 = body.index('step "7: Remote Login"')
        seven = body[body.index("now=$(systemsetup -getremotelogin", s7):body.index("# 8. Read back.", s7)]
        eight = self._remote_login_part(body, 'echo "== Remote Login"', 'echo "Remote Login: On; members: $m"')
        with tempfile.TemporaryDirectory() as d:
            self._systemsetup_that_refuses(d)
            script = (
                f'set -u\n. "{LIB}"\nlim() {{ shift; "$@"; }}\nR=derm-runner\ndscl_read() {{ echo derm-runner; }}\n'
                f'nested_groups() {{ :; }}\nstop() {{ echo "STOPPED: $*"; exit 1; }}\n{seven}\n{eight}\n'
            )
            p = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30,
                               env={"PATH": f"{d}:/usr/bin:/bin", "LC_ALL": "C", "STATE": "Off"})
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn(
                "Allow full disk access for remote users: off), then run this again. Step 7's systemsetup "
                "-setremotelogin on: exit 1: setremotelogin: Turning Remote Login on or off requires Full Disk "
                "Access privileges.",
                p.stdout,
            )
        self.assertIn('setter="not run: Remote Login read On"', body)

    def test_b2_step_8s_stop_says_leave_full_disk_access_for_remote_users_off(self):
        """With "Allow full disk access for remote users" on, every SSH
        session, derm-runner's too, has Full Disk Access (Mac User Guide for
        macOS 26, Remote Login, step 4; 2.7w). The block cannot read that
        switch (macOS 27: apps can no longer read the TCC database), so step
        8's stop names it, beside Only these users."""
        body = (HERE / "block-body.sh").read_text()
        part = self._remote_login_part(body, 'echo "== Remote Login"', 'echo "Remote Login: On; members: $m"')
        with tempfile.TemporaryDirectory() as d:
            self._systemsetup_that_refuses(d)
            script = (
                f'. "{LIB}"\nR=derm-runner\ndscl_read() {{ echo derm-runner; }}\nnested_groups() {{ :; }}\n'
                f'stop() {{ echo "STOPPED: $*"; exit 1; }}\n{part}\n'
            )
            p = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30,
                               env={"PATH": f"{d}:/usr/bin:/bin", "LC_ALL": "C", "STATE": "Off"})
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn(
                "STOPPED: Remote Login reads Off: turn it on in System Settings, General, Sharing (Only these users: "
                "derm-runner; Allow full disk access for remote users: off), then run this again",
                p.stdout,
            )

    def test_h2_the_block_checks_the_folders_before_it_installs_and_pins_sudo_by_digest(self):
        body = (HERE / "block-body.sh").read_text()
        check = body.index('for p in "$LIB" "$ETC" /private/etc/ssh/sshd_config.d /private/etc/sudoers.d; do')
        self.assertLess(check, body.index("install -d"))
        self.assertIn('bad=$(root_only "$p") || stop', body)
        self.assertIn('sudo_rules "$LIB/steps.list"', body)

    def test_macinfo_is_a_listed_read_only_step_as_derm_runner(self):
        self.assertIn("macinfo runner /usr/local/lib/derm-auto/steps/macinfo\n", (HERE / "steps.list").read_text())
        text = (HERE / "steps/macinfo").read_text()
        for c in (
            "csrutil status",
            "ls -lOd /usr/lib/cron /private/var/at",
            "ls -lO /private/var/at/",
            "/private/var/at/cron.deny",
            "/private/var/at/at.deny",
        ):
            self.assertIn(c, text)
        self.assertNotRegex(text, r"sudo|>>?\s*[/$\w]|\brm\b|\bmv\b|\bcp\b|chflags|chmod|tee\b")
        body = (HERE / "block-body.sh").read_text()
        self.assertIn('install -o root -g wheel -m 0755 "$t/macinfo" "$LIB/steps/macinfo"', body)
        self.assertIn("emit macinfo steps/macinfo", (HERE / "make-block.sh").read_text())
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(
                ["/bin/sh", str(HERE / "steps/macinfo")],
                cwd=d,
                capture_output=True,
                text=True,
                env={"PATH": "/usr/bin:/bin"},
                stdin=subprocess.DEVNULL,
                timeout=30,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("csrutil status:", p.stdout)
            self.assertEqual(os.listdir(d), [], "macinfo wrote a file")

    def test_low_the_id_is_501_or_above(self):
        self.assertIn("for n in $(seq 510 599); do", (HERE / "block-body.sh").read_text())

    def test_the_key_line_names_the_rigs_address_alone(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertIn('from="$RIG_ADDR"\n', body)
        self.assertNotIn("100.64.0.0/10,fd7a", body)

    def test_the_block_ends_with_the_command_tony_reads_the_undo_with(self):
        # Changed with review R-3: these are now main's last lines, and the
        # body's last line calls main.
        body = (HERE / "block-body.sh").read_text().rstrip().splitlines()
        self.assertEqual(body[-2:], ["}", 'main "$@"'])
        self.assertEqual(
            body[-4:-2],
            [
                'echo "After the runner\'s undo step, read its result with: cat /private/var/db/derm-runner-undo.txt"',
                'echo "derm-runner block: done"',
            ],
        )

    def test_r4_the_closing_text_says_who_can_ssh_in(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertIn(
            "echo \"While the runner exists, no account but derm-runner, from the rig's address $RIG_ADDR, can log in to "
            'this Mac over SSH."',
            body,
        )

    def test_r3_a_paste_cut_anywhere_runs_nothing(self):
        """Ctrl-D after a cut-off paste hands bash the text up to the cut: it
        must not run any of it (review R-3)."""
        paste = (HERE / "root-block.sh").read_text().splitlines(True)
        body = "".join(paste[2:-3])
        body = re.sub(r"(?m)^RIG_KEY=.*$", f"RIG_KEY='{self.KEY}'", body)
        body = re.sub(r"(?m)^RIG_ADDR=.*$", "RIG_ADDR='100.101.102.103'", body)
        env = {"PATH": "/usr/bin:/bin", "DERM_RUNNER_INPUTS_ONLY": "1"}
        whole = subprocess.run(["bash", "-c", body], capture_output=True, text=True, env=env)
        self.assertIn("inputs ok", whole.stdout, whole.stderr)
        lines = body.splitlines(True)
        n = len(lines)
        cuts = sorted({3, 8, 30, 60, n // 4, n // 2, 3 * n // 4, n - 3, n - 2, n - 1})
        for cut in cuts:
            with self.subTest(cut=cut, of=n):
                part = "".join(lines[:cut])
                p = subprocess.run(["bash", "-c", part], capture_output=True, text=True, env=env, timeout=30)
                self.assertNotIn("derm-runner block:", p.stdout + p.stderr)
                self.assertNotIn("STOPPED", p.stdout + p.stderr)

    def test_fda_the_stop_says_where_to_grant_it(self):
        self.assertIn("System Settings, Privacy & Security, Full Disk Access", (HERE / "block-body.sh").read_text())

    def test_derm_runner_is_hidden(self):
        self.assertIn('dscl . -create "/Users/$R" IsHidden 1', (HERE / "block-body.sh").read_text())

    def test_the_paste_block_is_made_from_the_files(self):
        with tempfile.TemporaryDirectory() as d:
            for p in (
                "make-block.sh",
                "block-body.sh",
                "mac-run",
                "steps.list",
                "steps/versions",
                "steps/undo",
                "steps/macinfo",
                # Changed with the g2a-bridge step (G2a line 6): its two
                # programs and root's pin are in the block too.
                "steps/g2a-bridge",
                "steps/g2a-bridge-result",
                "g2a-bridge.pin",
                "lib/inventory.sh",
            ):
                (Path(d) / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(HERE / p, Path(d) / p)
            subprocess.run(["bash", f"{d}/make-block.sh"], check=True)
            self.assertEqual(
                (Path(d) / "root-block.sh").read_text(),
                (HERE / "root-block.sh").read_text(),
                "root-block.sh is stale: run scripts/auto/mac/make-block.sh",
            )

    def test_the_sudoers_rule_names_each_root_program_with_no_argument_and_no_wildcard(self):
        # Changed with review H-2: each program is pinned by its digest too.
        body = (HERE / "block-body.sh").read_text()
        with tempfile.TemporaryDirectory() as d:
            lines = []
            for x in (HERE / "steps.list").read_text().splitlines():
                if x and x[0] != "#":
                    name, who, prog = x.split()
                    local = Path(d, name)
                    shutil.copy(HERE / "steps" / name, local)
                    lines.append(f"{name} {who} {local}")
            Path(d, "list").write_text("\n".join(lines) + "\n")
            rc, rules = lib(f"sudo_rules {d}/list")
            self.assertEqual(rc, 0)
            roots = [x.split()[2] for x in lines if x.split()[1] == "root"]
            self.assertEqual(len(rules.splitlines()), len(roots))
            for line, p in zip(rules.splitlines(), roots, strict=True):
                self.assertRegex(
                    line, rf'^derm-runner ALL=\(root\) NOPASSWD: sha256:[0-9a-f]{{64}} {re.escape(p)} ""$'
                )
        self.assertNotRegex(rules.replace(" ALL=(root) ", " "), r"[*?\[\]]|ALL|SETENV|/bin/(ba|z)?sh")
        self.assertIn("Defaults:$R env_reset, !setenv, secure_path=", body)

    def test_the_block_never_prints_the_password_and_never_removes_by_a_bare_variable(self):
        body = (HERE / "block-body.sh").read_text()
        uses = [x.strip() for x in body.splitlines() if "$pw" in x]
        self.assertEqual(
            uses[0],
            # Changed with review N-3: sysadminctl runs under a time limit.
            'printf \'%s\\n\' "$pw" | lim 300 sysadminctl -addUser "$R" -fullName "$MARK" -UID "$id" -GID "$gid" '
            "-shell /bin/sh \\",
        )
        self.assertEqual(len(uses), 1, uses)
        for f in ("block-body.sh", "steps/undo", "mac-run"):
            for line in (HERE / f).read_text().splitlines():
                self.assertNotRegex(line, r"rm -[a-z]*r[a-z]* +\"?\$(?!\{[A-Za-z_]+:\?\})", f"{f}: {line}")

    def test_the_key_line_is_forced_and_restricted(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertIn('printf \'restrict,from="%s",command="%s" %s\\n\' "$from" "$LIB/mac-run" "$RIG_KEY"', body)
        for word in (
            "ForceCommand /usr/local/lib/derm-auto/mac-run",
            "AuthorizedKeysFile /usr/local/etc/derm-auto/runner_keys",
            "DisableForwarding yes",
            "PermitTTY no",
            "PermitUserRC no",
            "AuthenticationMethods publickey",
            "PasswordAuthentication no",
        ):
            self.assertIn("\t" + word + "\n", body)

    def test_r8_the_read_back_asks_sshd_through_sshd_readback_and_prints_the_layout(self):
        body = (HERE / "block-body.sh").read_text()
        back = body.split("# 8. Read back")[1]
        self.assertNotIn("host=rig", body)
        self.assertIn('echo "== sshd\'s Include and Match lines"\nsshd_layout /private/etc/ssh\n', back)
        self.assertIn('sshd_readback "$R" "$RIG_ADDR" "$LIB/mac-run" "$KEYS" "$allow" ||', back)
        self.assertLess(back.index("sshd_layout"), back.index("sshd_readback"))

    def test_p4_a_stop_after_step_2_names_the_undo(self):
        """A stop after step 2 leaves the runner half made (review P-4). The
        block prints the exact undo command, and does not run it: Tony
        decides, as with every other root change here."""
        body = (HERE / "block-body.sh").read_text()
        m = re.search(r"(?ms)^stop\(\) \{\n.*?^\}\n", body)
        self.assertIsNotNone(m)
        self.assertLess(body.index("undo_ready=0\n"), m.start())
        # Changed with review R10-2: the line is there twice; this test is about
        # the one after step 2's records, the last.
        ready = body.rindex('[ -f "$LIB/inventory.before" ] && undo_ready=1\n')
        self.assertLess(body.index('printf \'%s\\n\' "$LOGIN_BEFORE" >"$LIB/remotelogin.before"'), ready)
        self.assertLess(ready, body.index('step "3: the group and the user"'))
        # Changed with review R10-2: a second run sets it before step 2 too,
        # when the first run's records exist, so the count is now 2.
        self.assertEqual(body.count("undo_ready=1"), 2)
        for flag, want in (("0", False), ("1", True)):
            with self.subTest(undo_ready=flag):
                p = subprocess.run(
                    ["bash", "-c", f"LIB=/usr/local/lib/derm-auto undo_ready={flag}\n{m.group(0)}stop because"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p.returncode, 1)
                self.assertIn("derm-runner block: STOPPED: because\n", p.stderr)
                line = (
                    "derm-runner block: to remove what this run made, run: sudo /usr/local/lib/derm-auto/steps/undo\n"
                    "derm-runner block: then, once it is there, read its result with: "
                    "cat /private/var/db/derm-runner-undo.txt\n"
                )
                self.assertEqual(line in p.stderr, want, p.stderr)

    def test_r9_2_a_stop_inside_step_2_names_what_it_left(self):
        """Review R9-2: before the undo is in place, a stop in step 2 names
        what step 2 has made so far, by name, and says nothing else changed."""
        body = (HERE / "block-body.sh").read_text()
        m = re.search(r"(?ms)^stop\(\) \{\n.*?^\}\n", body)
        self.assertLess(body.index("in_step2=0\n"), m.start())
        self.assertLess(body.index('step "2: the files"'), body.index("in_step2=1\n"))
        self.assertLess(body.index("in_step2=1\n"), body.index('made_parents=""\nfor p in'))
        with tempfile.TemporaryDirectory() as d:
            lib_, etc, tmp = Path(d, "lib"), Path(d, "etc"), Path(d, "tmp")
            (lib_ / "steps").mkdir(parents=True)
            (lib_ / "steps/undo").write_text("x")
            etc.mkdir()
            tmp.mkdir()
            (tmp / "mac-run").write_text("x")
            for ready, step2, want in (("0", "1", True), ("1", "1", False), ("0", "0", False)):
                with self.subTest(undo_ready=ready, in_step2=step2):
                    p = subprocess.run(
                        [
                            "bash",
                            "-c",
                            (
                                f"set -u; LIB={lib_} ETC={etc} t={tmp} made_parents='' undo_ready={ready} "
                                f"in_step2={step2}\n{m.group(0)}stop because"
                            ),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(p.returncode, 1)
                    said = "derm-runner block: step 2 stopped before the undo was in place. It left these, by name"
                    self.assertEqual(said in p.stderr, want, p.stderr)
                    if want:
                        for path in (lib_, lib_ / "steps", lib_ / "steps/undo", etc, tmp, tmp / "mac-run"):
                            self.assertIn(f"\n  {path}\n", p.stderr)
                        self.assertIn("This run made no user, sshd rule, sudo rule or Remote Login change.", p.stderr)

    def test_r9_ci_prints_sshds_form_before_the_block(self):
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        first = ci.index('log "the block, first run"')
        for want in (
            "/usr/sbin/sshd -V 2>&1 | sed 's/^/    /'",
            "/usr/sbin/sshd -T 2>/dev/null | head -n 20 | sed 's/^/    /'",
            "/usr/sbin/sshd -T 2>/dev/null | awk '{print $1}' | sort | paste -sd' ' -",
        ):
            self.assertIn(want, ci)
            self.assertLess(ci.index(want), first)

    def test_r10_2_a_second_runs_stop_in_step_2_names_the_undo(self):
        """Review R10-2: on a second run the first run's undo and records are
        there before step 2, so a stop in step 2 names the undo. It is set
        only after step 2a has found root's folders root's alone."""
        body = (HERE / "block-body.sh").read_text()
        line = '[ -f "$LIB/inventory.before" ] && undo_ready=1\n'
        # Changed with review R11-1: the early line also needs the undo and
        # the lib it sources to be root's alone, so it is looked for by its
        # own text; the line after the records is unchanged.
        early = body.index(R11_EARLY)
        self.assertLess(
            body.index(
                'stop "$bad is not root\'s alone (owner, group or other write, or an ACL); nothing installed"'
            ),
            early,
        )
        self.assertLess(early, body.index('step "2: the files"'))
        self.assertGreater(
            body.rindex(line), body.index('printf \'%s\\n\' "$LOGIN_BEFORE" >"$LIB/remotelogin.before"')
        )

    def test_r11_1_a_second_run_offers_the_undo_only_when_it_and_its_lib_are_roots_alone(self):
        """Review R11-1: 2a checks the folders, not steps/ or lib/, so the
        early line also wants root_only of the undo and of the lib it
        sources as root."""
        body = (HERE / "block-body.sh").read_text()
        self.assertEqual(body.count(R11_EARLY), 1)
        with tempfile.TemporaryDirectory() as t:
            d = os.path.realpath(t)
            Path(d, "bin").mkdir()
            Path(d, "bin/ls").write_text(FAKE_LS)
            Path(d, "bin/ls").chmod(0o755)
            for rel in ("auto/steps/undo", "auto/lib/inventory.sh", "auto/inventory.before"):
                Path(d, rel).parent.mkdir(parents=True, exist_ok=True)
                Path(d, rel).write_text("x")
            fake = f"{d}/bin:/usr/bin:/bin"
            run = f'LIB={d}/auto undo_ready=0\n{R11_EARLY}echo "ready=$undo_ready"'
            self.assertEqual(lib(run, path=fake), (0, "ready=1\n"))
            for env in (
                {"FAKE_WRITE": f"{d}/auto/steps"},
                {"FAKE_WRITE": f"{d}/auto/steps/undo"},
                {"FAKE_OTHER": f"{d}/auto/lib"},
                {"FAKE_OTHER": f"{d}/auto/lib/inventory.sh"},
            ):
                with self.subTest(env=env):
                    self.assertEqual(lib(run, path=fake, **env)[1], "ready=0\n")
            Path(d, "auto/inventory.before").unlink()
            self.assertEqual(lib(run, path=fake)[1], "ready=0\n")

    def test_r11_1_a_file_that_differs_after_install_never_offers_the_undo(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertIn(
            'cmp -s "$t/${f%%:*}" "$LIB/${f#*:}" || {\n\t\tundo_ready=0\n'
            '\t\tstop "installed $f differs from the block\'s copy"\n\t}\n',
            body,
        )

    def test_r10_3_undo_x_meets_the_floor(self):
        """Review R10-3: the floor goes back only after undo-x was asked, so
        undo-x is refused by the floor, not let through."""
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        self.assertLess(ci.index("key derm-runner@127.0.0.1 undo-x"), ci.index('cp "$S/floor" "$LIB/floor-gb"'))
        self.assertEqual(ci.count('cp "$S/floor" "$LIB/floor-gb"'), 1)

    def test_r10_1_the_keyword_case_change_is_cited_to_its_commits(self):
        lib_ = LIB.read_text()
        self.assertIn("bebc855", lib_)
        self.assertIn("first in 10.4", lib_)
        self.assertIn("f6acdce6", lib_)
        self.assertNotIn("V_10_5_P1's keyword table", lib_)

    def test_r8_ci_shows_the_layout_and_a_wrong_address_refused_by_a_real_sshd(self):
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        self.assertLess(ci.index("sshd_layout /private/etc/ssh"), ci.index('log "the block, first run"'))
        self.assertIn("limit 60 ifconfig lo0 alias 127.0.0.2 up </dev/null", ci)
        self.assertIn("key -b 127.0.0.2 derm-runner@127.0.0.1 versions", ci)
        self.assertIn('"User derm-runner from 127.0.0.2 not allowed because not listed in AllowUsers"', ci)
        self.assertIn("ifconfig lo0 -alias 127.0.0.2", ci.split("cleanup() {")[1].split("\n}\n")[0])

    def test_rl1a_ci_reads_the_block_turning_remote_login_on_and_turns_nothing_off(self):
        """Tony, 13 Dec 21:36 PST, RL-1 option (a): off, on, off is shown on his
        Mac in the real run, not in CI. On GitHub's runner turning Remote Login
        on or off needs Full Disk Access (CI run 49181352743:
        "setremotelogin: Turning Remote Login on or off requires Full Disk
        Access privileges."), so CI turns nothing off. It keeps the block's own
        read after the block (On), and after the undo the check that Remote
        Login is back as it was before (0c48ac14's). Replaces 1cf61163's RL-1
        test, whose off before the block and off after the undo are gone."""
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        body = (HERE / "block-body.sh").read_text()
        read = "systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state"
        self.assertIn(read, body)
        self.assertIn("remote_login() { limit 60 %s || echo unreadable; }" % read, ci)
        clean = ci.split("cleanup() {")[1].split("\n}\n")[0]
        rest = ci.replace(clean, "")
        self.assertNotIn("setremotelogin off", rest)
        self.assertNotIn('rl "before the block"', ci)
        self.assertNotIn('rl "after the undo"', ci)
        block = ci.index('log "the block, first run"')
        undo = ci.index('log "(e) the undo, through the runner"')
        self.assertLess(block, ci.index('rl "after the block" On'))
        self.assertLess(ci.index('rl "after the block" On'), undo)
        back = '[ "$now" = "$LOGIN_BEFORE" ] && ok "Remote Login is back as before: $now"'
        self.assertLess(undo, ci.index(back))
        # cleanup as before RL-1: it turns Remote Login back off only if the
        # runner had it off.
        self.assertNotIn("setremotelogin on", clean)
        self.assertIn('"Remote Login: Off") limit 120 systemsetup -f -setremotelogin off', clean)

    def test_m27_the_block_takes_macos_26_and_27_only(self):
        """Tony, 13 Dec: his Mac is on macOS 27.2.1 (26B131) and the block
        stopped at "written for macOS 26, this is 27.2.1". It takes 26.x and
        27.x, and every other answer of sw_vers still stops it. The line is
        run as it is, with a stand-in sw_vers."""
        body = (HERE / "block-body.sh").read_text()
        line = next(x for x in body.splitlines() if x.startswith("case $(sw_vers -productVersion) in"))
        self.assertIn(line, (HERE / "root-block.sh").read_text().splitlines())
        with tempfile.TemporaryDirectory() as d:
            sw = Path(d, "sw_vers")
            sw.write_text('#!/bin/sh\nprintf "%s\\n" "$SW_VERSION"\n')
            sw.chmod(0o755)
            script = 'stop() { echo "STOP: $*"; exit 1; }\n' + line + "\necho TAKEN\n"

            def run(v):
                p = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                   env={"PATH": d + ":/usr/bin:/bin", "SW_VERSION": v})
                return p.stdout.strip()
            for v in ("26.0", "26.7.3", "27.0", "27.0.1", "27.2.1"):
                with self.subTest(taken=v):
                    self.assertEqual(run(v), "TAKEN")
            for v in ("25.6", "28.0", "28.1.1", "", "26", "27", "2.6", "126.1", "x27.1", " 27.2.1", "27,1"):
                with self.subTest(stopped=v):
                    out = run(v)
                    self.assertTrue(out.startswith("STOP: written for macOS 26 and 27, this is"), out)
                    self.assertNotIn("TAKEN", out)


# The block's read-only check (Tony, 13 Dec 22:54 PST): MODE='check'.
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBk5u5b7c0bWq0n8m2C8bXo1d0nQd8Bh6x0aVZ3hJ9zE rig"
# Every command that writes, as the block calls it: each is a stand-in that
# logs in the run test, and none may come before the check's exit.
WRITERS = ("sysadminctl", "dseditgroup", "launchctl", "mkdir", "install", "cp", "mv", "rm", "chmod", "chown", "tee",
           "mktemp", "ln", "touch", "createhomedir", "rmdir", "chflags", "defaults", "pwpolicy", "dd", "chgrp", "xattr")
# Review round 31, RC-1: the reviewer's six writes, each put as the first line
# of host_key_names, a function the check calls. The old tests caught only
# the last one. Each must now fail both no-write tests.
SIX_WRITES = (
    '/bin/mkdir -p "$HOME/r31-made"',
    "dscl . create /Users/r31x",
    'chgrp staff "$HOME"',
    'xattr -w r31 x "$HOME"',
    """/usr/bin/perl -e 'open(F, ">", "$ENV{HOME}/r31-perl") or die; print F "x"; close F'""",
    ': >"$HOME/r31-file"',
)
STANDINS = {
    "id": 'case "$1" in -u) echo 0 ;; -Gn) echo staff admin ;; *) echo "uid=0(root) gid=0(wheel)" ;; esac',
    "uname": 'case "$1" in -s) echo Darwin ;; -r) echo 27.2.0 ;; -m) echo arm64 ;; *) echo Darwin ;; esac',
    "sw_vers": 'case "$1" in -productVersion) echo "${SW_VERSION-27.2.1}" ;; -buildVersion) echo 26B131 ;; '
               '*) printf "ProductName:\\tmacOS\\n" ;; esac',
    "ssh-keygen": 'case "$*" in "-l -f -") read -r k; case $k in ssh-ed25519\\ *) echo "256 SHA256:Zm9vYmFy rig (ED25519)" ;; '
                  '*) exit 255 ;; esac ;; *) echo "ssh-keygen $*" >>"$WLOG" ;; esac',
    "dscl": 'case "$*" in *" -create"* | *" -append"* | *" -delete"* | *" -merge"* | *" -passwd"*) echo "dscl $*" >>"$WLOG" ;;\n'
            '". -list /Users UniqueID") n=$(cat "$CNT" 2>/dev/null || echo 0); echo $((n + 1)) >"$CNT"; '
            'printf "root 0\\ntony 501\\n"; [ -n "${CHANGE:-}" ] && [ "$n" -gt 0 ] && echo "new 502" ;;\n'
            '". -list /Groups PrimaryGroupID") printf "wheel 0\\nstaff 20\\n" ;;\n'
            '". -read /Groups/com.apple.access_ssh") echo "GroupMembership: tony" ;;\n'
            '". -read /Groups/com.apple.access_ssh GroupMembership") echo "GroupMembership: tony" ;;\n'
            '". -read /Groups/com.apple.access_ssh NestedGroups") [ -n "${NESTED:-}" ] && echo "NestedGroups: $NESTED" ;;\n'
            '". -read /Users/derm-runner"*) exit 56 ;;\n". -read "* | ". -list "*) exit 0 ;;\n'
            '*) echo "dscl $*" >>"$WLOG" ;; esac',
    "systemsetup": 'case "$*" in -getremotelogin) echo "${RL-Remote Login: Off}" ;; *) echo "systemsetup $*" >>"$WLOG" ;; esac',
    "sharing": 'printf "name:\\t\\tPublic\\n"',
    "stat": 'echo "drwxr-xr-x root:wheel"',
    "df": 'printf "Filesystem 1024-blocks Used Available Capacity Mounted\\n/dev/disk3s1 976490576 1 524288000 1%% /\\n"',
    "sshd": 'echo "sshd $*" >>"${SSHDLOG:-/dev/null}"; '
            'case "$1" in -V) echo "OpenSSH_10.5p1, LibreSSL 3.3.6" >&2 ;; -T) printf "port 22\\nusepam yes\\n" ;; '
            # OpenSSH 10.3p1 sshd.c:1506-1508: -C without -T is fatal, -G or not
            # (CI run 49246108006 on 27.0.1: sshd -G -C gave nothing).
            '-G) case " $* " in *" -C "*) case " $* " in *" -T "*) ;; *) echo "Config test connection parameter (-C) '
            'provided without test mode (-T)" >&2; exit 255 ;; esac ;; esac; '
            '[ "${SSHD_G:-}" = fail ] && exit 255; printf "port 22\\nusepam yes\\n" ;; '
            '-t) exit 0 ;; *) echo "sshd $*" >>"$WLOG" ;; esac',
    "sudo": 'case "$*" in -V) echo "Sudo version 1.9.17p2" ;; "-l -U "*) printf "User %s may run the following commands on mac:\\n'
            '    (ALL) ALL\\n" "$3" ;; *) echo "sudo $*" >>"$WLOG" ;; esac',
    "visudo": 'case "$*" in -c) echo "/etc/sudoers: parsed OK" ;; *) echo "visudo $*" >>"$WLOG" ;; esac',
}


# G2a line 6 on the Mac runner (Tony's option (a), 18 Dec 2026; status doc
# g2a_bridge_step.md): the root step g2a-bridge and the runner step
# g2a-bridge-result. On Linux, with stand-ins for macOS's commands; what
# only a Mac shows is in scripts/auto/ci/mac-runner.sh and the step's first
# run on Tony's Mac.
BRIDGE = HERE / "steps/g2a-bridge"
BRIDGE_RESULT = HERE / "steps/g2a-bridge-result"
BRIDGE_COMMIT = "1" * 40


def bridge_bundle(d, commit=BRIDGE_COMMIT, facts_rc=0, tests="pass", leave=None, run="", facts=None):
    """A stand-in artifact: the zip GitHub serves, holding bridge-mac.tar,
    whose files say what they were given. Returns (zip path, size, sha256)."""
    import hashlib
    import tarfile
    import zipfile

    src = Path(d, "bundle")
    (src / "bin").mkdir(parents=True)
    (src / "scripts/auto/ci").mkdir(parents=True)
    (src / "MANIFEST").write_text(f"commit {commit}\nbuilt xcode-27 run 1\n")
    for n in ("derm", "derm-daemon"):
        (src / "bin" / n).write_text("#!/bin/sh\nexit 0\n")
    (src / "bin/bridge-facts").write_text(
        f"#!/bin/sh\ncat <<'EOF'\n{facts}EOF\n" if facts else
        f'#!/bin/sh\necho "facts: args $*"\necho "facts: exit {facts_rc}"\nexit {facts_rc}\n'
    )
    fail = "1" if tests == "fail" else "0"
    left = f'mkdir -p "{leave}"\n' if leave else ""
    (src / "scripts/auto/ci/bridge-mac.sh").write_text(
        "#!/bin/bash\n"
        f'echo "ran SUDO_USER=$SUDO_USER DERM_CI_DERM=$DERM_CI_DERM T=$DERM_ROOT_MACOS_TEST" >>"{d}/tests-ran"\n'
        f"{left}{run}"
        'echo "== G2a line 6: the daemon bridge"\n'
        'echo "  pass: control: this chat\'s hook gets the daemon\'s allow (test 6)"\n'
        'echo "  secret-looking line that is not a result line"\n'
        f'[ {fail} = 1 ] && echo "  FAIL: test 7"\n'
        f'echo "bridge-mac: 7 passed, {fail} failed"\n'
        f"exit {fail}\n"
    )
    for p in src.rglob("*"):
        if p.is_file():
            p.chmod(0o755)
    tar = Path(d, "bridge-mac.tar")
    with tarfile.open(tar, "w") as t:
        for p in sorted(src.iterdir()):
            t.add(p, arcname=p.name)
    z = Path(d, "artifact.zip")
    with zipfile.ZipFile(z, "w") as zf:
        zf.write(tar, "bridge-mac.tar")
    data = z.read_bytes()
    return z, len(data), hashlib.sha256(data).hexdigest()


class Bridge(unittest.TestCase):
    """The step runs what root's pin names and nothing a request could name;
    it refuses before any fetch when a check fails; a pinned artifact that
    differs is never opened; the tests run only when the kernel facts hold;
    the switch file is never written; the verdict needs the inventory equal."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))
        os.chmod(self.d, 0o755)
        d = self.d
        self.assertTrue(BRIDGE.exists(), "no step g2a-bridge")
        self.lib = d / "lib"
        (self.lib / "lib").mkdir(parents=True)
        shutil.copy(LIB, self.lib / "lib/inventory.sh")
        self.etc = d / "etc"
        self.etc.mkdir()
        self.pin = self.etc / "g2a-bridge.pin"
        self.result = d / "db/derm-g2a-bridge.txt"
        self.result.parent.mkdir()
        self.lock = d / "db/derm-g2a-bridge.lock"
        self.work = d / "root"
        self.work.mkdir()
        self.tmp = d / "tmp"
        self.tmp.mkdir()
        self.switch = d / "etc-derm/test-bridge-walls-off"
        self.switch.parent.mkdir()
        self.derm = [d / "usr-local-lib-derm", d / "etc-derm-root", d / "var-lib-derm"]
        self.at = d / "var-at"
        self.at.mkdir()
        (self.at / "cron.deny").write_text("Guest\n")
        (self.at / "at.deny").write_text("")
        self.dropin = d / "sshd_config.d/100-derm.conf"
        self.dropin.parent.mkdir()
        # Readable: this process has Full Disk Access, unless a test takes it.
        self.tcc = d / "TCC.db"
        self.tcc.write_text("x")
        self.tm = d / "com.apple.TimeMachine.plist"
        self.tm.write_text("x")
        self.home = d / "home"
        self.home.mkdir()
        self.bin = d / "bin"
        self.bin.mkdir()
        self.calls = d / "calls"
        self.marks = d / "marks"
        self.marks.mkdir()
        fakes = {
            "ls": FAKE_LS.replace("\n", "\n" + MARKED_LS.replace("@MARKS@", str(self.marks)), 1),
            "xattr": "#!/bin/sh\n" + MARKED_XATTR.replace("@MARKS@", str(self.marks)),
            "csrutil": '#!/bin/sh\nprintf "%s\\n" "${FAKE_SIP-System Integrity Protection status: enabled.}"\n',
            "curl": (
                "#!/bin/sh\n"
                # Review L3: the step logs curl's version line before the fetch.
                '[ "$1" = --version ] && { echo "curl 8.7.1 (stand-in) libcurl/8.7.1"; echo "second line"; exit 0; }\n'
                f'echo "curl $*" >>"{self.calls}"\n'
                # A header file's content, as curl reads -H @file.
                f'for a in "$@"; do case $a in @*) cat "${{a#@}}" >>"{d}/curl-headers" ;; esac; done\n'
                'o=""; while [ $# -gt 0 ]; do case $1 in --output) o=$2; shift ;; esac; shift; done\n'
                # The step runs curl under env -i: the zip it serves is named in a file.
                f'[ -f "{d}/fake-zip" ] && cp "$(cat "{d}/fake-zip")" "$o" && printf 200 && exit 0\n'
                "printf 401; exit 22\n"
            ),
            "sudo": (
                '#!/bin/sh\nwhile :; do case $1 in -n | -H) shift ;; -u) FAKE_AS=$2; export FAKE_AS; shift 2 ;; *) break ;; esac; done\n'
                'exec "$@"\n'
            ),
            # Apple's stub, which finds the real one: a test may give either user
            # another end for it (a file of shell, python-root or python-derm-runner).
            "stub-python3": (
                f'#!/bin/sh\nwho=${{FAKE_AS:-root}}\necho "$who $*" >>"{d}/python-calls"\n'
                f'[ ! -f "{d}/python-$who" ] || . "{d}/python-$who"\nexec "{sys.executable}" "$@"\n'
            ),
            "xcode-select": '#!/bin/sh\n[ "$*" = -p ] || exit 99\necho /Applications/Xcode.app/Contents/Developer\n',
            # Nothing of derm-runner's runs.
            "pgrep": "#!/bin/sh\nexit 1\n",
            "dscl": f'#!/bin/sh\ncase "$*" in *NFSHomeDirectory*) echo "NFSHomeDirectory: {self.home}" ;; esac\nexit 0\n',
            "id": (
                '#!/bin/sh\n[ "$1" = -u ] && [ "${2-}" = derm-runner ] && { echo 1234; exit 0; }\n'
                # Apple's id -A (shell_cmds id/id.c): derm-runner's audit
                # session, as over the runner's SSH, unless a test names another.
                '[ "$1" = -A ] && { printf "auid=%s\\nmask.success=0x0\\nasid=100042\\n" "${FAKE_AUID-1234}"; exit 0; }\n'
                'exec /usr/bin/id "$@"\n'
            ),
            "sw_vers": "#!/bin/sh\necho 27.2.1\n",
            # BSD stat -f (a format); Linux's -f reads the file system, whose
            # free counts change under the run.
            "stat": (
                # %Lp, the mode the step reads: GNU stat -c on Linux, the real
                # BSD stat on macOS (CI run 50329688349: BSD stat has no -c).
                '#!/bin/sh\n' + MARKED_STAT.replace("@MARKS@", str(self.marks)) +
                '[ "$1" = -f ] && [ "$2" = %Lp ] && { /usr/bin/stat -c %a "$3" 2>/dev/null || /usr/bin/stat -f %Lp "$3"; exit; }\n'
                '[ "$1" = -f ] && { [ -e "$3" ] && echo "drwxr-xr-x root:wheel"; exit 0; }\nexec /usr/bin/stat "$@"\n'
            ),
        }
        for name, text in fakes.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        self.step = d / "g2a-bridge"
        text = BRIDGE.read_text()
        for name, value in (
            ("LIB", self.lib),
            ("PIN", self.pin),
            ("RESULT", self.result),
            ("LOCK", self.lock),
            ("WORKTOP", self.work),
            ("TMPTOP", self.tmp),
            ("SWITCH", self.switch),
            ("TOKEN", self.etc / "g2a-bridge.read-token"),
            ("AT", self.at),
            ("DERM_SSHD", self.dropin),
            ("DERM_DIRS", '"' + " ".join(map(str, self.derm)) + '"'),
            ("TCC_DB", self.tcc),
            ("API", "https://api.example.invalid"),
            ("ROOT_UID", os.getuid()),
            ("WAIT", 30),
            ("TEST_LIMIT", 60),
            ("PATH", f"{self.bin}:/usr/local/bin:/usr/bin:/bin"),
        ):
            text, n = re.subn(rf"(?m)^{name}=.*$", f"{name}={value}", text)
            self.assertEqual(n, 1, name)
        # test_python3_runs_as_root_and_as_derm_runner_before_the_fetch holds the constant.
        self.python = self.bin / "stub-python3"
        text = re.sub(r"(?m)^PYTHON=.*$", f"PYTHON={self.python}", text)
        self.step.write_text(text)
        self.step.chmod(0o755)
        self.rstep = d / "g2a-bridge-result"
        text = BRIDGE_RESULT.read_text()
        for name, value in (("RESULT", self.result), ("LOCK", self.lock)):
            text, n = re.subn(rf"(?m)^{name}=.*$", f"{name}={value}", text)
            self.assertEqual(n, 1, name)
        self.rstep.write_text(text)
        self.rstep.chmod(0o755)

    def write_pin(self, size, sha, commit=BRIDGE_COMMIT, artifact="5150", repo="aetiusgular/derm"):
        self.pin.write_text(f"repo {repo}\ncommit {commit}\nartifact {artifact}\nbytes {size}\nsha256 {sha}\n")

    def run_step(self, *args, folder=None, name=None, **env):
        z = env.pop("FAKE_ZIP", None)
        Path(self.d, "fake-zip").unlink(missing_ok=True)
        if z:
            Path(self.d, "fake-zip").write_text(str(z))
        e = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", **{k: str(v) for k, v in env.items()}}
        p = subprocess.run(
            ["/bin/sh", name or str(self.step), *args],
            capture_output=True,
            text=True,
            timeout=90,
            env=e,
            stdin=subprocess.DEVNULL,
            cwd=folder,
        )
        return p.returncode, p.stdout + p.stderr

    def nothing_happened(self):
        self.assertFalse(self.calls.exists(), "a fetch was made")
        self.assertFalse(self.lock.exists(), "a run was started")
        self.assertFalse(self.result.exists(), "a result was written")
        self.assertEqual(list(self.work.iterdir()), [], "a work folder was made")
        self.assertFalse(self.switch.exists())

    def test_g2a_bridge_is_listed_as_a_root_step_and_its_result_as_a_runner_step(self):
        listed = (HERE / "steps.list").read_text()
        self.assertIn("g2a-bridge root /usr/local/lib/derm-auto/steps/g2a-bridge\n", listed)
        self.assertIn("g2a-bridge-result runner /usr/local/lib/derm-auto/steps/g2a-bridge-result\n", listed)

    def test_the_block_installs_both_steps_and_root_s_pin_and_reads_them_back(self):
        body = (HERE / "block-body.sh").read_text()
        mk = (HERE / "make-block.sh").read_text()
        self.assertIn("emit g2a-bridge steps/g2a-bridge", mk)
        self.assertIn("emit g2a-bridge-result steps/g2a-bridge-result", mk)
        self.assertIn("emit g2a-bridge.pin g2a-bridge.pin", mk)
        self.assertIn('install -o root -g wheel -m 0755 "$t/g2a-bridge" "$LIB/steps/g2a-bridge"', body)
        self.assertIn('install -o root -g wheel -m 0755 "$t/g2a-bridge-result" "$LIB/steps/g2a-bridge-result"', body)
        self.assertIn('install -o root -g wheel -m 0644 "$t/g2a-bridge.pin" "$ETC/g2a-bridge.pin"', body)
        back = body.split("# 8. Read back")[1]
        for f in ('"$LIB/steps/g2a-bridge"', '"$LIB/steps/g2a-bridge-result"', '"$ETC/g2a-bridge.pin"'):
            self.assertIn(f, back.split('echo "== the key')[0])
        # The pin in the repository is the one the block carries, and its shape.
        pin = (HERE / "g2a-bridge.pin").read_text()
        self.assertRegex(
            pin,
            r"\Arepo opone111/derm\ncommit [0-9a-f]{40}\nartifact [1-9][0-9]*\nbytes [1-9][0-9]*\nsha256 [0-9a-f]{64}\n\Z",
        )
        self.assertIn(pin, (HERE / "root-block.sh").read_text())

    def test_a_placeholder_pin_never_reaches_a_persons_mac(self):
        body = (HERE / "block-body.sh").read_text()
        stop = body.index('[ "$CI" = 1 ] || stop "the g2a-bridge pin is still its placeholder')
        self.assertLess(body.index("#@PINCOMMIT@"), stop)
        self.assertLess(stop, body.index('step "1: the inventory before"'))
        block = (HERE / "root-block.sh").read_text()
        commit = re.search(r"(?m)^commit ([0-9a-f]{40})$", (HERE / "g2a-bridge.pin").read_text())[1]
        self.assertIn(f"PIN_COMMIT='{commit}'\n", block)
        m = re.search(r"(?ms)^case \$PIN_COMMIT in\n.*?^esac\n", body)
        for ci, commit, stops in (("0", "0" * 40, True), ("1", "0" * 40, False), ("0", "a" * 40, False)):
            with self.subTest(ci=ci, commit=commit):
                p = subprocess.run(
                    ["bash", "-c", f"stop() {{ echo STOP: $*; exit 1; }}; CI={ci} PIN_COMMIT={commit}\n{m.group(0)}echo on"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual("STOP: the g2a-bridge pin is still its placeholder" in p.stdout, stops, p.stdout)

    def test_the_undo_removes_the_steps_result_and_lock(self):
        undo = (HERE / "steps/undo").read_text()
        self.assertIn("rm -f /private/var/db/derm-g2a-bridge.txt /private/var/db/derm-g2a-bridge.txt.part", undo)
        self.assertIn("rm -rf /private/var/db/derm-g2a-bridge.lock", undo)

    def test_refused_before_any_fetch_without_roots_pin_of_its_shape(self):
        rc, out = self.run_step()
        self.assertEqual(rc, 64, out)
        self.assertIn("refused: no pin at", out)
        self.nothing_happened()
        good = ["repo aetiusgular/derm", f"commit {BRIDGE_COMMIT}", "artifact 5150", "bytes 10", "sha256 " + "a" * 64]
        bad = [
            "repo aetiusgular/../x",
            "commit " + "1" * 39,
            "artifact 0150",
            "bytes 1e9",
            "sha256 " + "A" * 64,
        ]
        for i, b in enumerate(bad):
            with self.subTest(line=i):
                lines = list(good)
                lines[i] = b
                self.pin.write_text("\n".join(lines) + "\n")
                rc, out = self.run_step()
                self.assertEqual(rc, 64, out)
                self.assertIn("refused: the pin's", out)
                self.nothing_happened()
        self.pin.write_text("\n".join(good + ["extra x"]) + "\n")
        rc, out = self.run_step()
        self.assertIn("refused: the pin is not five lines", out)
        self.pin.write_text("\n".join(good) + "\n")
        rc, out = self.run_step(FAKE_OTHER=str(self.pin))
        self.assertEqual(rc, 64, out)
        self.assertIn(f"refused: {self.pin} is not root's alone", out)
        self.nothing_happened()

    def test_refused_before_any_fetch_with_sip_off_a_switch_file_or_derm_installed(self):
        self.write_pin(10, "a" * 64)
        for sip in ("System Integrity Protection status: disabled.", "", "csrutil: unknown"):
            with self.subTest(sip=sip):
                rc, out = self.run_step(FAKE_SIP=sip)
                self.assertEqual(rc, 64, out)
                self.assertIn("refused: SIP is not enabled", out)
                self.nothing_happened()
        self.switch.write_text("uid\n")
        rc, out = self.run_step()
        self.assertEqual(rc, 64, out)
        self.assertIn("switch file", out)
        self.switch.unlink()
        self.nothing_happened()
        for d in self.derm:
            with self.subTest(derm=d.name):
                d.mkdir()
                rc, out = self.run_step()
                self.assertEqual(rc, 64, out)
                self.assertIn("derm is installed on this Mac", out)
                d.rmdir()
                self.nothing_happened()

    def test_a_request_carries_nothing_the_step_takes_no_argument(self):
        self.write_pin(10, "a" * 64)
        for args in (["x"], ["--finish", "x"], ["--pin", "/tmp/p"], ["--finish"]):
            with self.subTest(args=args):
                rc, out = self.run_step(*args)
                self.assertEqual(rc, 64, out)
                self.assertIn("refused: no argument is taken", out)
                self.nothing_happened()
        # Changed nowhere else: the step reads no variable a caller could set.
        text = BRIDGE.read_text()
        for var in ("SSH_ORIGINAL_COMMAND", "SUDO_COMMAND", "${PIN:-", "${API:-", "${1:-"):
            self.assertNotIn(var, text)

    def test_the_pinned_artifact_runs_tests_6_to_12_as_derm_runners_and_passes(self):
        z, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 0, out)
        res = self.result.read_text()
        # Review F1: the tests' verdict and the inventory are said apart.
        self.assertEqual(
            res.splitlines()[-1],
            "g2a-bridge: end: PASS (tests 6 to 12: PASS, 7 passed, 0 failed, exit 0; inventory: equal)",
        )
        self.assertIn("\ntests 6 to 12: PASS, 7 passed, 0 failed, exit 0\ninventory: equal to the one before\n", res)
        # Review L3: curl's version is in the record (the token's header is
        # kept from the storage host by curl 7.58.0 and later).
        self.assertIn("\nfetch: curl 8.7.1 (stand-in) libcurl/8.7.1\n", res)
        self.assertNotIn("second line", res)
        self.assertIn(res, out)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(len(calls), 1, calls)
        self.assertIn(" https://api.example.invalid/repos/aetiusgular/derm/actions/artifacts/5150/zip", calls[0])
        for w in ("--proto =https", "--proto-redir =https", f"--max-filesize {size}"):
            self.assertIn(w, calls[0])
        self.assertNotRegex(calls[0], r"(?i)authorization|--user|-u |--netrc|-H |--header|token")
        ran = Path(self.d, "tests-ran").read_text()
        self.assertRegex(ran, rf"^ran SUDO_USER=derm-runner DERM_CI_DERM={re.escape(str(self.work))}/derm-g2a-bridge\.\w+/b/bin/derm T=1\n$")
        self.assertIn("facts: args derm-runner nobody", res)
        self.assertIn("  pass: control: this chat's hook gets the daemon's allow (test 6)", res)
        self.assertNotIn("secret-looking line", res)
        self.assertIn(f"pin: repo aetiusgular/derm, commit {BRIDGE_COMMIT}, artifact 5150, {size} bytes, sha256 {sha}", res)
        self.assertEqual(list(self.work.iterdir()), [], "the work folder is left")
        self.assertFalse(self.lock.exists(), "the lock is left")
        self.assertFalse(self.switch.exists())
        self.assertEqual(list(self.tmp.iterdir()), [], "the step's copy is left")
        # The result step reads it back, as derm-runner would.
        p = subprocess.run(["/bin/sh", str(self.rstep)], capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertEqual(p.stdout, res)

    def test_an_artifact_that_is_not_its_pin_is_never_opened(self):
        z, size, sha = bridge_bundle(self.d)
        for pin_size, pin_sha in ((size, "0" * 64), (size + 1, sha)):
            with self.subTest(size=pin_size):
                self.write_pin(pin_size, pin_sha)
                rc, out = self.run_step(FAKE_ZIP=z)
                self.assertEqual(rc, 1, out)
                self.assertEqual(self.result.read_text().splitlines()[-1], "g2a-bridge: end: FAIL (the artifact is not its pin)")
                self.assertFalse(Path(self.d, "tests-ran").exists())
                self.assertNotIn("facts:", self.result.read_text())
                self.assertEqual(list(self.work.iterdir()), [])

    def test_a_fetch_refused_without_a_credential_says_so_and_runs_nothing(self):
        self.write_pin(10, "a" * 64)
        rc, out = self.run_step()
        self.assertEqual(rc, 1, out)
        res = self.result.read_text()
        self.assertIn("http 401", res)
        self.assertEqual(res.splitlines()[-1], "g2a-bridge: end: FAIL (the artifact could not be fetched)")
        self.assertFalse(Path(self.d, "tests-ran").exists())

    def test_a_read_token_of_roots_goes_to_curl_in_a_header_file_and_nowhere_else(self):
        """CI run 50319835872 (bridge-artifact, V): GitHub answers 401 to an
        artifact fetch with no credential, even for a public repository. With
        root's read-only token file (Tony's, 0600) the step sends it as a
        header from a file in its 0700 work folder: never in an argument,
        the result or the output."""
        tok = "github_pat_" + "Zz9" * 20
        tf = self.etc / "g2a-bridge.read-token"
        tf.write_text(tok + "\n")
        tf.chmod(0o600)
        z, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 0, res)
        call = self.calls.read_text()
        self.assertRegex(call, r"--header @\S+/derm-g2a-bridge\.\w+/h ")
        self.assertEqual(Path(self.d, "curl-headers").read_text(), f"Authorization: Bearer {tok}\n")
        for text in (call, res, out):
            self.assertNotIn(tok, text)
        self.assertIn("fetch: with root's read token", res)
        self.assertEqual(list(self.work.iterdir()), [], "the header file is left")

    def test_a_read_token_that_is_not_roots_alone_or_is_readable_by_others_is_refused(self):
        tf = self.etc / "g2a-bridge.read-token"
        tf.write_text("github_pat_x\n")
        self.write_pin(10, "a" * 64)
        for mode, other, want in (
            (0o644, None, "is readable by others"),
            (0o600, str(tf), "is not root's alone"),
        ):
            with self.subTest(mode=oct(mode)):
                tf.chmod(mode)
                env = {"FAKE_OTHER": other} if other else {}
                rc, out = self.run_step(**env)
                self.assertEqual(rc, 64, out)
                self.assertIn(want, out)
                self.nothing_happened()
        for bad in ("", "a b\n", "x\ny\n"):
            with self.subTest(content=bad):
                tf.write_text(bad)
                tf.chmod(0o600)
                rc, out = self.run_step()
                self.assertEqual(rc, 64, out)
                self.assertIn("the read token is not one word on one line", out)
                self.nothing_happened()

    def test_an_artifact_built_from_another_commit_runs_nothing(self):
        z, size, sha = bridge_bundle(self.d, commit="2" * 40)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 1, out)
        self.assertIn("MANIFEST does not name the pin's commit", self.result.read_text())
        self.assertFalse(Path(self.d, "tests-ran").exists())

    # What bridge-facts said on a Mac with SIP on (macOS 27.2.1).
    FACTS = """\
facts: L1 peercred rc=0 uid=4294967294
facts: L1 peerpid rc=0 pid=17721
facts: L1 token rc=0 pid=17721 version=673680 again rc=0 pid=17721 version=673680
facts: L2 kern.proc.pid rc=0 ppid=17720
facts: pass: the listener read all four
facts: pass: L1: LOCAL_PEERCRED gives the connector's uid
facts: pass: L1: LOCAL_PEERPID gives the connector's pid
facts: pass: L1: LOCAL_PEERTOKEN gives the connector's pid (word 5; derm reads word 7 as its pid version)
facts: pass: L1: LOCAL_PEERTOKEN gives the same pair after the walk
facts: pass: L2: kern.proc.pid gives another user's process's parent, without root
facts: connector 17721 (uid 4294967294), its parent 17720
facts: exit 0
"""

    def test_n3_the_facts_as_a_mac_with_sip_on_gave_them_let_the_tests_run(self):
        z, size, sha = bridge_bundle(self.d, facts=self.FACTS)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 0, res)
        self.assertIn("\n== N3: the kernel facts the bridge's placement rests on\n%s== tests 6 to 12 " % self.FACTS, res)
        # The words are the program's: every check it has, and each passed.
        checks = re.findall(r'(?m)^\tCHECK\(.*, "(.*)"\);$', (HERE.parent / "ci/bridge_facts.c").read_text())
        self.assertEqual(checks, re.findall(r"(?m)^facts: pass: (.*)$", self.FACTS))
        self.assertEqual(len(checks), 6)

    def test_n3_no_test_runs_when_the_kernel_facts_are_not_as_the_bridge_needs(self):
        z, size, sha = bridge_bundle(self.d, facts_rc=1)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 1, out)
        res = self.result.read_text()
        self.assertIn("facts: exit 1", res)
        self.assertIn("(N3)", res.splitlines()[-1])
        self.assertFalse(Path(self.d, "tests-ran").exists())

    def test_a_failed_test_or_anything_left_is_a_fail(self):
        z, size, sha = bridge_bundle(self.d, tests="fail")
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 1, out)
        self.assertEqual(
            self.result.read_text().splitlines()[-1],
            "g2a-bridge: end: FAIL (tests 6 to 12: FAIL, 7 passed, 1 failed, exit 1; inventory: equal)",
        )
        Path(self.d, "tests-ran").unlink()
        z, size, sha = bridge_bundle(Path(self.d, "b2"), leave=self.derm[2])
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 1, out)
        res = self.result.read_text()
        self.assertIn(f"diff > {self.derm[2]} present", res)
        self.assertEqual(
            res.splitlines()[-1],
            "g2a-bridge: end: FAIL (tests 6 to 12: PASS, 7 passed, 0 failed, exit 0; inventory: NOT equal)",
        )
        self.assertIn("\ntests 6 to 12: PASS, 7 passed, 0 failed, exit 0\ninventory: NOT equal to the one before", res)

    def marked(self, cron, at):
        """Shell lines that give the two deny files these marks (MARKED_STAT)."""
        return f"printf '{cron}' >'{self.marks}/cron.deny'\nprintf '{at}' >'{self.marks}/at.deny'\n"

    def test_what_macos_itself_changes_in_a_deny_file_is_a_note_and_no_fail(self):
        """The two deny files as a Mac's first run by hand had them, SIP on:
        cron.deny came compressed, and both came out of derm's writes with an
        attribute of macOS's own. No undo can put either back."""
        (self.marks / "cron.deny").write_text("flag compressed\n")
        z, size, sha = bridge_bundle(self.d, run=self.marked("attribute com.apple.provenance\\n", "attribute com.apple.provenance\\n"))
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 0, res)
        self.assertEqual(sorted(x for x in res.splitlines() if x.startswith("note: ")), [
            f"note: {self.at}/at.deny: attribute com.apple.provenance came (macOS's own, not compared)",
            f"note: {self.at}/cron.deny: attribute com.apple.provenance came (macOS's own, not compared)",
            f"note: {self.at}/cron.deny: flag compressed went (macOS's own, not compared)",
        ])
        self.assertNotIn("diff ", res)
        self.assertIn("\ninventory: equal to the one before, but for what the notes above say of the deny files\n", res)
        self.assertEqual(
            res.splitlines()[-1],
            "g2a-bridge: end: PASS (tests 6 to 12: PASS, 7 passed, 0 failed, exit 0; inventory: equal)",
        )

    def test_inventories_that_could_not_be_written_down_are_not_equal(self):
        """Low 3 of the by-hand path's review: with every write failing, two
        inventories that differ were the same, two empty files."""
        run = (
            'w=$(cd "$(dirname "$0")/../../../.." && pwd)\n'
            'for f in i.a i.b; do : >"$w/$f" && chmod 0444 "$w/$f"; done\n'
            + self.marked("flag uchg\\n", "")
        )
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 1, res)
        self.assertIn("\ndiff: the two lists could not be written down and compared\n", res)
        self.assertTrue(res.splitlines()[-1].endswith("; inventory: NOT equal)"), res)

    def test_tests_that_end_well_with_no_counts_are_a_fail(self):
        z, size, sha = bridge_bundle(self.d, run="exit 0\n")
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 1, out)
        self.assertEqual(
            self.result.read_text().splitlines()[-1],
            "g2a-bridge: end: FAIL (tests 6 to 12: FAIL, they ended with no count of their checks, exit 0; inventory: equal)",
        )

    def test_any_other_change_to_a_deny_file_is_a_fail(self):
        for n, (cron, at, said) in enumerate((
            ("attribute com.apple.provenance\\nattribute com.apple.quarantine\\n", "",
             f"cron.deny attribute com.apple.quarantine 1 bytes, sha256 {hashlib.sha256(b'x').hexdigest()}"),
            ("", "flag uchg\\n", "at.deny flag uchg"),
            ("flag compressed\\naccess 0: group:everyone deny write\\n", "", "cron.deny access 0: group:everyone deny write"),
        )):
            with self.subTest(said):
                (self.marks / "cron.deny").write_text("flag compressed\n")
                (self.marks / "at.deny").write_text("")
                z, size, sha = bridge_bundle(Path(self.d, f"b{n}"), run=self.marked(cron, at))
                self.write_pin(size, sha)
                rc, out = self.run_step(FAKE_ZIP=z)
                res = self.result.read_text()
                self.assertEqual(rc, 1, res)
                self.assertIn(f"\ndiff > {self.at}/{said}\n", res)
                self.assertIn("\ninventory: NOT equal to the one before", res)
                self.assertTrue(res.splitlines()[-1].endswith("; inventory: NOT equal)"), res)

    def test_m1_5_the_undos_known_traces_are_reported_never_touched(self):
        """Review F1 (changed test, recorded: was "removed by the step and
        said", 19287ad8f): M1-5 (auto_M1.md items 10 and 87) stays off the
        runner (G2a line 2 v2), and option (a) is tests 6 to 12, then the
        undo and the inventory. When derm's own undo leaves 100-derm.conf or
        an account's cron or at deny line, the step touches none of them:
        it names each as LEFT with Tony's by-hand commands, the inventory is
        NOT equal, and the tests' own verdict is said apart."""
        run = (
            f'printf "DenyGroups derm-agents\\n" >"{self.dropin}"\n'
            f'printf "derm-cim15\\nderm-cim15b\\n" >>"{self.at}/cron.deny"\n'
            f'printf "derm-cim15\\nderm-cim15b\\n" >>"{self.at}/at.deny"\n'
        )
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 1, res)
        self.assertEqual((self.at / "cron.deny").read_text(), "Guest\nderm-cim15\nderm-cim15b\n")
        self.assertEqual((self.at / "at.deny").read_text(), "derm-cim15\nderm-cim15b\n")
        self.assertEqual(self.dropin.read_text(), "DenyGroups derm-agents\n")
        for what in (
            f"{self.dropin}",
            f"derm-cim15 in {self.at}/cron.deny",
            f"derm-cim15b in {self.at}/cron.deny",
            f"derm-cim15 in {self.at}/at.deny",
            f"derm-cim15b in {self.at}/at.deny",
        ):
            self.assertIn(f"\nLEFT (M1-5, by derm's own undo; the step does not touch it): {what}\n", res)
        self.assertIn("by hand, as on 6 Dec", res)
        self.assertNotIn("removed", res)
        self.assertEqual(
            res.splitlines()[-1],
            "g2a-bridge: end: FAIL (tests 6 to 12: PASS, 7 passed, 0 failed, exit 0; inventory: NOT equal)",
        )
        # Nowhere in the step a write to the deny files or a removal of the
        # drop-in.
        text = BRIDGE.read_text()
        self.assertNotRegex(text, r'>\s*"?\$AT/|rm [^\n]*\$DERM_SSHD|sed -i')

    def test_m1_5_while_derms_undo_is_there_nothing_of_it_goes_by_hand(self):
        """G2a line 2's order: an undo that stops keeps itself, derm's root copy
        and the registry, and names the command that finishes."""
        undo = self.derm[0] / "agent-user/uninstall.sh"
        run = (
            f'mkdir -p "{undo.parent}" && : >"{undo}"\n'
            f'printf "derm-cim15\\n" >>"{self.at}/cron.deny"\n'
            f'echo "  note: the undo: uninstall.sh: once that is mended this finishes: sudo {undo} --account cim15"\n'
        )
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 1, res)
        self.assertIn(f"\nLEFT (M1-5, by derm's own undo; the step does not touch it): derm-cim15 in {self.at}/cron.deny\n", res)
        self.assertIn("\nLEFT: derm and its undo, so take nothing of it out by hand: mend what the undo names above, then run the command it gives\n", res)
        self.assertNotIn("takes these out by hand", res)
        self.assertIn(f"this finishes: sudo {undo} --account cim15\n", res)
        self.assertTrue(undo.exists())
        self.assertEqual((self.at / "cron.deny").read_text(), "Guest\nderm-cim15\n")

    def test_m1_5_anything_else_left_is_not_touched_and_fails(self):
        run = (
            f'printf "DenyGroups derm-agents\\nMatch all\\n" >"{self.dropin}"\n'
            f'printf "someone-else\\n" >>"{self.at}/cron.deny"\n'
        )
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 1, res)
        self.assertTrue(self.dropin.exists())
        self.assertEqual((self.at / "cron.deny").read_text(), "Guest\nsomeone-else\n")
        self.assertIn("inventory: NOT equal", res.splitlines()[-1])
        # Only derm's own names are called M1-5's; any file at the drop-in's
        # path is derm's (named, untouched).
        self.assertNotIn("someone-else in", res)
        self.assertIn(f"LEFT (M1-5, by derm's own undo; the step does not touch it): {self.dropin}\n", res)

    def test_fix2_install_and_undo_reasons_reach_the_result_as_note_lines(self):
        """Fix round 2 (run m-20261219-0142): the record kept `FAIL:
        install.sh` and no reason, since bridge-mac.sh printed the install's
        tail as bare lines, which this step drops. bridge-mac.sh (CI branch,
        c1ee471) now prints them as note lines; this step keeps those, cut,
        and still drops every bare line."""
        long = "x" * 600
        run = (
            'echo "== one real account chat (M1-4)"\n'
            'echo "  FAIL: install.sh"\n'
            'echo "  note: install: derm agents: /usr/lib/cron/tabs/derm-cim15 could not be read: Operation not permitted (os error 1)"\n'
            f'echo "  note: install: {long}"\n'
            'echo "  LEFT: the undo failed"\n'
            'echo "  note: the undo: derm agents: no registry at /private/etc/derm/agents.json: derm knows no account to remove"\n'
            'echo "install.sh: a bare tail line the step must not keep"\n'
        )
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertIn(
            "  note: install: derm agents: /usr/lib/cron/tabs/derm-cim15 could not be read: Operation not permitted (os error 1)\n",
            res,
        )
        self.assertIn("  note: the undo: derm agents: no registry at /private/etc/derm/agents.json", res)
        self.assertIn("  LEFT: the undo failed\n", res)
        self.assertNotIn("a bare tail line", res)
        # Each kept line is cut at 400 characters (line 303).
        self.assertIn("  note: install: " + "x" * (400 - len("  note: install: ")) + "\n", res)
        self.assertNotIn("x" * 400, res)

    def test_tests_that_stop_early_have_their_counts_in_the_record(self):
        """As bridge-mac.sh ends when its daemon does not start
        (test_by_hand.py, BridgeStops, which runs the script itself)."""
        run = (
            'echo "  pass: a real install with SUDO_USER none refuses before any change (line 6)"\n'
            'echo "  FAIL: no daemon: derm-daemon: no socket"\n'
            'echo "  FAIL: the script stopped here: no check after this one ran"\n'
            'echo; echo "bridge-mac: 3 passed, 2 failed"; exit 1\n'
        )
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 1, res)
        self.assertIn("\n  FAIL: the script stopped here: no check after this one ran\nbridge-mac: 3 passed, 2 failed\ntests: exit 1\n", res)
        self.assertEqual(
            res.splitlines()[-1],
            "g2a-bridge: end: FAIL (tests 6 to 12: FAIL, 3 passed, 2 failed, exit 1; inventory: equal)",
        )

    def limits(self, limit, grace):
        text = self.step.read_text()
        for name, value in (("TEST_LIMIT", limit), ("GRACE", grace)):
            text, n = re.subn(rf"(?m)^{name}=.*$", f"{name}={value}", text)
            self.assertEqual(n, 1, name)
        self.step.write_text(text)

    def test_l1_tests_past_their_limit_get_term_first_so_derms_undo_runs(self):
        """Review L1: at TEST_LIMIT the tests were killed by SIGKILL, so
        bridge-mac.sh's EXIT trap (both accounts' uninstall.sh) never ran and
        the whole install stayed. Now TERM goes to the tests' group first,
        the trap runs within GRACE, and only then KILL. (Changed test,
        recorded: tests that give no counts read "? passed, ? failed".)"""
        mark = Path(self.d, "undo-ran")
        run = f'trap \'echo undo-ran >>"{mark}"\' EXIT\nsleep 30\n'
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        self.limits(2, 20)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 1, res)
        self.assertEqual(mark.read_text(), "undo-ran\n", res)
        self.assertIn("TIMED OUT after 2s: TERM sent", res)
        self.assertNotIn("KILL sent", res)
        self.assertIn("\ntests 6 to 12: FAIL, they ended with no count of their checks, exit 124\n", res)
        self.assertNotIn("?", res.splitlines()[-1])

    def test_l1_tests_that_outlive_term_by_the_grace_get_kill(self):
        mark = Path(self.d, "undo-ran")
        run = f'trap \'echo undo-started >>"{mark}"; sleep 30\' EXIT\nsleep 30\n'
        z, size, sha = bridge_bundle(self.d, run=run)
        self.write_pin(size, sha)
        self.limits(2, 2)
        rc, out = self.run_step(FAKE_ZIP=z)
        res = self.result.read_text()
        self.assertEqual(rc, 1, res)
        self.assertEqual(mark.read_text(), "undo-started\n", res)
        self.assertIn("TIMED OUT after 2s: TERM sent", res)
        self.assertIn("still running 2s after TERM: KILL sent", res)
        self.assertEqual(list(self.work.iterdir()), [], "the work folder is left")
        text = BRIDGE.read_text()
        grace = int(re.search(r"(?m)^GRACE=(\d+)$", text)[1])
        limit = int(re.search(r"(?m)^TEST_LIMIT=(\d+)$", text)[1])
        self.assertGreaterEqual(grace, 120)
        self.assertLessEqual(limit + grace, 3600)

    def test_n2_the_switch_file_is_never_written(self):
        text = BRIDGE.read_text()
        uses = [x.strip() for x in text.splitlines() if "$SWITCH" in x]
        for u in uses:
            self.assertNotRegex(u, r">\s*\"?\$SWITCH|touch|install |cp |mv |ln |tee ", u)
        self.assertNotIn("test-bridge-walls-off\"", text.replace("SWITCH=/private/etc/derm/test-bridge-walls-off", ""))

    def test_one_run_at_a_time_and_a_dead_runs_lock_is_cleared(self):
        z, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        self.lock.mkdir()
        (self.lock / "pid").write_text(f"{os.getpid()}\n")
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 64, out)
        self.assertIn("a run is going", out)
        self.assertFalse(self.calls.exists())
        # /usr/bin/true: macOS has no /bin/true (CI run 50312727336, macos-26).
        p = subprocess.Popen(["/usr/bin/true"])
        p.wait()
        (self.lock / "pid").write_text(f"{p.pid}\n")
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 0, out)
        self.assertIn("left", out)

    def test_the_start_waits_less_than_the_rigs_step_limit(self):
        text = BRIDGE.read_text()
        wait = int(re.search(r"(?m)^WAIT=(\d+)$", text)[1])
        # The rig's auto-mac kills a step at STEP_LIMIT = 900 s (lane/auto-tests
        # scripts/auto/lib/autolib/mac.py); mac-run's own checks come first.
        self.assertLessEqual(wait + 60, 900)

    # Option D (Tony, 22 Dec 2026): the step started by hand, from a Terminal
    # at the Mac, whose audit user is the person there (501 here), not
    # derm-runner (1234). derm's root copy refuses unless SUDO_USER is the
    # audit user (root_cmd.rs person()), so the work gets a new audit session
    # of derm-runner's.
    def by_hand(self, floor="0", fda=True):
        self.audit = self.d / "audit-calls"
        perl = self.bin / "audit-perl"
        # A stand-in for /usr/bin/perl in open_session alone: Linux has no
        # setaudit_addr. It says which command it got, and from there on the
        # audit user is derm-runner's, unless FAKE_AUDIT names the call (1,
        # 2) that the kernel refuses. The real call runs in mac-runner.sh.
        perl.write_text(
            '#!/bin/sh\n[ "$1" = -e ] || exit 99\nshift 2\n'
            f'echo "$1 $2" >>"{self.audit}"\n'
            f'n=$(grep -c "" "{self.audit}")\n'
            'if [ "${FAKE_AUDIT-}" = "$n" ]; then echo "setaudit_addr: Invalid argument" >&2; else FAKE_AUID=1234; export FAKE_AUID; fi\n'
            'exec "$@"\n'
        )
        perl.chmod(0o755)
        if not fda:
            self.tcc.chmod(0)
            self.tm.chmod(0)
        if floor is not None:
            (self.lib / "floor-gb").write_text(f"{floor}\n")
        text = self.step.read_text()
        for name, value in (("AUDIT_PERL", perl), ("SPACE", self.d)):
            text, n = re.subn(rf"(?m)^{name}=.*$", f"{name}={value}", text)
            self.assertEqual(n, 1, name)
        # test_d_full_disk_access_is_yes_no_or_unknown holds the constant.
        text = re.sub(r"(?m)^TM_PLIST=.*$", f"TM_PLIST={self.tm}", text)
        self.step.write_text(text)

    def test_d_by_hand_the_work_runs_in_an_audit_session_of_derm_runners(self):
        self.by_hand()
        z, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z, FAKE_AUID="501")
        self.assertEqual(rc, 0, out)
        res = self.result.read_text()
        self.assertIn("\naudit user: 1234 (derm-runner is 1234)\nFull Disk Access: yes\n", res)
        self.assertTrue(res.endswith("exit 0; inventory: equal)\n"), res)
        self.assertIn("started by hand (audit user 501)", out)
        self.assertIn("Full Disk Access in the new session: yes", out)
        # Two sessions: the look before anything starts, and the work.
        calls = self.audit.read_text().splitlines()
        self.assertEqual(len(calls), 2, calls)
        self.assertRegex(calls[1], rf"^/bin/sh {re.escape(str(self.tmp))}/derm-g2a-bridge\.\w+$")
        self.assertFalse(self.lock.exists())
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_d_nothing_starts_in_the_folder_the_step_was_started_in(self):
        """By hand that is the person's own, as a home is, and over SSH it is
        derm-runner's. No account may read either, nor derm-runner the first, and
        nine checks of CI's first whole run by hand failed for it (job
        158420536004, macOS 27.0.1)."""
        self.by_hand()
        said = self.d / "folders"
        says = 'echo "$(pwd -P) ${0##*/}" >>"%s"\n' % said
        for p in self.bin.iterdir():
            head, rest = p.read_text().split("\n", 1)
            p.write_text(head + "\n" + says + rest)
        # Its wait for the work, as long as elsewhere here, in smaller steps.
        (self.bin / "sleep").write_text("#!/bin/sh\nexec /bin/sleep 0.1\n")
        (self.bin / "sleep").chmod(0o755)
        self.step.write_text(re.sub(r"(?m)^WAIT=.*$", "WAIT=1500", self.step.read_text()))
        z, size, sha = bridge_bundle(self.d, run=says)
        self.write_pin(size, sha)
        persons = self.d / "persons"
        persons.mkdir(0o700)
        for folder, name in ((persons, str(self.step)), (persons, "../g2a-bridge"), (self.d, "./g2a-bridge"), (self.d, "g2a-bridge")):
            for auid in ("501", "1234"):
                with self.subTest(folder=folder.name, name=name, auid=auid):
                    said.unlink(missing_ok=True)
                    rc, out = self.run_step(folder=folder, name=name, FAKE_ZIP=z, FAKE_AUID=auid)
                    self.assertEqual(rc, 0, out)
                    ran = {tuple(x.split(" ", 1)) for x in said.read_text().splitlines()}
                    self.assertEqual({x for x in ran if x[0] != "/"}, set())
                    # The person's programs and the tests are among them, and by
                    # hand the sessions.
                    want = {"sudo", "bridge-mac.sh"} | ({"audit-perl"} if auid == "501" else set())
                    self.assertEqual(want - {n for _, n in ran}, set())

    def test_a_step_that_cannot_copy_itself_starts_nothing(self):
        # Its file goes just before the copy is made.
        (self.bin / "mktemp").write_text('#!/bin/sh\nrm -f "%s"\nexec /usr/bin/mktemp "$@"\n' % self.step)
        (self.bin / "mktemp").chmod(0o755)
        self.step.write_text(re.sub(r"(?m)^WAIT=.*$", "WAIT=5", self.step.read_text()))
        self.write_pin(10, "a" * 64)
        rc, out = self.run_step()
        self.assertEqual(rc, 64, out)
        self.assertIn("refused: no copy of this step", out)
        self.nothing_happened()
        self.assertEqual(list(self.tmp.iterdir()), [], "an empty copy is left")

    def quick(self):
        """The start's wait for the work, as long as elsewhere here, in smaller steps."""
        (self.bin / "sleep").write_text("#!/bin/sh\nexec /bin/sleep 0.1\n")
        (self.bin / "sleep").chmod(0o755)
        self.step.write_text(re.sub(r"(?m)^WAIT=.*$", "WAIT=1500", self.step.read_text()))

    def python_refused(self, who, said):
        """The step stopped at python3, as `who`: its last line, and nothing done."""
        rc, out = self.run_step(FAKE_ZIP=self.d / "artifact.zip")
        self.assertEqual(rc, 1, out)
        end = self.result.read_text().splitlines()[-1]
        self.assertTrue(end.startswith(f"g2a-bridge: end: FAIL (refused: {self.python} does not run as {who}: {said}"), end)
        self.assertTrue(end.endswith("; nothing fetched, installed or changed)"), end)
        for command in ("sudo xcodebuild -license", "xcode-select --install"):
            self.assertIn(command, end)
        self.assertNotIn("inventory", self.result.read_text())
        self.assertFalse(self.calls.exists(), "a fetch was made")
        self.assertFalse(Path(self.d, "tests-ran").exists(), "the tests ran")
        # The start returns once the record is there. The work takes its lock and
        # its copy away a moment later.
        late = time.monotonic() + 30
        while time.monotonic() < late and (self.lock.exists() or any(self.tmp.iterdir()) or any(self.work.iterdir())):
            time.sleep(0.05)
        self.assertEqual([*self.work.iterdir(), *self.tmp.iterdir()], [], "a folder or a copy is left")
        self.assertFalse(self.lock.exists(), "the lock is left")

    def test_python3_runs_as_root_and_as_derm_runner_before_the_fetch(self):
        """The tests call /usr/bin/python3 as each of the two. On a Mac that is
        Apple's stub for the one in its developer tools."""
        text = BRIDGE.read_text()
        self.assertEqual(re.findall(r"(?m)^PYTHON=.*$", text), ["PYTHON=/usr/bin/python3"])
        # Time for a user's first call, and both within the start's own wait.
        limit, wait = (int(re.search(rf"(?m)^{n}=(\d+)$", text)[1]) for n in ("PYTHON_LIMIT", "WAIT"))
        self.assertGreaterEqual(limit, 60)
        self.assertLess(2 * limit, wait)
        self.quick()
        _, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        v = "%d.%d.%d" % sys.version_info[:3]
        # A user's first call looks for the real one, and may say so.
        for says in ("", "echo 'xcrun: looking for python3' >&2\necho 3.0.0\n"):
            with self.subTest(says=says):
                for who in ("root", "derm-runner"):
                    (self.d / f"python-{who}").write_text(says)
                (self.d / "python-calls").unlink(missing_ok=True)
                rc, out = self.run_step(FAKE_ZIP=self.d / "artifact.zip")
                self.assertEqual(rc, 0, out)
                res = self.result.read_text()
                lines = f"\n{self.python} as root: {v}\n{self.python} as derm-runner: {v}\n"
                self.assertIn(lines, res)
                self.assertLess(res.index(lines), res.index("\nfetch: "))
                calls = (self.d / "python-calls").read_text().splitlines()
                self.assertEqual([c.partition(" -c ")[0] for c in calls], ["root -I -B", "derm-runner -I -B"])
        # With Apple's own stub, in CI.
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        self.assertIn('*"/usr/bin/python3 as root: "*"/usr/bin/python3 as derm-runner: "*"end: FAIL (the artifact could not be fetched)"*)', ci)

    def test_a_python3_that_does_not_run_stops_the_step_before_the_fetch(self):
        self.quick()
        self.step.write_text(re.sub(r"(?m)^PYTHON_LIMIT=.*$", "PYTHON_LIMIT=1", self.step.read_text()))
        _, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        # Apple's words for a licence that nobody has accepted, and the exit that
        # its stub for git gives with them (reported); then its words where the
        # tools have gone.
        licence = "You have not agreed to the Xcode license agreements. Please run 'sudo xcodebuild -license' from within a Terminal window to review and agree to the Xcode and Apple SDKs license."
        gone = "xcrun: error: invalid active developer path (/Library/Developer/CommandLineTools), missing xcrun at: /Library/Developer/CommandLineTools/usr/bin/xcrun"
        for who in ("root", "derm-runner"):
            for does, said in (
                (f'printf "\\n%s\\n" "{licence}" >&2; exit 69', f"exit 69, {licence}"),
                (f'echo "{gone}" >&2; exit 1', f"exit 1, {gone}"),
                ("exec /bin/sleep 60", "exit 124, TIMED OUT after 1s"),
                ("echo Python; exit 0", "exit 0, Python"),
                (f'"{sys.executable}" "$@"; echo late >&2; exit 3', "exit 3, "),
            ):
                with self.subTest(who=who, does=does[:40]):
                    (self.d / f"python-{who}").write_text(does + "\n")
                    self.python_refused(who, said)
            (self.d / f"python-{who}").unlink()

    def test_with_no_developer_tools_python3_is_not_started(self):
        """The stub would ask for them in a window on the screen."""
        self.quick()
        _, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        none = "xcode-select: error: unable to get active developer directory, use `sudo xcode-select --switch path/to/Xcode.app` to set one (or see `man xcode-select`)"
        (self.bin / "xcode-select").write_text(f"#!/bin/sh\ncat >&2 <<'EOF'\n{none}\nEOF\nexit 2\n")
        self.python_refused("root", f"exit 2, {none}")
        self.assertFalse((self.d / "python-calls").exists(), "python3 was started")

    def test_what_an_earlier_run_left_stops_the_step_with_the_command_that_clears_it(self):
        """derm-runner's own policy would answer a hook in the tests' approver's
        place, and an old socket passes for the new daemon's. In CI that home is
        always new; on a Mac a run that was killed leaves it as it was."""
        self.quick()
        self.write_pin(10, "a" * 64)
        support = self.home / "Library/Application Support"
        others = [support / "other", self.home / ".config/other", self.tmp / "other"]
        for p in others:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x")

        def folder(p):
            p.mkdir()
            (p / "policy.json").write_text("{}")

        def dangling(p):
            p.symlink_to(self.d / "gone")

        derm, config, state, m15 = self.home / ".derm", self.home / ".config/derm", support / "derm", self.tmp / "derm-m15"
        for left in ([derm], [config], [state], [m15], [derm, config, state, m15]):
            for make in (folder, dangling):
                with self.subTest(left=[str(p.relative_to(self.d)) for p in left], make=make.__name__):
                    # What a subtest that failed has left goes first.
                    subprocess.run(["rm", "-rf", *map(str, left)], check=True, timeout=30)
                    for p in left:
                        make(p)
                    rc, out = self.run_step()
                    self.assertEqual(rc, 64, out)
                    names = " ".join(f"'{p}'" for p in left)
                    self.assertIn(f"g2a-bridge: refused: an earlier run left {names}, ", out)
                    self.assertIn(f"(to take it out: sudo rm -rf {names}); nothing fetched, installed or changed\n", out)
                    self.nothing_happened()
                    self.assertTrue(all(os.path.lexists(p) for p in left), "the step removed it")
                    # That command, as it is printed, takes out these and no other.
                    subprocess.run(["/bin/sh", "-c", re.search(r"sudo (rm -rf .*)\); nothing", out)[1]], check=True, timeout=30)
                    self.assertFalse(any(os.path.lexists(p) for p in left), "it is still there")
                    self.assertTrue(all(p.exists() for p in others))
        rc, out = self.run_step()
        self.assertIn("the artifact could not be fetched", out)
        # CI's run by hand holds the step's own end to the same places.
        state.mkdir()
        said = self.of_by_hand_sh('nothing_left "the step" "$@"', derm, state)
        self.assertRegex(said, rf"after the step this is left:.* {re.escape(str(state))}\b")
        self.assertNotIn(str(derm), said)
        places = ' /Users/derm-runner/.derm /Users/derm-runner/.config/derm "/Users/derm-runner/Library/Application Support/derm"\n'
        self.assertIn('\tnothing_left "the step"' + places, (HERE.parent / "ci/by-hand.sh").read_text())

    def test_beside_a_run_that_is_going_nothing_of_it_is_named_for_removal(self):
        """A second start finds the first one's derm, its state and its daemon."""
        self.write_pin(10, "a" * 64)
        self.lock.mkdir()
        (self.lock / "pid").write_text(f"{os.getpid()}\n")
        made = (self.derm[0], self.home / ".derm", self.tmp / "derm-m15")
        for p in made:
            p.mkdir()
        (self.bin / "pgrep").write_text("#!/bin/sh\necho 4242\n")
        going = f"g2a-bridge: refused: a run is going (process {os.getpid()}); ask for g2a-bridge-result; nothing fetched, installed or changed\n"
        self.assertEqual(self.run_step(), (64, going))
        # Nor is its lock cleared when it starts just after this one has looked.
        for p in made:
            p.rmdir()
        shutil.rmtree(self.lock)
        (self.bin / "pgrep").write_text(f'#!/bin/sh\nmkdir "{self.lock}" && echo {os.getpid()} >"{self.lock}/pid"\nexit 1\n')
        self.assertEqual(self.run_step(), (64, going))
        self.assertEqual((self.lock / "pid").read_text(), f"{os.getpid()}\n")
        self.assertFalse(self.calls.exists(), "a fetch was made")

    def test_a_daemon_of_an_earlier_run_stops_the_step(self):
        """It would answer in the place of the one that is tested."""
        self.write_pin(10, "a" * 64)
        for says, code in (("4242", 0), ("pgrep: Cannot get process list", 3)):
            with self.subTest(code=code):
                (self.bin / "pgrep").write_text(f'#!/bin/sh\n[ "$*" = "-u derm-runner -x derm-daemon" ] || exit 1\necho "{says}"\nexit {code}\n')
                rc, out = self.run_step()
                self.assertEqual(rc, 64, out)
                self.assertIn(f"g2a-bridge: refused: derm-daemon still runs as derm-runner, from an earlier run ({says}), ", out)
                self.assertIn("(to end it: sudo pkill -u derm-runner -x derm-daemon); nothing fetched, installed or changed\n", out)
                self.nothing_happened()

    def test_d_over_ssh_with_full_disk_access_nothing_changes_but_two_lines(self):
        """No new session and no floor of its own (mac-run has it)."""
        self.by_hand(floor="999999")
        z, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 0, out)
        self.assertFalse(self.audit.exists(), "a session was opened")
        self.assertIn("\naudit user: 1234 (derm-runner is 1234)\nFull Disk Access: yes\n", self.result.read_text())
        self.assertNotIn("by hand", out)

    def test_d_over_ssh_without_full_disk_access_nothing_is_fetched_or_installed(self):
        """A run that cannot delete its accounts must not make them: that is
        how derm-cim15 was left on 19 Dec (m-20261219-0700)."""
        self.by_hand(fda=False)
        z, size, sha = bridge_bundle(self.d)
        self.write_pin(size, sha)
        rc, out = self.run_step(FAKE_ZIP=z)
        self.assertEqual(rc, 1, out)
        self.assertIn("\nFull Disk Access: no\n", out)
        self.assertIn("g2a-bridge: end: FAIL (no Full Disk Access, so derm could not remove its accounts)", out)
        self.assertFalse(self.audit.exists(), "a session was opened")
        self.assertFalse(self.calls.exists(), "a fetch was made")
        self.assertFalse(Path(self.d, "tests-ran").exists(), "the tests ran")
        self.assertEqual(list(self.work.iterdir()), [], "a work folder was made")
        self.assertFalse(self.lock.exists(), "the lock is left")

    def test_d_by_hand_access_lost_in_the_works_own_session_stops_it(self):
        self.by_hand()
        perl = self.bin / "audit-perl"
        # The second call is the work's own session: access goes with it.
        perl.write_text(perl.read_text().replace('exec "$@"', f'[ "$n" = 2 ] && chmod 0 "{self.tcc}" "{self.tm}"\nexec "$@"'))
        self.write_pin(10, "a" * 64)
        rc, out = self.run_step(FAKE_AUID="501")
        self.assertEqual(rc, 1, out)
        self.assertIn("Full Disk Access in the new session: yes", out)
        self.assertIn("end: FAIL (no Full Disk Access, so derm could not remove its accounts)", out)
        self.assertFalse(self.calls.exists(), "a fetch was made")

    def test_d_by_hand_without_full_disk_access_nothing_starts(self):
        self.by_hand(fda=False)
        self.write_pin(10, "a" * 64)
        rc, out = self.run_step(FAKE_AUID="501")
        self.assertEqual(rc, 64, out)
        self.assertIn("Full Disk Access in the new session: no", out)
        self.assertIn("refused: no Full Disk Access", out)
        self.nothing_happened()

    def fda_check(self):
        """The step's own check, as it stands in the step."""
        prog = re.search(r"(?m)^FDA_CHECK='(.*?)'$", BRIDGE.read_text(), re.S)[1]
        p = subprocess.run(["perl", "-e", prog, str(self.tcc), str(self.tm)], capture_output=True, text=True, timeout=30)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        return p.stdout

    def test_d_full_disk_access_is_yes_no_or_unknown_never_a_wrong_yes(self):
        """macOS 27's release notes: "Apps can no longer access the local TCC
        database directly." So a refused TCC.db alone is not a no, and only
        an open TCC.db is a yes."""
        self.assertIn("\nTM_PLIST=/Library/Preferences/com.apple.TimeMachine.plist\n", BRIDGE.read_text())
        both = {"open": 0o600, "denied": 0, "missing": None}
        for tcc, tm, want in (
            ("open", "open", "yes"),
            ("open", "denied", "yes"),
            ("open", "missing", "yes"),
            ("denied", "denied", "no"),
            ("missing", "denied", "no"),
            ("denied", "open", "unknown"),
            ("denied", "missing", "unknown"),
            ("missing", "open", "unknown"),
            ("missing", "missing", "unknown"),
        ):
            with self.subTest(tcc=tcc, tm=tm):
                for f, how in ((self.tcc, tcc), (self.tm, tm)):
                    f.unlink(missing_ok=True)
                    if both[how] is not None:
                        f.write_text("PRIVATE")
                        f.chmod(both[how])
                out = self.fda_check()
                self.assertEqual(out.split()[0], "fda=" + want, out)
                self.assertNotIn("PRIVATE", out)
        # It opens and closes; it reads no content.
        prog = re.search(r"(?m)^FDA_CHECK='(.*?)'$", BRIDGE.read_text(), re.S)[1]
        self.assertNotRegex(prog, r"sysread|\bread\b|<\$|readline")

    def test_d_unknown_stops_with_that_word_both_ways(self):
        for how in ("501", "1234"):
            with self.subTest(auid=how):
                self.setUp()
                self.by_hand()
                self.tcc.chmod(0)  # and the other still opens
                z, size, sha = bridge_bundle(self.d)
                self.write_pin(size, sha)
                rc, out = self.run_step(FAKE_ZIP=z, FAKE_AUID=how)
                if how == "501":
                    self.assertEqual(rc, 64, out)
                    self.assertIn("Full Disk Access in the new session: unknown", out)
                    self.assertIn("refused: Full Disk Access is unknown", out)
                    self.nothing_happened()
                else:
                    self.assertEqual(rc, 1, out)
                    self.assertIn("\nFull Disk Access: unknown\n", out)
                    self.assertIn("end: FAIL (Full Disk Access is unknown, so derm might not be able to remove its accounts)", out)
                    self.assertFalse(self.calls.exists(), "a fetch was made")
                self.assertNotIn("no Full Disk Access", out)

    def test_d_a_session_the_kernel_refuses_stops_before_any_fetch(self):
        self.by_hand()
        self.write_pin(10, "a" * 64)
        rc, out = self.run_step(FAKE_AUID="501", FAKE_AUDIT="1")
        self.assertEqual(rc, 64, out)
        self.assertIn("setaudit_addr: Invalid argument", out)
        self.assertIn("refused: no audit session of derm-runner's", out)
        self.nothing_happened()
        # Refused at the work's own session: the work stops, and says so.
        self.audit.unlink()
        rc, out = self.run_step(FAKE_AUID="501", FAKE_AUDIT="2")
        self.assertEqual(rc, 1, out)
        self.assertIn("g2a-bridge: end: FAIL (the audit user is 501, not derm-runner's 1234)", out)
        self.assertFalse(self.calls.exists(), "a fetch was made")
        self.assertFalse(self.lock.exists())

    def test_d_an_audit_user_that_is_nobodys_sign_in_is_refused(self):
        self.by_hand()
        self.write_pin(10, "a" * 64)
        for auid in ("0", "-1", "4294967295", "", "x"):
            with self.subTest(auid=auid):
                rc, out = self.run_step(FAKE_AUID=auid)
                self.assertEqual(rc, 64, out)
                self.assertIn("refused: the audit user", out)
                self.assertFalse(self.audit.exists(), "a session was opened")
                self.nothing_happened()

    def test_d_by_hand_the_floor_is_checked_as_mac_run_does(self):
        self.by_hand(floor="999999")
        self.write_pin(10, "a" * 64)
        rc, out = self.run_step(FAKE_AUID="501")
        self.assertEqual(rc, 64, out)
        self.assertRegex(out, r"refused: \d+ GB free on \S+, below the floor of 999999 GB")
        self.nothing_happened()
        floor = self.lib / "floor-gb"
        for text in ("x\n", "", "-1\n"):
            with self.subTest(floor=text):
                floor.write_text(text)
                rc, out = self.run_step(FAKE_AUID="501")
                self.assertEqual(rc, 64, out)
                self.assertIn("holds no whole number of GB", out)
                self.nothing_happened()
        floor.write_text("0\n")
        rc, out = self.run_step(FAKE_AUID="501", FAKE_OTHER=str(floor))
        self.assertEqual(rc, 64, out)
        self.assertIn(f"refused: {floor} is not root's alone", out)
        self.assertFalse(self.audit.exists(), "a session was opened")
        self.nothing_happened()

    def test_d_by_hand_the_floor_at_its_edges(self):
        self.by_hand(floor="23")
        df = self.bin / "df"
        for free, gb, goes_on in EDGES:
            with self.subTest(free=free):
                df.write_text(DF % free)
                df.chmod(0o755)
                # No artifact: a step that goes on stops at its fetch.
                self.write_pin(10, "a" * 64)
                rc, out = self.run_step(FAKE_AUID="501")
                if goes_on:
                    self.assertIn(f"started by hand (audit user 501), {gb} GB free (floor 23); ", out)
                    self.assertIn("the artifact could not be fetched", self.result.read_text())
                else:
                    self.assertEqual(rc, 64, out)
                    self.assertIn(f"refused: {gb} GB free on {self.d}, below the floor of 23 GB; nothing fetched, installed or changed", out)
                self.result.unlink(missing_ok=True)

    def test_d_the_session_can_only_be_derm_runners_and_only_this_step_opens_one(self):
        text = BRIDGE.read_text()
        code = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))
        body = re.search(r"(?m)^open_session\(\) \{\n(.*?)^\}$", text, re.S)[1]
        # The name is in the program itself: no argument, variable or
        # constant of the step names whose session it is.
        self.assertEqual(re.findall(r"getpwnam\((.*?)\)", code), ['"derm-runner"'])
        self.assertNotIn("$PERSON", body)
        self.assertNotIn("ENV", body)
        self.assertEqual(code.count("syscall("), 2, "getaudit_addr and setaudit_addr alone")
        self.assertEqual(re.findall(r"syscall\((\d+)", body), ["357", "358"])
        for f in [*HERE.glob("steps/*"), HERE / "mac-run", HERE / "block-body.sh", LIB]:
            if f != BRIDGE:
                self.assertNotRegex(f.read_text(), r"syscall|setaudit|open_session", f.name)

    def test_d_the_struct_is_xnus_auditinfo_addr(self):
        """xnu bsd/bsm/audit.h: auid, mask (2), termid (port, type, addr[4]),
        asid, then the flags, 8 bytes aligned to 8."""

        class Info(ctypes.Structure):
            _fields_ = [
                ("auid", ctypes.c_uint32),
                ("mask", ctypes.c_uint32 * 2),
                ("port", ctypes.c_int32),
                ("type", ctypes.c_uint32),
                ("addr", ctypes.c_uint32 * 4),
                ("asid", ctypes.c_int32),
                ("flags", ctypes.c_uint64),
            ]

        text = BRIDGE.read_text()
        pack = re.search(r"\bpack\(.*?\);", text)[0][:-1]
        got = subprocess.run(
            ["perl", "-e", f'my ($uid, @mask) = (510, 7, 9); print unpack("H*", {pack})'], capture_output=True, text=True, timeout=30
        )
        # A new session (AU_ASSIGN_ASID, -1), AU_IPv4 (4) with no address, no flag.
        want = Info(510, (7, 9), 0, 4, (0, 0, 0, 0), -1, 0)
        self.assertEqual(got.stdout, bytes(want).hex(), got.stderr)
        self.assertEqual(ctypes.sizeof(Info), 48)
        self.assertIn('"\\0" x 48', text)

    def test_d_ci_proves_the_session_with_the_real_calls(self):
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        for w in (
            "the step's own session: the audit user is derm-runner's",
            "derm's person() refuses derm-runner's name in this script's session",
            "derm's person() takes derm-runner in the step's session",
            "a user who is not root opens no session",
            "the step by hand, up to its fetch",
            "Full Disk Access here, the old check (head of TCC.db)",
            "Full Disk Access here, the step's check",
            "Full Disk Access of a launchd job with no grant, the step's check",
        ):
            self.assertIn(w, ci)

    def of_by_hand_sh(self, words, *args):
        """What one of by-hand.sh's functions prints."""
        p = subprocess.run(
            ["/bin/bash", "-c", '. "$1" && shift && ' + words, "_", str(HERE.parent / "ci/by-hand.sh"), *map(str, args)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual((p.returncode, p.stderr), (0, ""), p.stdout)
        return p.stdout

    def test_d_ci_starts_the_whole_step_by_hand_with_its_own_bundle(self):
        """scripts/auto/ci/by-hand.sh (ci.yml's job by-hand): two lines of the
        installed step are changed, and past the fetch it is the step's own run
        to its last line, by the pin of the bundle that was just built."""
        was = BRIDGE.read_text().splitlines()
        now = self.of_by_hand_sh('for_ci "$1" "$2"', BRIDGE, "/x/bin").splitlines()
        self.assertEqual(len(was), len(now))
        self.assertEqual(
            [(a, b) for a, b in zip(was, now) if a != b],
            [("PATH=/usr/bin:/bin:/usr/sbin:/sbin", "PATH=/x/bin:/usr/bin:/bin:/usr/sbin:/sbin"), ("sip_on() {", "sip_on() { return 0")],
        )
        self.by_hand()
        # The bundle's tar, as ci.yml makes it.
        bridge_bundle(self.d)
        tar, z = self.d / "bridge-mac.tar", self.d / "a.zip"
        self.assertIn('tar -cf bridge-mac.tar -C "$st" .\n', (HERE.parents[2] / ".github/workflows/ci.yml").read_text())
        subprocess.run(["tar", "-cf", str(tar), "-C", str(self.d / "bundle"), "."], check=True, timeout=60)
        with zipfile.ZipFile(z, "w") as zf:
            zf.write(tar, "bridge-mac.tar")
        data = z.read_bytes()
        self.pin.write_text(self.of_by_hand_sh('pin_of "$1" "$2"', z, tar))
        self.assertEqual(
            self.pin.read_text(),
            f"repo aetiusgular/derm\ncommit {BRIDGE_COMMIT}\nartifact 1\nbytes {len(data)}\nsha256 {hashlib.sha256(data).hexdigest()}\n",
        )
        self.of_by_hand_sh('stand_in_curl "$1" "$2"', self.bin, z)
        self.step.write_text(self.of_by_hand_sh('for_ci "$1" /x/bin', self.step))
        # As at GitHub, no token is no fetch.
        off = {"FAKE_AUID": "501", "FAKE_SIP": "System Integrity Protection status: disabled."}
        rc, out = self.run_step(**off)
        self.assertEqual(rc, 1, out)
        self.assertIn("http 401", out)
        self.assertIn("end: FAIL (the artifact could not be fetched)", out)
        tok = self.etc / "g2a-bridge.read-token"
        tok.write_text("ci_not_a_token\n")
        tok.chmod(0o600)
        rc, out = self.run_step(**off)
        self.assertEqual(rc, 0, out)
        self.assertIn("started by hand (audit user 501)", out)
        self.assertIn("/repos/aetiusgular/derm/actions/artifacts/1/zip: exit 0, http 200\n", out)
        self.assertTrue(out.endswith("end: PASS (tests 6 to 12: PASS, 7 passed, 0 failed, exit 0; inventory: equal)\n"), out)
        asked = (self.bin / "asked").read_text().splitlines()
        self.assertEqual(len(asked), 2, asked)
        for line in asked:
            self.assertTrue(line.endswith("/repos/aetiusgular/derm/actions/artifacts/1/zip"), line)
            self.assertNotIn("ci_not_a_token", line)

    def test_the_result_step_says_when_there_is_none_or_a_run_is_going(self):
        p = subprocess.run(["/bin/sh", str(self.rstep)], capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(p.returncode, 3)
        self.assertIn("g2a-bridge-result: no result yet", p.stdout)
        self.lock.mkdir()
        Path(str(self.result) + ".part").write_text("a\nb\n")
        p = subprocess.run(["/bin/sh", str(self.rstep)], capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(p.returncode, 3)
        self.assertIn("g2a-bridge-result: a run is going", p.stdout)
        self.assertIn("b\n", p.stdout)
        text = BRIDGE_RESULT.read_text()
        self.assertNotRegex(text, r"sudo|>>?\s*[/$\w]|\brm\b|\bmv\b|\bcp\b|chmod|tee\b")


def check_body(mode="check"):
    """The pasted block's body, as root's bash gets it, with Tony's lines set."""
    paste = (HERE / "root-block.sh").read_text().splitlines(True)
    body = "".join(paste[2:-3])
    for name, value in (("MODE", mode), ("RIG_KEY", KEY), ("RIG_ADDR", "100.101.102.103")):
        body, n = re.subn(rf"(?m)^{name}=.*$", f"{name}='{value}'", body)
        assert n == 1, name
    return body


# Review round 31, RC-1 (a): an allow-list for the check. A small reader of
# the shell the block is written in: words, quotes, $( ) and ${ }, here-
# documents, redirects, case, for, and the reserved words. Each simple
# command the check can run is listed, with those in every $( ).
SH_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=")
SH_RESERVED_CMDPOS = {"if", "then", "elif", "else", "do", "while", "until", "!", "{", "time"}
SH_RESERVED_END = {"fi", "done", "esac", "}"}
SH_REDIR = re.compile(r"[0-9]*(?:&>>|&>|>>|>\||>&|<<<|<<-|<<|<&|<>|>|<)")


def _match_close(s, i, open_ch, close_ch):
    """Index just past the close that matches s[i] (an open), minding quotes."""
    depth = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'" and open_ch != "{":
            j = s.index("'", i + 1)
            i = j + 1
            continue
        if c == '"':
            i = _dq_end(s, i + 1, [])
            continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError("unbalanced %s at %d" % (open_ch, i))


def _scan_subs(text, subs, quotes=True):
    """Each command substitution in text, at any depth, to subs: inside
    ${ } and $(( )) (review round 32, RC-5) and, with quotes=False, in an
    unquoted here-document's body, where quotes are plain characters."""
    k = 0
    while k < len(text):
        c = text[k]
        if c == "\\":
            k += 2
        elif quotes and c == "'":
            k = text.index("'", k + 1) + 1
        elif quotes and c == '"':
            k = _dq_end(text, k + 1, subs)
        elif c == "$":
            k = _dollar(text, k, subs)
        elif c == "`":
            j = text.index("`", k + 1)
            subs.append(text[k + 1:j])
            k = j + 1
        else:
            k += 1


def _dollar(s, i, subs):
    """s[i] == '$': index past the expansion; command substitutions go to
    subs, those inside ${ } and $(( )) too."""
    if s.startswith("$((", i):
        j = _match_close(s, i + 1, "(", ")")
        _scan_subs(s[i + 3:j - 2], subs)
        return j
    if s.startswith("$(", i):
        j = _match_close(s, i + 1, "(", ")")
        subs.append(s[i + 2:j - 1])
        return j
    if s.startswith("${", i):
        j = _match_close(s, i + 1, "{", "}")
        _scan_subs(s[i + 2:j - 1], subs)
        return j
    return i + 1


def _dq_end(s, i, subs):
    """Inside a double-quoted string from i: index past the closing quote."""
    while True:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        elif c == "$":
            i = _dollar(s, i, subs)
        elif c == "`":
            j = s.index("`", i + 1)
            subs.append(s[i + 1:j])
            i = j + 1
        else:
            i += 1


def sh_lex(s):
    """Tokens: ("w", text, subs), ("op", text), ("nl",)."""
    toks, i, n = [], 0, len(s)
    word, subs, inword = [], [], False
    heredocs = []

    def end():
        nonlocal word, subs, inword
        if inword:
            toks.append(("w", "".join(word), subs))
        word, subs, inword = [], [], False

    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n and s[i + 1] == "\n":
            i += 2
            continue
        if c in " \t":
            end()
            i += 1
            continue
        if c == "\n":
            end()
            toks.append(("nl",))
            i += 1
            while heredocs:  # each here-document's body
                delim, quoted, at = heredocs.pop(0)
                start = i
                while i < n:
                    j = s.find("\n", i)
                    j = n if j < 0 else j
                    line = s[i:j]
                    i = j + 1
                    if line.strip("\t") == delim:
                        break
                if not quoted:  # the shell expands it (review round 32, RC-5)
                    _scan_subs(s[start:i], toks[at][2], quotes=False)
            continue
        if c == "#" and not inword:
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue
        if c in "<>" and s.startswith("(", i + 1):  # <( ) and >( ) (review round 32, RC-5)
            j = _match_close(s, i + 1, "(", ")")
            subs.append(s[i + 2:j - 1])
            word.append(s[i:j])
            inword = True
            i = j
            continue
        m = SH_REDIR.match(s, i) if (not inword or "".join(word).isdigit()) else None
        if m is None and c in "<>":
            m = SH_REDIR.match(s, i)
        if m:
            if inword and "".join(word).isdigit():
                fd = "".join(word)
                word, subs, inword = [], [], False
                op = fd + m.group(0)
            else:
                end()
                op = m.group(0)
            toks.append(("op", op))
            i = m.end()
            if op.endswith("<<") or op.endswith("<<-"):
                k = i
                while s[k] in " \t":
                    k += 1
                mm = re.match(r"(\\?)(['\"]?)([^'\"\s;|&<>()\\]+)\2", s[k:])
                # The delimiter word is the next token.
                heredocs.append((mm.group(3), bool(mm.group(1) or mm.group(2)), len(toks)))
            continue
        two = s[i:i + 2]
        if two in (";;", "&&", "||"):
            end()
            toks.append(("op", two))
            i += 2
            continue
        if c in ";|&()":
            end()
            toks.append(("op", c))
            i += 1
            continue
        inword = True
        if c == "'":
            j = s.index("'", i + 1)
            word.append(s[i:j + 1])
            i = j + 1
        elif c == '"':
            j = _dq_end(s, i + 1, subs)
            word.append(s[i:j])
            i = j
        elif c == "$":
            j = _dollar(s, i, subs)
            word.append(s[i:j])
            i = j
        elif c == "`":
            j = s.index("`", i + 1)
            subs.append(s[i + 1:j])
            word.append(s[i:j + 1])
            i = j + 1
        elif c == "\\":
            word.append(s[i:i + 2])
            i += 2
        else:
            word.append(c)
            i += 1
    end()
    return toks


def sh_unquote(w):
    """A word's literal text, or None if any part of it is an expansion."""
    out, i = [], 0
    while i < len(w):
        c = w[i]
        if c == "'":
            j = w.index("'", i + 1)
            out.append(w[i + 1:j])
            i = j + 1
        elif c == '"':
            j = w.index('"', i + 1) if "\\" not in w[i:] else None
            inner = w[i + 1:(j if j is not None else len(w) - 1)]
            if "$" in inner or "`" in inner:
                return None
            out.append(inner.replace('\\"', '"'))
            i = (j if j is not None else len(w) - 1) + 1
        elif c in "$`":
            return None
        elif c == "\\":
            out.append(w[i + 1:i + 2])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def sh_commands(s):
    """Each simple command in s, nested substitutions included, as
    {"argv": [raw words], "redirs": [(op, raw target)]}."""
    out = []
    toks = sh_lex(s)
    i, n = 0, len(toks)
    cmdpos = True
    case_stack = []  # each: "subject", "in", "pattern", "body"
    cur = None

    def flush():
        nonlocal cur
        if cur is not None and (cur["argv"] or cur["redirs"]):
            out.append(cur)
        cur = None

    def subs_of(t):
        for sub in t[2]:
            out.extend(sh_commands(sub))

    while i < n:
        t = toks[i]
        if case_stack and case_stack[-1] in ("subject", "in", "pattern"):
            st = case_stack[-1]
            if t[0] == "nl":
                i += 1
                continue
            if st == "subject":
                if t[0] == "w":
                    subs_of(t)
                case_stack[-1] = "in"
            elif st == "in":
                case_stack[-1] = "pattern"
            else:  # pattern: words, | and ( until ), or esac
                if t[0] == "w" and t[1] == "esac":
                    case_stack.pop()
                    cmdpos = False
                elif t == ("op", ")"):
                    case_stack[-1] = "body"
                    cmdpos = True
                elif t[0] == "w":
                    subs_of(t)
            i += 1
            continue
        if t[0] == "nl" or (t[0] == "op" and t[1] in (";", "&", "&&", "||", "|", "(", ")", ";;")):
            flush()
            if t == ("op", ";;") and case_stack:
                case_stack[-1] = "pattern"
            cmdpos = True
            i += 1
            continue
        if t[0] == "op":  # a redirect
            if cur is None:
                cur = {"argv": [], "redirs": []}
            tgt = toks[i + 1]
            cur["redirs"].append((t[1], tgt[1]))
            subs_of(tgt)
            i += 2
            continue
        w = t[1]
        subs_of(t)
        if cur is None and cmdpos:
            if w in SH_RESERVED_CMDPOS:
                i += 1
                continue
            if w in SH_RESERVED_END:
                cmdpos = False
                if w == "esac" and case_stack:
                    case_stack.pop()
                i += 1
                continue
            if w == "case":
                case_stack.append("subject")
                i += 1
                continue
            if w == "for":
                # for NAME [in WORDS]; do
                i += 2
                while i < n and toks[i][0] == "w":
                    subs_of(toks[i])
                    i += 1
                continue
            if SH_ASSIGN.match(w):
                i += 1
                continue
            cur = {"argv": [w], "redirs": []}
            i += 1
            continue
        if cur is None:
            cur = {"argv": [], "redirs": []}
        cur["argv"].append(w)
        i += 1
    flush()
    return out


SH_FUNC = re.compile(r"^(\t*)([A-Za-z_][A-Za-z0-9_]*)\(\) \{(.*)$")


def sh_functions(text):
    """{name: body} for each function defined in text (one per line start)."""
    lines = text.split("\n")
    out = {}
    for k, line in enumerate(lines):
        m = SH_FUNC.match(line)
        if not m:
            continue
        indent, name, rest = m.groups()
        if rest.rstrip().endswith("}") and rest.strip():
            out[name] = rest.rstrip()[:-1]
            continue
        end = next(j for j in range(k + 1, len(lines)) if lines[j] == indent + "}")
        out[name] = "\n".join(lines[k + 1:end])
    return out


def check_reach(paste):
    """The commands the check can run, as (function, argv, redirects): main
    up to the check's exit, then each function they call, and so on. Only
    functions defined before the exit count: the install path's files come
    after it."""
    body = "".join(paste.splitlines(True)[2:-3])
    exit_line = '[ "$CHECK" = 1 ] && { check_only; exit $?; }'
    region = body[body.index("main() {\n") + len("main() {\n"):body.index(exit_line) + len(exit_line)]
    fns = sh_functions(region)
    lines, keep, k = region.split("\n"), [], 0
    while k < len(lines):
        m = SH_FUNC.match(lines[k])
        if m and not (m.group(3).rstrip().endswith("}") and m.group(3).strip()):
            k = next(j for j in range(k + 1, len(lines)) if lines[j] == m.group(1) + "}") + 1
            continue
        if not m:
            keep.append(lines[k])
        k += 1
    seen, queue, out = set(), [("main", "\n".join(keep))], []
    while queue:
        name, text = queue.pop()
        for c in sh_commands(text):
            out.append((name, c["argv"], c["redirs"]))
            w = sh_unquote(c["argv"][0]) if c["argv"] else None
            if w in fns and w not in seen:
                seen.add(w)
                queue.append((w, fns[w]))
    return out, seen


def _lit(args):
    return [sh_unquote(a) for a in args]


def _sed_ok(args):
    a = _lit(args)
    if any(x is None or x in ("-i", "-I", "-E", "-f") or (x or "").startswith(("-i", "--in-place")) for x in a):
        return False
    for x in a:
        if x.startswith("-"):
            continue
        rest = re.sub(r"s(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gpI0-9]*", "", x)
        rest = re.sub(r"/(?:\\.|[^/])*/", "", rest)
        if set(rest) - set("0123456789,$ pdnq!;"):
            return False
    return True


def _awk_ok(args):
    a = _lit(args)
    i = 0
    while i < len(a) and a[i] == "-v":
        i += 2
    prog = a[i] if i < len(a) else None
    if prog is None or prog.startswith("-"):
        return False
    return not re.search(r"system\s*\(|\|\s*\"|\|&|close\s*\(|fflush|printf?\b[^;}]*[^=!<>]>[^=]|\|\s*getline|getline\s*<",
                         prog)


def _perl_ok(args):
    a = _lit(args)
    return len(a) >= 2 and a[0] == "-e" and a[1] is not None and not re.search(
        r"\b(open|sysopen|unlink|mkdir|rmdir|rename|chmod|chown|utime|link|symlink|truncate|system|qx|syscall)\b|`",
        a[1])


ANY = None
# The check's read-only words. ANY: any arguments; else a test on them.
READ_ONLY = {
    **dict.fromkeys(("[", "test", "echo", "printf", "read", "return", "exit", "set", "export", "shift", "true", "false",
                     "continue", "break", "umask", "unset", "local", ":", "id", "uname", "sw_vers", "stat", "ls", "df",
                     "head", "tail", "tr", "cut", "paste", "grep", "wc", "seq", "basename", "dirname",
                     "shasum", "cat"), ANY),
    "command": lambda a: _lit(a)[:1] == ["-v"],
    # Review round 32, RC-5: uniq writes its second operand; date with an
    # operand sets the clock.
    # Review round 33, RC-8: "-" is stdin, an operand, not an option.
    "uniq": lambda a: len([x for x in _lit(a) if x is None or x == "-" or not x.startswith("-")]) <= 1,
    "date": lambda a: all(x is not None and (x == "-u" or x.startswith("+")) for x in _lit(a)),
    "sort": lambda a: not any((x or "-o").startswith(("-o", "--output")) for x in _lit(a)),
    "find": lambda a: not any(x is not None and re.match(r"-(delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)$", x)
                              for x in _lit(a)),
    "sed": _sed_ok,
    "awk": _awk_ok,
    "ssh-keygen": lambda a: _lit(a) == ["-l", "-f", "-"],
    "dscl": lambda a: _lit(a)[:2] in (["."] + ["-read"], ["."] + ["-list"]),
    "systemsetup": lambda a: _lit(a) == ["-getremotelogin"],
    "sharing": lambda a: _lit(a) == ["-l"],
    "sudo": lambda a: _lit(a) == ["-V"] or (_lit(a)[:2] == ["-l", "-U"] and len(a) == 3),
    "visudo": lambda a: _lit(a) == ["-c"],
    "sshd": lambda a: _lit(a) in (["-V"], ["-t"], ["-T"]) or (_lit(a)[:2] == ["-T", "-C"] and len(a) == 3) or (_lit(a)[:3] == ["-G", "-T", "-C"] and len(a) == 4),
}


def check_violations(paste):
    """Each command or redirect the check can reach that is not on the
    read-only list: (function, the command as written, why)."""
    cmds, fns = check_reach(paste)
    bad = []
    for name, argv, redirs in cmds:
        for op, tgt in redirs:
            if ">" in op and not (op.endswith(">&") and re.fullmatch(r"[0-9-]", tgt)) and sh_unquote(tgt) != "/dev/null":
                bad.append((name, " ".join(argv), "a redirect to %s" % tgt))
        if not argv:
            continue
        word = sh_unquote(argv[0])
        args = argv[1:]
        if word == "lim" and "lim" in fns:  # lim <seconds> <command>: the command is checked
            word, args = sh_unquote(args[1]) if len(args) > 1 else None, args[2:]
        if word is None:
            bad.append((name, " ".join(argv), "the command is not a literal word"))
            continue
        if word in fns:
            continue
        base = os.path.basename(word)
        if base == "perl" and name == "lim":
            ok = _perl_ok(args)
        elif base == "perl":
            ok = _lit(args) == ["-v"]
        else:
            ok = base in READ_ONLY and (READ_ONLY[base] is ANY or READ_ONLY[base](args))
        if not ok:
            bad.append((name, " ".join(argv), "not on the read-only list"))
    return bad, cmds, fns


# The check's first line (review round 31's nit).
FIRST_LINE = ("derm-runner check: read-only; nothing the block reads or installs is changed (the paste's own sudo "
              "still writes your sudo timestamp and a log line, as any sudo does)")
# The driver, after CI run 49254264895: CI's find after the check fails on
# a change under each place the block's install path writes, and only
# there; the rest of /Library is printed for the reader. The gated places
# are taken from the install path itself: every command after the check's
# exit that is not a read, and its target.
# Commands there that write by their arguments: each argument that is a
# path is a target.
PATH_WRITERS = {"install", "mv", "cp", "rm", "rmdir", "mkdir", "chmod", "chown", "chgrp", "touch", "ln", "tee", "mktemp"}
# Commands there that write somewhere their arguments do not name.
# Directory Services keeps local users and groups in /private/var/db/dslocal
# (dscl(1): the local node "."); a new user's home is made under /Users;
# ssh-keygen -A writes the host keys in /private/etc/ssh (ssh-keygen(1));
# Remote Login's on/off is launchd's disabled state for sshd (I: launchd
# keeps it under /private/var/db/com.apple.xpc.launchd).
WRITE_EFFECTS = {
    "sysadminctl": ["/private/var/db/dslocal", "/Users/derm-runner"],
    "createhomedir": ["/Users/derm-runner"],
    "dseditgroup": ["/private/var/db/dslocal"],
    "dscl": ["/private/var/db/dslocal"],
    "ssh-keygen -A": ["/private/etc/ssh"],
    "systemsetup": ["/private/var/db/com.apple.xpc.launchd"],
}
# Commands there that only read, past READ_ONLY's narrower rules.
INSTALL_READS = (
    lambda b, a: b in ("cmp", "comm"),
    lambda b, a: b == "visudo" and a[:1] == ["-cf"],
    lambda b, a: b == "ssh-keygen" and a[:2] == ["-l", "-f"],
    lambda b, a: b == "sudo" and a[:2] == ["-n", "-u"] and a[3:5] == ["/bin/test", "-w"],
    lambda b, a: b == "sed" and not any((x or "").startswith(("-i", "-I", "--in-place")) for x in a),
)
# Words that name no path the reader can resolve, with what they stand for.
UNRESOLVED = {
    "$made_parents": "/usr/local",  # block-body.sh: the missing ones of /usr/local, /usr/local/lib, /usr/local/etc
}


def block_vars(body):
    """Each NAME=value the block sets to a path, or to $(mktemp <template>),
    outside the here-documents (the files it installs set their own)."""
    body = re.sub(r"<<-?'?(\w+)'?\n.*?\n\t*\1\n", "\n", body, flags=re.S)
    out = {}
    for m in re.finditer(r"(?m)(?:^|[\s;])([A-Za-z_]\w*)=(?:\$\(mktemp (?:-d )?(/[^ )]+)\)|(/[^\s;|\"'$()]+))(?=[\s;|)]|$)",
                         body):
        out.setdefault(m.group(1), m.group(2) or m.group(3))
    return out


def resolve(word, var):
    """A word as a path, its expansions put in; a path prefix where an
    expansion is unknown; or None."""
    if word in UNRESOLVED:
        return UNRESOLVED[word]
    w = word.strip('"')
    w = re.sub(r"\$\{([A-Za-z_]\w*)(?::\?)?\}|\$([A-Za-z_]\w*)",
               lambda m: var.get(m.group(1) or m.group(2), m.group(0)), w)
    if "$" in w:
        w = w[:w.index("$")]
        w = w[:w.rindex("/") + 1] if "/" in w else ""
    return w if w.startswith("/") else None


def install_writes(paste):
    """(command as written, [targets]) for each write after the check's exit
    in main, and in each function defined before the exit that it calls
    (review round 32, RC-7), and the commands there that are neither a known
    read nor a known write."""
    body = "".join(paste.splitlines(True)[2:-3])
    exit_line = '[ "$CHECK" = 1 ] && { check_only; exit $?; }'
    a = body.index(exit_line) + len(exit_line)
    install = body[a:body.rindex("\n}\n")]
    var = block_vars(body)
    fns = sh_functions(body[:a])
    writes, unknown = [], []
    queue, seen, cmds = [install], set(), []
    while queue:
        for c in sh_commands(queue.pop()):
            cmds.append(c)
            w = sh_unquote(c["argv"][0]) if c["argv"] else None
            # lim's own body is checked by READ_ONLY's perl rule; its command is
            # read below.
            if w in fns and w != "lim" and w not in seen:
                seen.add(w)
                queue.append(fns[w])
    for c in cmds:
        argv, reds = c["argv"], c["redirs"]
        targets = [resolve(t, var) for op, t in reds if ">" in op and not op.endswith(">&") and sh_unquote(t) != "/dev/null"]
        if not argv:
            if targets:
                writes.append(("(redirect)", targets))
            continue
        word, args = sh_unquote(argv[0]), argv[1:]
        if word == "lim":
            word, args = sh_unquote(args[1]), args[2:]
        base = os.path.basename(word or "")
        lit = [sh_unquote(x) for x in args]
        read = (word in fns or (base in READ_ONLY and (READ_ONLY[base] is ANY or READ_ONLY[base](args)))
                or any(f(base, lit) for f in INSTALL_READS))
        if base in PATH_WRITERS:
            targets += [resolve(x, var) for x in args if not (sh_unquote(x) or "").startswith("-")
                        and not re.fullmatch(r"[0-7]{3,4}|[\w$\"]+:[\w$\"]+|root|wheel", x)]
        elif not read:
            key = base + " -A" if base == "ssh-keygen" and lit == ["-A"] else base
            if key in WRITE_EFFECTS:
                targets += WRITE_EFFECTS[key]
            else:
                unknown.append(" ".join(argv))
        if targets:
            writes.append((" ".join(argv), targets))
    return writes, unknown


def ci_gated():
    """mac-runner.sh's gated places: GATED (whole trees), /Users at depth 1,
    and the block's two temp names in /private/tmp."""
    ci = (HERE.parent / "ci/mac-runner.sh").read_text()
    m = re.search(r'(?m)^GATED="([^"]+)"$', ci)
    return m.group(1).split() if m else [], ci


def gated_covers(gated, path):
    if path is None:
        return False
    if any(path == g or path.startswith(g.rstrip("/") + "/") for g in gated):
        return True
    if path.startswith("/Users/"):  # a new home shows at depth 1
        return True
    return re.match(r"^/private/tmp/derm-runner-(key|block)\.", path) is not None


STRACE = shutil.which("strace") if sys.platform.startswith("linux") else None
# Every syscall that names a file, and those that change a file by its fd.
TRACED = "%file,fchmod,fchown,ftruncate,fsetxattr,fremovexattr"
CHANGES = {"creat", "mkdir", "mkdirat", "unlink", "unlinkat", "rmdir", "rename", "renameat", "renameat2", "link",
           "linkat", "symlink", "symlinkat", "chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "fchown", "fchownat",
           "lchown", "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr", "truncate",
           "ftruncate", "utime", "utimes", "utimensat", "futimesat", "mknod", "mknodat"}
OPEN_WRITE = re.compile(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND")


def traced_writes(trace, logs):
    """Each traced call that writes, tried or done: an open for writing or a
    call that changes a file, except to /dev/null, /dev/tty and the test's
    own logs (the stand-ins write those)."""
    out = []
    for line in trace.splitlines():
        m = re.match(r"^\d+\s+(?:<\.\.\. )?(\w+)\(?(.*)$", line)
        if not m or "resumed>" in line:
            continue
        name, args = m.groups()
        # Every path of the call (review round 32, RC-6): symlink, link and
        # rename name the file they make second.
        paths = re.findall(r'"((?:[^"\\]|\\.)*)"', args)
        # Only an open of /dev/null, /dev/tty or a test log is skipped (review
        # round 33, RC-9): a change to /dev/null itself, or a log moved onto
        # it, counts.
        if (name in ("open", "openat", "openat2", "creat") and paths
                and all(x in ("/dev/null", "/dev/tty") or x in logs for x in paths)):
            continue
        if name in CHANGES or (name in ("open", "openat", "openat2") and OPEN_WRITE.search(args)):
            out.append(line)
    return out


def changed_since(since, *roots):
    """Each file or folder under roots (the roots too) whose mtime or ctime
    is later than `since`."""
    out = []
    for root in roots:
        for top, dirs, files in os.walk(root):
            for f in [top] + [os.path.join(top, x) for x in dirs + files]:
                try:
                    st = os.lstat(f)
                except FileNotFoundError:
                    continue
                if st.st_mtime_ns > since or st.st_ctime_ns > since:
                    out.append(f)
    return sorted(set(out))


def inject_into_host_key_names(body, line):
    """The body with `line` first in host_key_names, as the check reaches it
    (the first definition, inside main before the check's exit)."""
    head = "host_key_names() {\n"
    i = body.index(head) + len(head)
    return body[:i] + "\t" + line + "\n" + body[i:]


class Check(unittest.TestCase):
    """The block's read-only check (Tony, 13 Dec 22:54 PST): MODE='check' in
    the same pinned root-block.sh runs only reads, makes no write at all
    (condition 1), compares the inventory before and after, and prints each
    value it parsed as one "pass key: value" or "stop key: value" line, in a
    fixed order, with no secret (condition 2)."""

    def run_check(self, env=None, mode="check", host_keys=True, inject=None):
        """The body with every command a stand-in: the writers log to wlog.
        The host key names come from a folder of the test's own, with an
        ed25519 key's names or empty, not from the host's /private/etc/ssh."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        keys = d / "ssh"
        keys.mkdir()
        if host_keys:
            for n in ("ssh_host_ed25519_key", "ssh_host_ed25519_key.pub"):
                (keys / n).write_text("")
        b = d / "bin"
        b.mkdir()
        for w in WRITERS:
            (b / w).write_text('#!/bin/sh\necho "%s $*" >>"$WLOG"\n' % w)
            (b / w).chmod(0o755)
        for name, text in STANDINS.items():
            (b / name).write_text("#!/bin/sh\n" + text + "\n")
            (b / name).chmod(0o755)
        body = check_body(mode)
        body, n = re.subn(r"(?m)^export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C$",
                          f"export PATH={b}:/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C", body)
        self.assertEqual(n, 1)
        if inject is not None:
            body = inject_into_host_key_names(body, inject)
        if mode == "check":
            # check_only's two reads of the names; the inventory keeps its own.
            body, n = re.subn(r"host_key_names /private/etc/ssh(?= \| ck_lines host_key$|\))",
                              f"host_key_names {keys}", body, flags=re.M)
            self.assertEqual(n, 2)
        (d / "b.sh").write_text(body)
        # Review round 31, RC-1 (b): every write is seen, whatever its path or
        # command. The logs live apart; HOME and TMPDIR are empty folders of
        # their own, and anything changed under them after the marker counts.
        logs, home, tmp = d / "logs", d / "home", d / "tmp"
        for f in (logs, home, tmp):
            f.mkdir()
        self.sshd_log = logs / "sshd.log"
        wlog, cnt, trace = logs / "writes.log", logs / "count", logs / "trace"
        e = {"WLOG": str(wlog), "CNT": str(cnt), "HOME": str(home), "TMPDIR": str(tmp), "SSHDLOG": str(self.sshd_log)}
        e.update(env or {})
        cmd = ["/bin/bash", str(d / "b.sh")]
        if STRACE:
            cmd = [STRACE, "-f", "-qq", "-o", str(trace), "-e", "trace=" + TRACED] + cmd
        marker = logs / "marker"
        marker.write_text("")
        time.sleep(0.05)
        since = marker.stat().st_mtime_ns
        p = subprocess.run(cmd, capture_output=True, text=True, env=e, timeout=120)
        found = [wlog.read_text()] if wlog.exists() else []
        found += ["changed: %s\n" % c for c in changed_since(since, home, tmp, d / "bin", d / "ssh")]
        if STRACE:
            found += ["traced: %s\n" % t for t in traced_writes(trace.read_text(), {str(wlog), str(cnt), str(self.sshd_log)})]
        found += ["stderr: %s\n" % x for x in p.stderr.splitlines() if re.search(r"command not found|: not found$", x)]
        return p, "".join(found)

    def writes_seen(self, inject=None):
        """What the run test sees as written in check mode: the writers'
        log (any channel: stand-ins, files changed, the trace)."""
        p, log = self.run_check(inject=inject)
        return log

    def lines(self, out):
        return [x for x in out.splitlines() if re.match(r"^(pass|stop|skip) ", x)]

    def test_the_mode_is_picked_by_tony_and_nothing_else_runs(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertIn("MODE='PICK: check or install'", body.splitlines()[:6])
        for mode in ("PICK: check or install", "", "Check", "check ", "yes"):
            with self.subTest(mode=mode):
                p, log = self.run_check(mode=mode)
                self.assertEqual(p.returncode, 1)
                self.assertIn("STOPPED: MODE is", p.stderr)
                self.assertEqual(log, "")
                self.assertEqual(self.lines(p.stdout), [])

    def test_the_header_names_the_lines_tony_edits(self):
        """The header says how many lines Tony edits, and names them: the
        assignments between it and the closing dashes."""
        lines = (HERE / "block-body.sh").read_text().splitlines()
        end = next(i for i in range(1, len(lines)) if lines[i].startswith("# ----"))
        names = [x.split("=", 1)[0] for x in lines[1:end]]
        self.assertEqual(names, ["MODE", "RIG_KEY", "RIG_ADDR", "FLOOR_GB"])
        words = {3: "three", 4: "four"}
        self.assertIn("edit the %s lines below" % words[len(names)], lines[0])
        for n in names:
            self.assertIn(n, lines[0])

    def test_rc1_the_check_runs_only_commands_on_the_read_only_list(self):
        """Review round 31, RC-1 (a), replacing the old text test: every
        command main runs before the check's exit, in check_only and in every
        function they call, is on READ_ONLY with its arguments, and every
        output redirect goes to /dev/null. A new command fails here until it
        is added to the list on purpose."""
        bad, cmds, fns = check_violations((HERE / "root-block.sh").read_text())
        self.assertEqual(bad, [])
        self.assertGreater(len(cmds), 250)  # the reader sees the check
        self.assertLessEqual({"check_only", "inventory", "lim", "sshd_t", "host_key_names", "root_only", "dscl_read",
                              "sshd_layout", "ck", "ck_lines", "stop"}, fns)

    def test_rc1_each_of_the_reviewers_six_writes_fails_the_allow_list(self):
        paste = (HERE / "root-block.sh").read_text()
        for line in SIX_WRITES:
            with self.subTest(line=line):
                bad, _, _ = check_violations(inject_into_host_key_names(paste, line))
                want = line.split(" >")[0] if line.startswith(":") else line
                self.assertEqual([(f, c) for f, c, _ in bad], [("host_key_names", want)])

    def test_rc1_a_new_command_or_a_write_before_the_exit_fails_and_after_it_does_not(self):
        paste = (HERE / "root-block.sh").read_text()
        exit_line = '[ "$CHECK" = 1 ] && { check_only; exit $?; }'
        self.assertTrue(check_violations(inject_into_host_key_names(paste, "whoami >/dev/null"))[0])
        self.assertTrue(check_violations(paste.replace(exit_line, "mkdir -p /private/var/tmp/x\n" + exit_line))[0])
        self.assertTrue(check_violations(paste.replace(exit_line, "sed -i s/a/b/ /etc/x\n" + exit_line))[0])
        self.assertTrue(check_violations(paste.replace(exit_line, 'echo x >"$LIB/y"\n' + exit_line))[0])
        self.assertTrue(check_violations(paste.replace(exit_line, "awk '{print > \"/tmp/z\"}' /etc/hosts\n" + exit_line))[0])
        self.assertEqual(check_violations(paste.replace(exit_line, exit_line + "\nmkdir -p /private/var/tmp/x"))[0], [])

    def test_ci_gates_every_place_the_install_path_writes(self):
        """The driver, after run 49254264895: every write after the check's
        exit has a target under a place CI's find gates; a new write, or one
        with a target outside them, fails here."""
        writes, unknown = install_writes((HERE / "root-block.sh").read_text())
        self.assertEqual(unknown, [], "a write the gate does not know")
        self.assertGreater(len(writes), 30)
        gated, ci = ci_gated()
        for need in ("/private/etc", "/private/var/db/dslocal", "/private/var/db/derm-runner-undo.txt", "/usr/local",
                     "/Library/LaunchDaemons"):
            self.assertIn(need, gated)
        self.assertIn('find /Users -xdev -maxdepth 1 \\( -newer "$1" -o -cnewer "$1" \\) -print', ci)
        self.assertIn("find /private/tmp -maxdepth 1 \\( -name 'derm-runner-key.*' -o -name 'derm-runner-block.*' \\)", ci)
        outside = [(c, t) for c, ts in writes for t in ts if not gated_covers(gated, t)]
        self.assertEqual(outside, [])
        targets = {t for _, ts in writes for t in ts}
        for t in ("/usr/local/lib/derm-auto", "/private/etc/ssh/sshd_config.d/200-derm-runner.conf",
                  "/private/etc/sudoers.d/derm-runner", "/usr/local/etc/derm-auto/runner_keys", "/Users/derm-runner",
                  "/private/var/db/dslocal"):
            self.assertIn(t, targets)

    def test_a_new_write_target_outside_the_gate_fails(self):
        paste = (HERE / "root-block.sh").read_text()
        exit_line = '[ "$CHECK" = 1 ] && { check_only; exit $?; }'
        gated, _ = ci_gated()
        for line, why in (('printf x >/private/var/root/x', "outside"), ("launchctl bootstrap system /x", "unknown"),
                          ('install -m 0644 "$t/x" /opt/derm/x', "outside"), ("defaults write /x y z", "unknown")):
            with self.subTest(line=line):
                writes, unknown = install_writes(paste.replace(exit_line, exit_line + "\n" + line))
                outside = [t for _, ts in writes for t in ts if not gated_covers(gated, t)]
                self.assertTrue(unknown if why == "unknown" else outside, (writes[-3:], unknown))

    def test_rc5_the_reader_sees_inside_every_expansion_and_the_list_is_narrow(self):
        """Review round 32, RC-5: $( ) inside ${ } and $(( )), an unquoted
        here-document's body, <( ), uniq's output operand, date's operand
        and awk's "cmd" | getline. Each is a violation; the quoted forms and
        the plain reads are not."""
        paste = (HERE / "root-block.sh").read_text()
        bad = (': "${x:-$(mkdir /opt/a)}"', ": $(( $(touch /opt/b) + 1 ))", "cat <<EOF\n$(rm -f /opt/c)\nEOF",
               "cat <(touch /opt/d)", "cat >(touch /opt/d2)", "uniq /etc/hosts /opt/e", "date 0101000026",
               "uniq - /opt/e2",  # review round 33, RC-8: - is stdin, an operand
               """awk 'BEGIN { "touch /opt/f" | getline x }'""", ': "${x:-`mkdir /opt/g`}"')
        for line in bad:
            with self.subTest(line=line):
                self.assertTrue(check_violations(inject_into_host_key_names(paste, line))[0])
        good = ("cat <<'EOF'\n$(rm -f /opt/c)\nEOF", 'printf %s "${x:-none}"', ": $(( 1 + 2 ))", "uniq -c",
                "uniq /etc/hosts", "uniq -", "date -u +%H:%M:%S", "awk '{print $1}'")
        for line in good:
            with self.subTest(line=line):
                self.assertEqual(check_violations(inject_into_host_key_names(paste, line))[0], [])

    def test_rc6_the_trace_judges_every_path_of_a_call(self):
        """Review round 32, RC-6: symlink("/dev/null", <target>) was skipped
        as a write to /dev/null; link and rename likewise by their first path."""
        logs = {"/t/logs/writes.log"}
        for line in ('123 symlink("/dev/null", "/tmp/x/lnk") = 0',
                     '123 symlinkat("/dev/null", AT_FDCWD, "/tmp/x/lnk") = 0',
                     '123 link("/t/logs/writes.log", "/tmp/x/hard") = 0',
                     '123 rename("/t/logs/writes.log", "/etc/x") = 0',
                     '123 renameat2(AT_FDCWD, "/t/logs/writes.log", AT_FDCWD, "/etc/x", 0) = 0'):
            with self.subTest(line=line):
                self.assertEqual(traced_writes(line, logs), [line])
        # Review round 33, RC-9: a change to /dev/null itself, or a log moved
        # onto it, counts; the skip is for opening them only.
        for line in ('123 unlink("/dev/null") = -1 EACCES (Permission denied)', '123 chmod("/dev/null", 0777) = 0',
                     '123 renameat2(AT_FDCWD, "/t/logs/writes.log", AT_FDCWD, "/dev/null", 0) = 0',
                     '123 creat("/etc/x", 0644) = 3'):
            with self.subTest(line=line):
                self.assertEqual(traced_writes(line, logs), [line])
        for line in ('123 openat(AT_FDCWD, "/t/logs/writes.log", O_WRONLY|O_CREAT|O_APPEND, 0666) = 3',
                     '123 openat(AT_FDCWD, "/dev/null", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3',
                     '123 openat(AT_FDCWD, "/etc/hosts", O_RDONLY|O_CLOEXEC) = 3'):
            with self.subTest(line=line):
                self.assertEqual(traced_writes(line, logs), [])

    def test_rc7_install_writes_reads_the_functions_it_calls(self):
        """Review round 32, RC-7: a write inside a function defined before the
        exit and called after it (sudo_rules, random_password,
        sshd_readback) reaches the gated list."""
        paste = (HERE / "root-block.sh").read_text()
        gated, _ = ci_gated()
        for fn in ("sudo_rules", "random_password", "sshd_readback"):
            with self.subTest(fn=fn):
                head = fn + "() {\n"
                i = paste.index(head) + len(head)
                writes, unknown = install_writes(paste[:i] + "\tmkdir -p /opt/derm-x\n" + paste[i:])
                self.assertIn("/opt/derm-x", [t for _, ts in writes for t in ts])
                self.assertFalse(all(gated_covers(gated, t) for _, ts in writes for t in ts))

    def test_rc1_the_trace_runs_where_ci_asks_for_it(self):
        """CI's Linux job installs strace and sets DERM_TEST_STRACE=1, so the
        trace cannot be skipped there unnoticed."""
        if os.environ.get("DERM_TEST_STRACE") == "1":
            self.assertTrue(STRACE, "DERM_TEST_STRACE=1 and no strace")
        wf = (HERE.parents[2] / ".github/workflows/ci.yml").read_text()
        self.assertIn("sudo apt-get install -y strace", wf)
        self.assertIn("DERM_TEST_STRACE=1 python3 -m unittest discover -s scripts/auto/mac -p 'test_*.py'", wf)

    @unittest.skipUnless(STRACE, "needs strace (Linux)")
    def test_rc1_the_trace_sees_a_write_tried_by_full_path(self):
        _, log = self.run_check(inject='/bin/chgrp nogroup "$HOME" 2>/dev/null; /usr/bin/touch "$TMPDIR/t"')
        self.assertIn("traced: ", log)
        self.assertRegex(log, r"traced: .*chown")
        self.assertIn("changed: ", log)

    def test_no_write_is_reachable_in_check_mode_by_run(self):
        p, log = self.run_check()
        self.assertEqual(log, "", p.stdout + p.stderr)
        self.assertEqual(p.stdout.splitlines()[0], FIRST_LINE)
        p, log = self.run_check(mode="install")
        self.assertNotEqual(log, "", "the stand-ins see the real block's writes")

    def test_rc1_each_of_the_reviewers_six_writes_fails_the_run_test(self):
        for line in SIX_WRITES:
            with self.subTest(line=line):
                self.assertTrue(self.writes_seen(line), "not seen: " + line)

    def test_it_prints_each_value_in_a_fixed_order_with_no_secret(self):
        p, _ = self.run_check()
        got = self.lines(p.stdout)
        for line in got:
            self.assertRegex(line, r"^(pass|stop|skip) [a-z0-9_.]+: \S")
        keys = []
        for line in got:
            k = line.split(" ", 2)[1][:-1]
            if k not in keys:
                keys.append(k)
        want = ["mode", "uid", "os", "macos_version", "macos_build", "darwin_release", "arch", "rig_key", "rig_addr",
                "floor_gb", "tool", "lim", "perl_version", "inventory_before_sha256", "inventory", "derm_runner", "free_id",
                "access_ssh_group", "access_ssh_member", "access_ssh_nested", "remote_login", "folder", "root_only",
                "sshd_version", "sshd_config_sha256", "sshd_layout", "host_key", "sshd_t", "sshd_g", "sudo_version",
                "visudo_c", "admin", "sudo_l_admin",
                "free_gb", "inventory_after_sha256", "inventory_unchanged", "check"]
        self.assertEqual([k for k in keys if k in want], [k for k in want if k in keys])
        for k in ("mode", "uid", "macos_version", "rig_key", "inventory_unchanged", "check"):
            self.assertIn(k, keys)
        self.assertNotIn(KEY.split()[1], p.stdout)  # no key material
        self.assertIn("pass rig_key: 256 SHA256:Zm9vYmFy (ED25519)", got)
        self.assertIn("pass inventory_unchanged: yes", got)
        self.assertEqual(got[-1], "pass check: done, 0 not read; nothing changed")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_fix3_the_check_prints_both_sudo_rule_names_and_passes(self):
        """Fix round 3 (R1): the runner's rule (mac-runner) and its earlier
        name (derm-runner), each read; on this host neither is there."""
        p, writes = self.run_check()
        self.assertIn("pass sudoers_rule: /private/etc/sudoers.d/mac-runner absent", p.stdout)
        self.assertIn("pass sudoers_old: /private/etc/sudoers.d/derm-runner absent", p.stdout)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(writes, "")

    def test_with_no_host_keys_sshd_is_not_read_and_the_last_line_counts_it(self):
        """The driver, on 84b59d32: a Mac that never had Remote Login on may
        have no ssh_host_* files. Then sshd -t and -T are not run (sshd exits
        on no host keys, OpenSSH 10.3p1 sshd.c:1670-1673), nothing writes a
        key to read them, and the skipped read is "skip", counted on the last
        line. It is not a stop: the block makes the keys in step 5."""
        p, log = self.run_check(host_keys=False)
        got = self.lines(p.stdout)
        self.assertEqual(log, "")
        self.assertEqual([x for x in got if x.split(" ", 2)[1].startswith("sshd_t")],
                         ["skip sshd_t: not read: no host keys yet; the block makes them in step 5 with ssh-keygen -A "
                          "and reads sshd back in step 8"])
        said = self.sshd_log.read_text() if self.sshd_log.exists() else ""
        # sshd -G is read always (review round 31, RC-4); -t and -T are not.
        self.assertEqual([x for x in said.splitlines() if x.split()[1:2] not in (["-V"], ["-G"])], [])
        self.assertEqual(got[-1], "pass check: done, 1 not read: sshd_t; nothing changed")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        fn = (HERE / "block-body.sh").read_text().split("check_only() {", 1)[1].split("\n}\n", 1)[0]
        fn = re.sub(r'"[^"$\n]*"', '""', fn)  # message text, with no $( ) in it, is not run
        self.assertNotIn("ssh-keygen -A", fn)
        self.assertNotRegex(fn, r"sshd -T[^\n]* -h|sshd -h|ssh-keygen -t")

    def test_rc4_sshd_g_is_read_with_no_host_keys_and_marked_not_the_blocks_read(self):
        """Review round 31, RC-4: sshd -G -T -C prints the parsed configuration
        before host keys are loaded (OpenSSH 10.3p1 sshd.c:1566-1567, before
        :1670-1673), so with no host keys it alone shows sshd's keyword case
        and values. It is not what the block reads (step 8 reads -T)."""
        for keys in (False, True):
            with self.subTest(host_keys=keys):
                p, log = self.run_check(host_keys=keys)
                got = self.lines(p.stdout)
                self.assertEqual(log, "")
                self.assertIn("pass sshd_g: user=root,host=100.101.102.103,addr=100.101.102.103 "
                              "(sshd -G -T: parsed without host keys; not what the block reads)", got)
                self.assertIn("pass sshd_g.keyword_case: lower", got)
                self.assertIn("pass sshd_g.port: 22", got)
                self.assertIn("pass sshd_g.usepam: yes", got)
                self.assertIn("sshd -G -T -C user=root,host=100.101.102.103,addr=100.101.102.103", self.sshd_log.read_text())
                self.assertEqual(p.returncode, 0)
        p, _ = self.run_check(env={"SSHD_G": "fail"})
        got = self.lines(p.stdout)
        self.assertIn("skip sshd_g: sshd -G -T -C did not answer with a configuration; not what the block reads", got)
        self.assertEqual(got[-1], "pass check: done, 1 not read: sshd_g; nothing changed")

    def test_perl_version_is_usr_bin_perl_s_own(self):
        """The driver: Tony's 27.2.1 has /usr/bin/perl v5.34.1, while CI's
        `perl -v` may be Homebrew's. The check prints /usr/bin/perl's, which
        lim runs, and CI's versions step prints both."""
        p, _ = self.run_check()
        got = [x for x in self.lines(p.stdout) if x.startswith("pass perl_version: ")]
        self.assertEqual(len(got), 1)
        self.assertRegex(got[0], r"^pass perl_version: v5\.[0-9]+\.[0-9]+$")
        wf = (HERE.parents[2] / ".github/workflows/ci.yml").read_text()
        self.assertIn("/usr/bin/perl -v | sed -n 2p", wf)

    def test_rc3_sshd_config_s_sha256_is_its_own_key(self):
        p, _ = self.run_check()
        got = [x for x in self.lines(p.stdout) if x.startswith("pass sshd_config_sha256: ")]
        self.assertEqual(len(got), 1)
        self.assertRegex(got[0], r"^pass sshd_config_sha256: ([0-9a-f]{64}|absent)$")

    def test_with_host_keys_sshd_is_read(self):
        p, _ = self.run_check(host_keys=True)
        got = self.lines(p.stdout)
        self.assertIn("pass sshd_t: user=root,host=100.101.102.103,addr=100.101.102.103", got)
        self.assertIn("pass sshd_t.port: 22", got)
        self.assertIn("sshd -T -C user=root,host=100.101.102.103,addr=100.101.102.103", self.sshd_log.read_text())
        self.assertFalse([x for x in got if x.startswith("skip ")])
        self.assertEqual(got[-1], "pass check: done, 0 not read; nothing changed")

    def test_each_line_of_a_read_is_one_key_value_line(self):
        """ck_lines, for reads of many lines (sshd -T's own words, visudo -c):
        no empty value and no leading blank, whatever the read printed (CI run
        49232115743 on a Mac, whose real host keys took the check to sshd_t's
        failure text, "  sshd -T alone: ...")."""
        body = (HERE / "block-body.sh").read_text()
        fn = body[body.index("ck_lines() {"):]
        fn = fn[:fn.index("\n}\n") + 3]
        p = subprocess.run(["bash", "-c", fn + "ck_lines k; printf '\\n' | ck_lines e"],
                           input="  sshd -T alone: exit 0\n\n\tx y \n   \n", capture_output=True, text=True)
        self.assertEqual(p.stdout.splitlines(), ["pass k: sshd -T alone: exit 0", "pass k: x y ", "pass e: (none)"])

    def test_a_read_the_block_refuses_on_stops_the_check_with_the_same_text(self):
        body = (HERE / "block-body.sh").read_text()
        # The last field is the text as the install path writes it, after the check's exit.
        install = body.split('[ "$CHECK" = 1 ] && { check_only; exit $?; }', 1)[1]
        cases = (
            ({"SW_VERSION": "25.6"}, "macos_version", "written for macOS 26 and 27, this is 25.6",
             'stop "written for macOS 26 and 27, this is $(sw_vers -productVersion)"'),
            ({"RL": "You need administrator access to run this tool... exiting!"}, "remote_login",
             "systemsetup -getremotelogin does not answer", 'stop "systemsetup -getremotelogin does not answer'),
            ({"NESTED": "ABCDEFAB-0000"}, "access_ssh_nested", "Remote Login allows a group (NestedGroups)",
             'stop "Remote Login allows a group (NestedGroups)'),
        )
        for env, key, text, src in cases:
            with self.subTest(key=key):
                p, log = self.run_check(env)
                self.assertEqual(p.returncode, 1)
                self.assertEqual(log, "")
                line = next(x for x in self.lines(p.stdout) if x.startswith("stop %s: " % key))
                self.assertIn("[the block would stop: %s" % text, line)
                self.assertIn(src, install)
                self.assertIn("STOPPED: ", p.stderr)
                self.assertTrue(self.lines(p.stdout)[-1].startswith("stop check: STOPPED: "))

    def test_condition_1_an_inventory_that_changed_stops_with_changed(self):
        p, log = self.run_check({"CHANGE": "1"})
        self.assertEqual(p.returncode, 1)
        self.assertIn("stop inventory_unchanged: no [the block would stop: changed]", self.lines(p.stdout))

    def test_the_ci_runs_the_check_first_and_keeps_its_output(self):
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        self.assertIn("-e \"s|^MODE=.*|MODE='check'|\"", ci)
        self.assertIn("-e \"s|^MODE=.*|MODE='install'|\"", ci)
        check = ci.index('/bin/bash "$S/block-check.sh"')
        self.assertLess(check, ci.index('log "the block, first run"'))
        self.assertIn('grep -qx "pass inventory_unchanged: yes" "$S/check.out"', ci)
        self.assertIn("grep -qxE 'pass check: done, [0-9]+ not read(: [a-z0-9_. ]+)?; nothing changed' \"$S/check.out\"", ci)
        self.assertIn('[ "$(inventory)" = "$inv_check" ]', ci)
        self.assertIn('cp "$S/check.out" "$REPO_TOP/block-check.txt"', ci)
        # Review round 31, RC-1 (c): on the Mac, nothing under these changed.
        self.assertIn('touch "$S/check.marker"', ci)
        self.assertLess(ci.index('touch "$S/check.marker"'), check)
        # The driver, after run 49254264895: gated places only, from the
        # install path's own writes (test_ci_gates_every_place_...).
        self.assertIn('hits=$(gated_changed "$S/check.marker")', ci)
        self.assertLess(check, ci.index('hits=$(gated_changed "$S/check.marker")'))
        self.assertIn('GATED HIT IN A CONTROL WINDOW', ci)
        # Review round 32, RC-7 (a): the kernel's file trace (fs_usage, as
        # root) sees a temp file made and removed in the window, checked by
        # a probe first; (b): a find error on a gated place fails the step.
        self.assertIn("/usr/bin/fs_usage -e -w -f pathname", ci)  # -e: not fs_usage itself (round 33)
        # Review round 33, RC-10: the probes are made inside the check's own
        # fs_usage session, at its start and at its end, and both must show,
        # with sshd_config (which the check reads) between them; an overrun
        # or a ktrace error fails.
        start = ci.index('fsu_start "$S/fsu.check"')
        self.assertLess(start, ci.index("fsu_probe start"))
        self.assertLess(ci.index("fsu_probe start"), check)
        self.assertLess(check, ci.index("fsu_probe end"))
        self.assertLess(ci.index("fsu_probe end"), ci.index("fsu_stop", check))
        self.assertIn("buffer overrun", ci)
        self.assertIn("etc/ssh/sshd_config", ci[check:])
        self.assertNotIn('fsu_start "$S/fsu.probe"', ci)
        # Review round 34, RC-11: say only what fs_usage shows. It leaves out
        # a default list of processes and drops events whose path it cannot
        # resolve, without a line; it reports only buffer overruns.
        self.assertNotIn("names every path any process touches", ci)
        self.assertNotIn("traced the whole check", ci)
        self.assertIn("traced from before to after the check", ci)
        self.assertIn("fs_usage leaves out sh, zsh, csh, tcsh, sshd, Terminal, telnet, telnetd and rlogind", ci)
        self.assertIn("drops an event whose path it cannot resolve", ci)
        self.assertIn('fs_usage saw the block\'s temp names in the check\'s window', ci)
        gated_fn = ci[ci.index("gated_changed() {"):]
        gated_fn = gated_fn[:gated_fn.index("\n}\n")]
        self.assertNotIn("2>/dev/null", gated_fn)
        self.assertIn("a find on a gated place failed", ci)
        wf = (HERE.parents[2] / ".github/workflows/ci.yml").read_text()
        self.assertIn("name: block-check-${{ matrix.image }}", wf)
        self.assertIn("path: block-check.txt", wf)


class Compare(unittest.TestCase):
    """scripts/auto/mac/check-compare.py: two check outputs, key by key."""

    def run_compare(self, a, b):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a").write_text(a)
            Path(d, "b").write_text(b)
            p = subprocess.run(["python3", "-I", str(HERE / "check-compare.py"), f"{d}/a", f"{d}/b"],
                               capture_output=True, text=True)
        return p

    def test_equal_differ_and_only_in_one_and_the_left_out_keys(self):
        a = ("derm-runner check: read-only; nothing is changed\npass macos_version: 27.0.1\npass sshd_version: OpenSSH_10.3p1\n"
             "pass host_key: /private/etc/ssh/ssh_host_ed25519_key\npass free_gb: 400\npass inventory: == users\n"
             "pass sudo_version: Sudo version 1.9.17p2\n")
        b = ("pass macos_version: 27.2.1\npass sshd_version: OpenSSH_10.3p1\npass free_gb: 12\npass inventory: tony 501\n"
             "pass sudo_version: Sudo version 1.9.17p2\nstop remote_login: unreadable [the block would stop: x]\n")
        p = self.run_compare(a, b)
        out = p.stdout.splitlines()
        self.assertIn("equal sshd_version: pass OpenSSH_10.3p1", out)
        self.assertIn("equal sudo_version: pass Sudo version 1.9.17p2", out)
        self.assertIn("differ macos_version: pass 27.0.1 | pass 27.2.1", out)
        self.assertIn("only-a host_key: pass /private/etc/ssh/ssh_host_ed25519_key", out)
        self.assertIn("only-b remote_login: stop unreadable [the block would stop: x]", out)
        self.assertFalse([x for x in out if (" free_gb:" in x or " inventory:" in x) and not x.startswith("left out ")])
        self.assertIn("left out free_gb: free space differs from Mac to Mac", out)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.run_compare(a, a).returncode, 0)

    def test_rc3_what_is_compared_what_is_expected_to_differ_and_what_is_left_out(self):
        """Review round 31, RC-3."""
        a = ("pass floor_gb: 0\npass rig_key: 256 SHA256:aaa (ED25519)\npass rig_addr: 100.64.0.1\n"
             "pass remote_login: On\npass sshd_config_sha256: 9cf7\npass host_key: /private/etc/ssh/ssh_host_ed25519_key\n"
             "pass sshd_t.allowusers: (none)\npass sshd_g.allowusers: (none)\npass sshd_g.keyword_case: lower\n"
             "pass visudo_c: /private/etc/sudoers: parsed OK\npass visudo_c: /private/etc/sudoers.d/runner: parsed OK\n"
             "pass check: done, 0 not read; nothing changed\n")
        b = ("pass floor_gb: 23\npass rig_key: 256 SHA256:bbb (ED25519)\npass rig_addr: 100.101.102.103\n"
             "pass remote_login: Off\npass sshd_config_sha256: 9cf7\npass host_key: (none)\n"
             "pass sshd_t.allowusers: (none)\npass sshd_g.allowusers: tony\npass sshd_g.keyword_case: mixed\n"
             "pass visudo_c: /private/etc/sudoers: parsed OK\npass check: done, 1 not read: sshd_t; nothing changed\n")
        p = self.run_compare(a, b)
        out = p.stdout.splitlines()
        self.assertIn("equal sshd_t.allowusers: pass (none)", out)
        self.assertIn("differ sshd_g.allowusers: pass (none) | pass tony", out)
        self.assertIn("differ sshd_g.keyword_case: pass lower | pass mixed", out)
        self.assertIn("equal sshd_config_sha256: pass 9cf7", out)
        self.assertIn("expected-differ remote_login: pass On | pass Off "
                      "(Remote Login is On on the CI runners; a Mac where it was never on reads Off)", out)
        self.assertIn("expected-differ host_key: pass /private/etc/ssh/ssh_host_ed25519_key | pass (none) "
                      "(the runners have host keys; a Mac where Remote Login was never on may have none)", out)
        self.assertTrue([x for x in out if x.startswith("expected-differ visudo_c: ") and
                         x.endswith("(the runners have sudoers.d/anka and runner)")], out)
        self.assertIn("expected-differ check: pass done, 0 not read; nothing changed | pass done, 1 not read: sshd_t; "
                      "nothing changed (it counts the reads not made; see not-read)", out)
        self.assertFalse([x for x in out if x.split(" ", 2)[1] in ("floor_gb:", "rig_key:", "rig_addr:")], out)
        self.assertIn("left out floor_gb: CI runs with FLOOR_GB 0, Tony with 10", out)
        self.assertIn("left out rig_key: checked against the rig, not CI: it must equal "
                      "ssh-keygen -lf <the rig key>.pub on the rig", out)
        self.assertIn("left out rig_addr: checked against the rig, not CI: it must equal tailscale ip -4 on the rig", out)
        self.assertEqual(p.returncode, 1)  # sshd_g's two differ lines
        same = b.replace("tony", "(none)").replace("mixed", "lower")
        self.assertEqual(self.run_compare(a, same).returncode, 0, self.run_compare(a, same).stdout)
        stopped = same.replace("pass check: done, 1 not read: sshd_t; nothing changed", "stop check: STOPPED: x")
        q = self.run_compare(a, stopped)
        self.assertIn("differ check: pass done, 0 not read; nothing changed | stop STOPPED: x", q.stdout.splitlines())
        self.assertEqual(q.returncode, 1)

    def test_perl_version_is_compared_and_expected_equal(self):
        """The driver: /usr/bin/perl is v5.34.1 on Tony's 27.2.1 and on both
        CI images (run 49254264895); a difference counts and says so."""
        a = "pass perl_version: v5.34.1\n"
        p = self.run_compare(a, a)
        self.assertIn("equal perl_version: pass v5.34.1", p.stdout.splitlines())
        self.assertEqual(p.returncode, 0)
        q = self.run_compare(a, "pass perl_version: v5.30.3\n")
        self.assertIn("differ perl_version: pass v5.34.1 | pass v5.30.3 (expected equal: /usr/bin/perl, which lim "
                      "runs, is v5.34.1 on Tony's 27.2.1 and on both CI images)", q.stdout.splitlines())
        self.assertEqual(q.returncode, 1)

    def test_a_read_not_made_on_one_mac_is_named_with_the_keys_that_depend_on_it(self):
        ci = ("pass sshd_version: OpenSSH_10.3p1\npass sshd_t: user=runner,host=100.64.0.1,addr=100.64.0.1\n"
              "pass sshd_t.keyword_case: lower\npass sshd_t.port: 22\npass sshd_t.usepam: yes\n"
              "pass check: done, 0 not read; nothing changed\n")
        tony = ("pass sshd_version: OpenSSH_10.5p1\nskip sshd_t: not read: no host keys yet; the block makes them in "
                "step 5 with ssh-keygen -A and reads sshd back in step 8\n"
                "pass check: done, 1 not read: sshd_t; nothing changed\n")
        p = self.run_compare(ci, tony)
        out = p.stdout.splitlines()
        self.assertIn("not-read sshd_t: not read on this Mac (b); the keys that depend on it, read only in a: "
                      "sshd_t.keyword_case, sshd_t.port, sshd_t.usepam", out)
        self.assertFalse([x for x in out if x.startswith(("only-a sshd_t", "differ sshd_t", "only-b sshd_t"))], out)
        self.assertIn("differ sshd_version: pass OpenSSH_10.3p1 | pass OpenSSH_10.5p1", out)
        self.assertEqual(p.returncode, 1)
        same = self.run_compare(tony, tony.replace("OpenSSH_10.5p1", "OpenSSH_10.3p1"))
        self.assertIn("not-read sshd_t: not read on this Mac (a and b); the keys that depend on it: (none read)",
                      same.stdout.splitlines())
        flipped = self.run_compare(tony.replace("10.5p1", "10.3p1"), ci).stdout.splitlines()
        self.assertIn("not-read sshd_t: not read on this Mac (a); the keys that depend on it, read only in b: "
                      "sshd_t.keyword_case, sshd_t.port, sshd_t.usepam", flipped)
        self.assertEqual(self.run_compare(ci, ci.replace("sshd_t.port: 22", "sshd_t.port: 2222")).returncode, 1)


# Fix round 3 (R1, the driver; g2a_bridge_fix2_review.md): derm's root copy
# refuses an install while /private/etc/sudoers.d holds a derm-* file that
# is not derm-<person> (root_cmd.rs other_rules), and the runner's rule was
# /private/etc/sudoers.d/derm-runner (run m-20261219-0142). The runner's
# rule moves to a name outside derm's: mac-runner, with no "." and no
# trailing "~", which sudo's includedir skips (sudoers(5); sudo toke.l
# read_dir_files). The new rule is in place before the old one goes, and the
# old one goes only when it is the block's own earlier rule.
OWN_OLD_RULE = (
    "# The Mac runner (derm G2a): root steps of /usr/local/lib/derm-auto/steps.list. Removed by its undo.\n"
    'Defaults:derm-runner env_reset, !setenv, secure_path="/usr/bin:/bin:/usr/sbin:/sbin"\n'
    f'derm-runner ALL=(root) NOPASSWD: sha256:{"0" * 64} /usr/local/lib/derm-auto/steps/undo ""\n'
    f'derm-runner ALL=(root) NOPASSWD: sha256:{"1" * 64} /usr/local/lib/derm-auto/steps/g2a-bridge ""\n'
)
# Each logs the call and whether the new rule (NEWP) and the old one (OLDP)
# exist at that moment, then does the real thing.
RULE_LOGGER = (
    '#!/bin/sh\nn=0; o=0; [ -e "$NEWP" ] && n=1; {{ [ -e "$OLDP" ] || [ -L "$OLDP" ]; }} && o=1\n'
    'echo "{name} $* new=$n old=$o" >>"$RLOG"\n'
)


class RuleName(unittest.TestCase):
    def block_var(self, text, name):
        m = re.search(rf"(?m)^{name}=(\S+)$", text)
        self.assertIsNotNone(m, name)
        return m[1]

    def test_fix3_the_runners_rule_is_named_outside_derms_names(self):
        body = (HERE / "block-body.sh").read_text()
        undo = (HERE / "steps/undo").read_text()
        for text in (body, undo):
            new = self.block_var(text, "SUDOERS")
            self.assertEqual(new, "/private/etc/sudoers.d/mac-runner")
            name = new.rsplit("/", 1)[1]
            self.assertFalse(name.startswith("derm-"), name)
            self.assertNotIn(".", name)
            self.assertFalse(name.endswith("~"), name)
            self.assertEqual(self.block_var(text, "OLD_SUDOERS"), "/private/etc/sudoers.d/derm-runner")
        # The temporary name has a ".", so sudo never reads it half written.
        self.assertIn('>"$SUDOERS.new"', body)
        # No write of the block makes a derm-* file in sudoers.d: only rm
        # names one, the old rule.
        writes, _ = install_writes((HERE / "root-block.sh").read_text())
        made = [(c, t) for c, ts in writes for t in ts
                if t and t.startswith("/private/etc/sudoers.d/") and t.rsplit("/", 1)[1].startswith("derm-")
                and not c.startswith("rm ")]
        self.assertEqual(made, [])
        targets = {t for _, ts in writes for t in ts}
        self.assertIn("/private/etc/sudoers.d/mac-runner", targets)
        # The undo never removes the old name unconditionally.
        self.assertNotIn("rm -f /private/etc/sudoers.d/derm-runner\n", undo)
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        self.assertIn("as_runner /bin/test -r /private/etc/sudoers.d/mac-runner", ci)
        self.assertIn("rm -f /private/etc/sudoers.d/mac-runner /private/etc/sudoers.d/derm-runner", ci)

    def run_lib(self, d, script, **env):
        b = Path(d, "bin")
        b.mkdir(exist_ok=True)
        Path(b, "ls").write_text(FAKE_LS)
        Path(b, "ls").chmod(0o755)
        p = subprocess.run(["/bin/sh", "-c", f". {LIB}; {script}"], capture_output=True, text=True, timeout=30,
                           env={"PATH": f"{b}:/usr/bin:/bin", "LC_ALL": "C", **env})
        return p.returncode, p.stdout + p.stderr

    def test_fix3_runner_old_rule_takes_the_blocks_own_form_alone(self):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.realpath(t)
            f = Path(d, "derm-runner")
            f.write_text(OWN_OLD_RULE)
            run = f'runner_old_rule "{f}" && echo own || echo not'
            self.assertEqual(self.run_lib(d, run), (0, "own\n"))
            lines = OWN_OLD_RULE.splitlines(True)
            bad = {
                "a rule for ALL": OWN_OLD_RULE + "derm-runner ALL=(ALL) NOPASSWD: ALL\n",
                "another user": OWN_OLD_RULE.replace("derm-runner ALL", "tony ALL", 1),
                "a program elsewhere": OWN_OLD_RULE.replace("/usr/local/lib/derm-auto/steps/undo", "/bin/sh"),
                "an argument": OWN_OLD_RULE.replace('steps/undo ""', "steps/undo *"),
                "a short digest": OWN_OLD_RULE.replace("0" * 64, "0" * 63),
                "no digest": OWN_OLD_RULE.replace(f'sha256:{"0" * 64} ', ""),
                "another Defaults": OWN_OLD_RULE.replace("!setenv", "setenv"),
                "another comment": "# x\n" + "".join(lines[1:]),
                "no rule lines": "".join(lines[:2]),
                "a trailing blank": OWN_OLD_RULE.replace('undo ""\n', 'undo "" \n'),
                "a carriage return": OWN_OLD_RULE.replace('undo ""\n', 'undo ""\r\n'),
                "an include": OWN_OLD_RULE + "@includedir /tmp\n",
                "empty": "",
            }
            for why, text in bad.items():
                with self.subTest(why):
                    f.write_text(text)
                    self.assertEqual(self.run_lib(d, run), (0, "not\n"))
            f.write_text(OWN_OLD_RULE)
            for env in ({"FAKE_OTHER": str(f)}, {"FAKE_WRITE": str(f)}, {"FAKE_WRITE": d}):
                with self.subTest(env=env):
                    self.assertEqual(self.run_lib(d, run, **env), (0, "not\n"))
            f.unlink()
            Path(d, "real").write_text(OWN_OLD_RULE)
            f.symlink_to(Path(d, "real"))
            with self.subTest("a link to the own form"):
                self.assertEqual(self.run_lib(d, run), (0, "not\n"))
            f.unlink()
            with self.subTest("absent"):
                self.assertEqual(self.run_lib(d, run), (0, "not\n"))

    def step6(self, d, old=None, link=False, visudo_cf=0, **env):
        """Block step 6 as written, in a folder of the test's own, with the
        lib's functions and stand-ins that log each call with the state of
        both rule files. Returns (exit, output, log, new path, old path)."""
        body = (HERE / "block-body.sh").read_text()
        a = body.index('step "6: sudo"')
        z = body.index("# 7. Remote Login")
        part = body[a:z]
        sd = Path(d, "sudoers.d")
        sd.mkdir()
        lib_ = Path(d, "auto")
        (lib_ / "steps").mkdir(parents=True)
        for n in ("undo", "g2a-bridge"):
            (lib_ / "steps" / n).write_text(f"#!/bin/sh\n# {n}\n")
        (lib_ / "steps.list").write_text(
            f"undo root {lib_}/steps/undo\nmacinfo runner {lib_}/steps/macinfo\ng2a-bridge root {lib_}/steps/g2a-bridge\n")
        new, oldp = sd / "mac-runner", sd / "derm-runner"
        if old is not None:
            if link:
                Path(d, "elsewhere").write_text(old)
                oldp.symlink_to(Path(d, "elsewhere"))
            else:
                oldp.write_text(old)
        b = Path(d, "bin")
        b.mkdir()
        Path(b, "ls").write_text(FAKE_LS)
        for name, tail in (("rm", 'exec /bin/rm "$@"\n'), ("mv", 'exec /bin/mv "$@"\n'),
                           ("chown", "exit 0\n"), ("chmod", 'exec /bin/chmod "$@"\n'),
                           ("visudo", 'case "$1" in -cf) exit "${VISUDO_CF:-0}" ;; esac\nexit 0\n')):
            # FAIL_<name>=1 makes that stand-in fail (after logging the call).
            fail = f'[ "${{FAIL_{name}:-0}}" = 1 ] && exit 1\n'
            Path(b, name).write_text(RULE_LOGGER.format(name=name) + fail + tail)
        for x in b.iterdir():
            x.chmod(0o755)
        rlog = Path(d, "rules.log")
        script = (f"set -u\n. {LIB}\nstop() {{ echo \"STOP: $*\"; exit 1; }}\nstep() {{ :; }}\n"
                  f"R=derm-runner LIB={lib_} SUDOERS={new} OLD_SUDOERS={oldp}\n{part}echo END\n")
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                           env={"PATH": f"{b}:/usr/bin:/bin", "LC_ALL": "C", "RLOG": str(rlog), "NEWP": str(new),
                                "OLDP": str(oldp), "VISUDO_CF": str(visudo_cf), **env})
        log = rlog.read_text() if rlog.exists() else ""
        return p.returncode, p.stdout + p.stderr, log, new, oldp

    def test_fix3_the_new_rule_is_in_place_before_the_old_one_goes(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out, log, new, oldp = self.step6(os.path.realpath(t), old=OWN_OLD_RULE)
            self.assertEqual(rc, 0, out)
            self.assertIn("END", out)
            self.assertTrue(new.is_file())
            self.assertFalse(oldp.exists() or oldp.is_symlink(), "the block's own earlier rule is still there")
            rules = new.read_text().splitlines()
            self.assertEqual(len([x for x in rules if x.startswith("derm-runner ALL=(root) NOPASSWD: sha256:")]), 2)
            calls = log.splitlines()
            # Never a moment with no rule: at every call one of them is there.
            for c in calls:
                self.assertFalse(c.endswith("new=0 old=0"), log)
            cf = next(i for i, c in enumerate(calls) if c.startswith(f"visudo -cf {new}.new "))
            mv = next(i for i, c in enumerate(calls) if c.startswith(f"mv -f {new}.new {new} "))
            rm = next(i for i, c in enumerate(calls) if c.startswith("rm ") and str(oldp) in c)
            self.assertLess(cf, mv)
            self.assertLess(mv, rm)
            self.assertTrue(calls[rm].endswith("new=1 old=1"), calls[rm])
            # sudo's whole configuration is checked with the new rule in, and
            # again once the old one is out.
            self.assertTrue(any(c.startswith("visudo -c new=1 old=1") for c in calls[mv:rm]), log)
            self.assertTrue(any(c.startswith("visudo -c new=1 old=0") for c in calls[rm:]), log)
            self.assertIn(f"removed the runner's earlier rule {oldp}", out)
            self.assertNotIn("LEFT", out)

    def test_fix3_an_old_rule_that_is_not_the_blocks_own_is_left_and_said(self):
        foreign = "derm-runner ALL=(ALL) NOPASSWD: ALL\n"
        for name, kw in (("foreign text", {"old": foreign}), ("a link to the own form", {"old": OWN_OLD_RULE, "link": True}),
                         ("not root's", {"old": OWN_OLD_RULE, "other": True})):
            with self.subTest(name), tempfile.TemporaryDirectory() as t:
                d = os.path.realpath(t)
                other = kw.pop("other", False)
                env = {"FAKE_OTHER": f"{d}/sudoers.d/derm-runner"} if other else {}
                rc, out, log, new, oldp = self.step6(d, **kw, **env)
                self.assertEqual(rc, 0, out)
                self.assertTrue(new.is_file())
                self.assertTrue(oldp.exists() or oldp.is_symlink())
                self.assertEqual(oldp.read_text(), kw["old"])
                self.assertNotIn(f"rm -f -- {oldp}", log)
                self.assertIn(f"LEFT {oldp}: it is not this block's own earlier rule", out)
                self.assertIn("derm's install refuses while it is there", out)
        # Said again just before the block's last line, so it is not missed.
        body = (HERE / "block-body.sh").read_text()
        warn = body.index('[ "$old_rule" = left ] && echo "derm-runner block: WARNING: LEFT $OLD_SUDOERS')
        self.assertLess(body.index('step "8: read back"'), warn)
        self.assertLess(warn, body.index('echo "derm-runner block: done"'))

    def test_fix3_no_old_rule_nothing_about_it(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out, log, new, oldp = self.step6(os.path.realpath(t))
            self.assertEqual(rc, 0, out)
            self.assertTrue(new.is_file())
            self.assertNotIn("earlier rule", out)
            self.assertNotIn(str(oldp), log)

    def test_fix3_a_rule_visudo_refuses_never_replaces_the_old_one(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out, log, new, oldp = self.step6(os.path.realpath(t), old=OWN_OLD_RULE, visudo_cf=1)
            self.assertEqual(rc, 1, out)
            self.assertIn("STOP: visudo -cf refuses the rule", out)
            self.assertFalse(new.exists())
            self.assertFalse(Path(f"{new}.new").exists())
            self.assertEqual(oldp.read_text(), OWN_OLD_RULE)

    def test_fix4_a_failed_chown_chmod_or_mv_stops_with_the_old_rule_in_place(self):
        # Review L1 (fix round 3): a failed chown, chmod or mv in step 6 went
        # on, removed the old rule and said "removed": no rule at all.
        for name in ("mv", "chown", "chmod"):
            with self.subTest(name), tempfile.TemporaryDirectory() as t:
                rc, out, log, new, oldp = self.step6(os.path.realpath(t), old=OWN_OLD_RULE, **{f"FAIL_{name}": "1"})
                self.assertEqual(rc, 1, out)
                self.assertIn("STOP: the rule could not be put in place", out)
                self.assertNotIn("END", out)
                self.assertNotIn("removed the runner's earlier rule", out)
                self.assertEqual(oldp.read_text(), OWN_OLD_RULE)
                self.assertFalse(new.exists())
                self.assertFalse(Path(f"{new}.new").exists(), "the temporary rule is left behind")
                self.assertFalse([c for c in log.splitlines() if c.startswith("rm ") and str(oldp) in c], log)

    def undo_part(self, d, old=None, **env):
        undo = (HERE / "steps/undo").read_text()
        a = undo.index("# The runner's sudo rule")
        z = undo.index("rm -f /private/etc/ssh/sshd_config.d/200-derm-runner.conf")
        sd = Path(d, "sudoers.d")
        sd.mkdir()
        new, oldp = sd / "mac-runner", sd / "derm-runner"
        new.write_text("x\n")
        if old is not None:
            oldp.write_text(old)
        b = Path(d, "bin")
        b.mkdir()
        Path(b, "ls").write_text(FAKE_LS)
        Path(b, "visudo").write_text("#!/bin/sh\nexit 0\n")
        for x in b.iterdir():
            x.chmod(0o755)
        script = (f'. {LIB}\nleft=""\nnote() {{ left="$left\nLEFT: $*"; }}\n'
                  f"SUDOERS={new} OLD_SUDOERS={oldp}\n{undo[a:z]}printf '%s\\n' \"$left\"\n")
        p = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30,
                           env={"PATH": f"{b}:/usr/bin:/bin", "LC_ALL": "C", **env})
        return p.returncode, p.stdout + p.stderr, new, oldp

    def test_fix3_the_undo_removes_the_new_name_and_the_old_only_when_its_own(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out, new, oldp = self.undo_part(os.path.realpath(t), old=OWN_OLD_RULE)
            self.assertFalse(new.exists())
            self.assertFalse(oldp.exists())
            self.assertNotIn("LEFT", out)
        with tempfile.TemporaryDirectory() as t:
            rc, out, new, oldp = self.undo_part(os.path.realpath(t))
            self.assertFalse(new.exists())
            self.assertNotIn("LEFT", out)
        with tempfile.TemporaryDirectory() as t:
            foreign = "derm-runner ALL=(ALL) NOPASSWD: ALL\n"
            rc, out, new, oldp = self.undo_part(os.path.realpath(t), old=foreign)
            self.assertFalse(new.exists())
            self.assertEqual(oldp.read_text(), foreign)
            self.assertIn(f"LEFT: {oldp} is not the runner's own earlier rule; left as it is", out)

    def test_fix3_the_check_reports_both_names(self):
        body = (HERE / "block-body.sh").read_text()
        check = body[body.index("check_only() {"):body.index("# The inputs first")]
        self.assertIn('ck pass sudoers_rule "$SUDOERS ', check)
        for want in ("the block's own earlier rule: the install removes it once $SUDOERS is in place",
                     "NOT the block's own earlier rule: the install leaves it, and derm's install refuses while it "
                     "is there", '"$OLD_SUDOERS absent"'):
            self.assertIn(want, check)
        self.assertIn("sudoers_rule", (HERE / "check-compare.py").read_text())
        self.assertIn("sudoers_old", (HERE / "check-compare.py").read_text())

    def test_fix3_ci_swaps_a_planted_own_rule_and_leaves_a_foreign_one(self):
        ci = (HERE.parent / "ci/mac-runner.sh").read_text()
        first = ci.index('log "the block, first run"')
        second = ci.index('log "the block, second run"')
        third = ci.index('log "the block, third run"')
        sshd = ci.index('log "a private sshd on 2299"')
        self.assertLess(first, second)
        self.assertLess(second, third)
        self.assertLess(third, sshd)
        # After the first run: no derm-* file in sudoers.d that was not there before.
        self.assertIn("no derm-* file in sudoers.d after the block", ci[first:second])
        # Before the second: the block's own earlier rule, planted; after: gone, the new one there.
        self.assertIn("plant_old_rule", ci[first:second])
        self.assertIn("the second run removed the block's own earlier rule", ci[second:third])
        # Before the third: a rule that is not the block's own; after: still there and said.
        self.assertIn("the third run left a derm-runner rule that is not its own, and said so", ci[third:sshd])
        self.assertIn("rm -f /private/etc/sudoers.d/derm-runner", ci[third:sshd])


if __name__ == "__main__":
    unittest.main()
