"""A1's suite findings, round 2 (plans/parallel/auto_A1_suite2.md): one red
test per finding fixed in tests/vm, named by the finding. Each failed on
e8c09b4 before its fix; RF-2's covers a check e8c09b4 already has.

F-A1-6: r-20261204-2136 and r-20261205-0258-q2, r05q: derm refused Pi
because ".../pi-coding-agent/node_modules/isexe/LICENSE is uid 501's, not
root's". npm 9.2.0 (Ubuntu 26.04's) run as root keeps each tarball entry's
owner (pacote 15.0.7 passes tar.x no uid; tar 6.1.13 lib/unpack.js:172-174
then preserves the owner for root), and isexe 2.0.0's tarball entries are
501/20 (npm pack isexe@2.0.0; tar tv)."""

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import REPO

VM = REPO / "tests" / "vm"
STEPS = VM / "steps"
PROVISION = VM / "provision.sh"
PACKAGES = ("@anthropic-ai/claude-code", "@openai/codex", "@earendil-works/pi-coding-agent")
ROOT = os.geteuid() == 0


def code(path):
    text = path.read_text().replace("\\\n", " ")
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def packages_root(npm_root):
    return subprocess.run(["bash", "-c", 'source "$1"; harness_packages_root "$2"', "_", str(PROVISION), str(npm_root)],
                          capture_output=True, text=True, timeout=60)


def npm_tree(d):
    """The three packages as `npm install -g` lays them out, each with a file,
    a folder and a dependency."""
    root = Path(d) / "lib" / "node_modules"
    for p in PACKAGES:
        pkg = root / p
        (pkg / "node_modules" / "isexe").mkdir(parents=True)
        (pkg / "package.json").write_text("{}")
        (pkg / "node_modules" / "isexe" / "LICENSE").write_text("ISC")
    for x in [root.parent.parent, root.parent, *root.rglob("*")]:
        if x.is_dir():
            x.chmod(0o755)
    return root


class FA16PackagesRootsAlone(unittest.TestCase):
    @unittest.skipUnless(ROOT, "needs root: chown to 501 and back (cloud or CI's root-linux)")
    def test_f_a1_6_entries_of_another_uid_or_open_to_writes_are_put_right(self):
        with tempfile.TemporaryDirectory() as d:
            root = npm_tree(d)
            pi = root / "@earendil-works/pi-coding-agent"
            lic = pi / "node_modules/isexe/LICENSE"
            os.chown(lic, 501, 20)                       # as isexe 2.0.0's tarball
            os.chown(lic.parent, 501, 20)
            (pi / "node_modules").chmod(0o775)
            (root / "@openai/codex/package.json").chmod(0o666)
            # A link of another uid's, to a file outside the package: the link
            # is made root's, the file it names is left alone.
            outside = Path(d) / "outside"
            outside.write_text("x")
            os.chown(outside, 501, 20)
            outside.chmod(0o666)
            link = pi / "node_modules/.bin-link"
            link.symlink_to(outside)
            os.lchown(link, 501, 20)
            r = packages_root(root)
            self.assertEqual(r.returncode, 0, r.stderr)
            for p in PACKAGES:
                for x in [root / p, *(root / p).rglob("*")]:
                    st = x.lstat()
                    self.assertEqual((st.st_uid, st.st_gid), (0, 0), x)
                    if not stat.S_ISLNK(st.st_mode):
                        self.assertEqual(st.st_mode & 0o022, 0, x)
            st = outside.stat()
            self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (501, 20, 0o666))
            # Idempotent: a second run (each suite run's setup) changes nothing.
            r = packages_root(root)
            self.assertEqual(r.returncode, 0, r.stderr)

    @unittest.skipUnless(ROOT, "needs root")
    def test_f_a1_6_a_folder_above_open_to_writes_stops_with_its_path(self):
        with tempfile.TemporaryDirectory() as d:
            root = npm_tree(d)
            (root / "@openai").chmod(0o777)
            r = packages_root(root)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(str(root / "@openai") + " is not root's alone", r.stderr)

    @unittest.skipUnless(ROOT, "needs root")
    def test_f_a1_6_a_missing_package_stops(self):
        with tempfile.TemporaryDirectory() as d:
            root = npm_tree(d)
            for x in sorted((root / "@openai/codex").rglob("*"), reverse=True):
                x.rmdir() if x.is_dir() else x.unlink()
            (root / "@openai/codex").rmdir()
            r = packages_root(root)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("@openai/codex is not an installed package folder", r.stderr)

    @unittest.skipIf(ROOT, "as a person: nothing can be made root's")
    def test_f_a1_6_what_cannot_be_made_roots_stops_with_its_path(self):
        with tempfile.TemporaryDirectory() as d:
            root = npm_tree(d)
            r = packages_root(root)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("is not root's alone", r.stderr)

    def test_f_a1_6_provision_checks_after_the_install_and_before_the_person(self):
        c = code(PROVISION)
        npm = c.index("npm install -g --prefix /usr/local")
        call = c.index("\nharness_packages_root || exit 1")
        self.assertLess(npm, call)
        self.assertLess(call, c.index('useradd --uid "$PERSON_UID"'))

    def test_f_a1_6_each_runs_setup_puts_it_right_before_the_steps(self):
        c = code(VM / "run-suite.sh")
        call = c.index('(. "$HERE/provision.sh" && harness_packages_root) || return 1')
        self.assertLess(c.index("setup() {"), call)
        self.assertLess(call, c.index("packaging/linux/agent-user/install.sh"))

    def test_f_a1_6_all_three_harnesses(self):
        text = PROVISION.read_text()
        m = re.search(r"^HARNESS_PACKAGES=\((.*)\)$", text, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(tuple(m.group(1).split()), PACKAGES)


# F-A1-7: ba10 under Tony's call C-1 (a): the uninstaller takes the uid's
# entries back itself (uninstall-account.sh step 2b, lane acct-A4 at bc5f032;
# acctA4_review2.md Look out 13). The outputs are the real uninstaller's
# (standins/uninstall/README.md says how they were made).
UNINSTALL = Path(__file__).resolve().parent / "standins" / "uninstall"
# What the recordings were made with: the person's home, the projects, the uid.
REC = {"h": "/home/a1pers", "PA": "/var/tmp/a1e2e/pa", "PB": "/var/tmp/a1e2e/pb", "uid": "996"}
STUBS = """\
getfacl() { printf '%s' "${GETFACL_OUT:-}"; }
getent() { [ "$1 $2" = "group derm-agents" ] && [ "${GROUP_THERE:-0}" = 1 ] && echo "derm-agents:x:995:"; }
log() { echo "LOG $*"; }
fail() { echo "FAIL $*"; exit 1; }
pass() { echo "PASS $*"; exit 0; }
setfacl() { echo "RAN setfacl $*"; }
groupdel() { echo "RAN groupdel $*"; }
rm() { echo "RAN rm $*"; }
"""


def ba10_checks(out, group_there, getfacl_out=""):
    """ba10.sh's checks after its uninstall, run on `out` as the uninstall's
    output, with getfacl and getent answering as told."""
    text = (STEPS / "ba10.sh").read_text()
    at = text.index('out="$(/usr/local/libexec/derm/agent-user/uninstall.sh')
    body = text[text.index("\n", at) + 1:]
    env = dict(os.environ, OUT_TEXT=out, GROUP_THERE="1" if group_there else "0", GETFACL_OUT=getfacl_out,
               h=REC["h"], PA=REC["PA"], PB=REC["PB"], uid=REC["uid"], ACCOUNT="a1-test-none")
    return subprocess.run(["bash", "-c", STUBS + 'out="$OUT_TEXT"\n' + body], env=env,
                          capture_output=True, text=True, timeout=30)


class FA17Ba10TakeBack(unittest.TestCase):
    kept = (UNINSTALL / "a4-bc5f032-group-kept.txt").read_text()
    deleted = (UNINSTALL / "a4-bc5f032-group-deleted.txt").read_text()

    def test_f_a1_7_the_real_take_back_passes_with_the_group_kept_or_deleted(self):
        r = ba10_checks(self.kept, group_there=True)
        self.assertIn("PASS", r.stdout, r.stdout + r.stderr)
        r = ba10_checks(self.deleted, group_there=False)
        self.assertIn("PASS", r.stdout, r.stdout + r.stderr)

    def test_f_a1_7_the_group_must_follow_step_6(self):
        r = ba10_checks(self.deleted, group_there=True)
        self.assertIn("FAIL derm-agents is still there after step 6's groupdel", r.stdout)
        r = ba10_checks(self.kept, group_there=False)
        self.assertIn("FAIL derm-agents removed while step 6 says:", r.stdout)

    def test_f_a1_7_an_entry_left_fails(self):
        r = ba10_checks(self.kept, group_there=True, getfacl_out="# file: x\ndefault:user:996:rwx\n")
        self.assertIn("FAIL entries for uid 996 left", r.stdout)
        r = ba10_checks(self.kept, group_there=True, getfacl_out="user:9960:rwx\nuser:30034:rwx\n")
        self.assertIn("PASS", r.stdout)

    def test_f_a1_7_no_take_back_or_the_project_unnamed_fails(self):
        no2b = "\n".join(line for line in self.kept.splitlines() if not line.startswith("== 2b.") and "taken off" not in line)
        self.assertIn("FAIL no step 2b", ba10_checks(no2b, group_there=True).stdout)
        unnamed = self.kept.replace(REC["h"] + "/a4proj: uid 996 taken off\n", "")
        self.assertIn("FAIL step 2b did not name", ba10_checks(unnamed, group_there=True).stdout)
        partial = self.kept.replace(
            "== 3.", "   not every list was changed; step 6 names what is left, and running this again tries again:\n== 3.")
        self.assertIn("FAIL step 2b could not take every entry back", ba10_checks(partial, group_there=True).stdout)

    def test_f_a1_7_a_kept_group_needs_a_reason(self):
        bare = "\n".join(line for line in self.kept.splitlines() if "kept:" not in line)
        bare = bare.replace("accounts left: 0", "accounts left: 1")
        self.assertIn("FAIL the group is kept with no reason named", ba10_checks(bare, group_there=True).stdout)

    def test_f_a1_7_the_step_runs_no_undo_of_its_own(self):
        c = code(STEPS / "ba10.sh")
        self.assertNotRegex(c, r"(^|[;&|]\s*)setfacl ", "the uninstaller takes the entries back, not the step")
        self.assertNotRegex(c, r"(^|[;&|]\s*)groupdel ", "the group is step 6's to remove")
        self.assertIn("/etc/derm/uninstall-$ACCOUNT.uid", c)
        self.assertIn("/etc/tmpfiles.d/derm-accounts-$PERSON.conf", c)


# F-A1-8: ORDER ran r10 (which uninstalls the account) before ba10, which
# needs it ("no account or group"); one run is one VM restore (worker.py
# _run). The uninstall steps go last, ba10 then r10, and each installs the
# account again first when the step before it removed it.
def order():
    return [w for line in (STEPS / "ORDER").read_text().splitlines()
            if not line.lstrip().startswith("#") for w in line.split()]


def uninstall_steps():
    return sorted(p.stem for p in STEPS.glob("*.sh") if "agent-user/uninstall.sh --account" in code(p))


class FA18UninstallsLast(unittest.TestCase):
    def test_f_a1_8_the_uninstall_steps_run_last_ba10_then_r10(self):
        self.assertEqual(uninstall_steps(), ["ba10", "r10"])
        o = order()
        self.assertEqual(o[-3:], ["ba10", "r10", "r11"])  # r11 (tony) only by hand, after them
        self.assertLess(o.index("ba11"), o.index("ba10"))

    def test_f_a1_8_each_uninstall_step_has_the_account_first(self):
        for s in uninstall_steps():
            c = code(STEPS / (s + ".sh"))
            self.assertIn('install_account || fail', c, s)
            self.assertLess(c.index("install_account ||"), c.index("uninstall.sh --account"), s)
            self.assertLess(c.index("install_account ||"), c.index("getent group derm-agents"), s)

    def test_f_a1_8_setup_and_the_steps_install_it_the_same_way(self):
        line = re.compile(r'/packaging/linux/agent-user/install\.sh" (--account .*--yes)')
        setup = line.findall(code(VM / "run-suite.sh"))
        again = line.findall(code(VM / "lib.sh"))
        self.assertEqual(len(setup), 1)
        self.assertEqual(again, setup)

    def test_f_a1_8_install_account_runs_the_install_only_when_the_account_is_gone(self):
        with tempfile.TemporaryDirectory() as d:
            inst = Path(d) / "packaging/linux/agent-user/install.sh"
            inst.parent.mkdir(parents=True)
            inst.write_text('#!/bin/sh\necho "INSTALL $*"\n')
            inst.chmod(0o755)
            for there, want in ((True, ""), (False, "INSTALL --account box --subscription derm VM test --owner tester --yes")):
                stub = 'id() { %s; }; ' % ("return 0" if there else "return 1")
                r = subprocess.run(["bash", "-c", 'source "$1"; ' + stub + "install_account", "_", str(VM / "lib.sh")],
                                   env=dict(os.environ, DERM_VM_SRC=d), capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout.strip(), want)


if __name__ == "__main__":
    unittest.main()
