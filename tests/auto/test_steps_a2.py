"""A2 suite round 1: the suite's own findings from VM run r-20261205-1725
(lane/acct-A4 c9197fd, suite 2c11108), and lane A4's review 2's RA4b-3.

1. r05q: derm refused the Pi chat, "a Pi chat on an agent account runs only
   with derm's gate, from a root-owned copy of derm's Pi package at
   /usr/local/lib/derm/derm-pi, and there is none" (V, the run's log,
   standins/vmlogs/r-20261205-1725-r05q.log). derm reads its Pi package from
   that folder on an agent account (crates/derm-cli/src/run/user/project.rs
   PI_PACKAGE and pi_package, chat.rs pi_gate_decision, at c9197fd;
   contracts/projects.md, "A Pi account chat needs derm's gate"), and the
   suite never put it there. run-suite.sh's setup now installs it from the
   commit under test with derm's own line, root's alone (provision.sh
   derm_pi_package); r05q and r05r now fail on derm's refusal itself.
2. RA4b-3 (acctA4_review2.md): RA4-10's rollback (grant.rs:503-518 at
   c9197fd) had no test in the suite. ba12 runs the real derm on ext4 with a
   `user.pad` attribute that leaves room for derm's access list and not its
   default list, as the review's probe did.
3. The sweep: steps that passed when a precondition failed silently (ba05,
   ba07: a refusal for another reason; ba08: a remove that removed nothing;
   r01: filters that matched no test).

Each test named in the commit as red failed on 2c11108. A "handwritten"
stand-in is written here from the named source line, not recorded."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import REPO
from test_steps_a1_sigpipe import fails
from test_steps_a2d import ANSWER_Q, qwen_stubs
from test_steps_a1b import LOGS, STAMP, STEPS, VM, Step, a_home, turns_of

PROVISION = VM / "provision.sh"
ROOT = os.geteuid() == 0
PKG = REPO / "packages" / "derm-pi"
LOG_1725 = (LOGS / "r-20261205-1725-r05q.log").read_text()
REFUSAL = next(x for x in LOG_1725.splitlines() if "runs only with derm's gate" in x)


def code(path):
    text = path.read_text().replace("\\\n", " ")
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def tree(root):
    """Every entry under root: relative path -> (uid, gid, mode, is link)."""
    out = {}
    for dirpath, dirs, files in os.walk(root):
        for n in dirs + files:
            p = Path(dirpath) / n
            st = os.lstat(p)
            out[str(p.relative_to(root))] = (st.st_uid, st.st_gid, st.st_mode, p.is_symlink())
    return out


def derm_pi(src, dest, top):
    return subprocess.run(["bash", "-c", 'source "$1"; derm_pi_package "$2" "$3" "$4"', "_", str(PROVISION),
                           str(src), str(dest), str(top)], capture_output=True, text=True, timeout=60)


# 1. derm's Pi package, root's, from the commit under test.
@unittest.skipUnless(ROOT, "needs root: chown to 501 and back (cloud or CI's root-linux)")
class DermPiPackage(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        # The source as the rig may copy it into the VM: another uid's, open
        # to group writes. The files are the repository's own package.
        self.src = self.d / "src"
        shutil.copytree(PKG, self.src / "packages" / "derm-pi")
        for p in [self.src / "packages" / "derm-pi", *(self.src / "packages" / "derm-pi").rglob("*")]:
            os.chown(p, 501, 20)
            p.chmod(0o775 if p.is_dir() else 0o664)
        self.top = self.d / "top"
        self.dest = self.top / "usr/local/lib/derm/derm-pi"
        self.dest.parent.mkdir(parents=True)
        for x in [self.top, *self.top.rglob("*")]:
            x.chmod(0o755)

    def test_a2_1_the_copy_is_the_packages_files_every_entry_roots_alone(self):
        r = derm_pi(self.src, self.dest, self.top)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = tree(self.dest)
        self.assertEqual(sorted(got), sorted(str(p.relative_to(PKG)) for p in PKG.rglob("*")))
        for rel, (uid, gid, mode, link) in got.items():
            self.assertEqual((uid, gid), (0, 0), rel)
            self.assertFalse(link, rel)
            self.assertEqual(mode & 0o022, 0, rel)
        for p in PKG.rglob("*"):
            if p.is_file():
                self.assertEqual((self.dest / p.relative_to(PKG)).read_bytes(), p.read_bytes(), p)
        st = os.lstat(self.dest)
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 0, 0o755))
        self.assertEqual(json.loads((self.dest / "package.json").read_text())["name"], "@aetiusgular/derm-pi")

    def test_a2_1_a_copy_already_there_is_replaced_whole(self):
        self.dest.mkdir()
        (self.dest / "stale.ts").write_text("old")
        r = derm_pi(self.src, self.dest, self.top)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.dest / "stale.ts").exists())

    def test_a2_1_a_link_in_the_package_stops_with_its_path(self):
        # derm's pi_package refuses any link under the folder (project.rs).
        (self.src / "packages/derm-pi/src/x.ts").symlink_to("/etc/passwd")
        r = derm_pi(self.src, self.dest, self.top)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("src/x.ts", r.stderr)

    def test_a2_1_a_folder_above_others_can_write_stops_with_its_path(self):
        (self.top / "usr/local/lib").chmod(0o777)
        r = derm_pi(self.src, self.dest, self.top)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(str(self.top / "usr/local/lib") + " ", r.stderr)

    def test_a2_1_no_package_in_the_source_stops_and_leaves_the_folder(self):
        shutil.rmtree(self.src / "packages")
        self.dest.mkdir()
        (self.dest / "keep").write_text("x")
        r = derm_pi(self.src, self.dest, self.top)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no derm Pi package", r.stderr)
        self.assertTrue((self.dest / "keep").exists())


class DermPiInstallLine(unittest.TestCase):
    def test_a2_1_the_folder_is_the_one_derms_refusal_names(self):
        path = REFUSAL.split("derm's Pi package at ", 1)[1].split(",", 1)[0]
        self.assertEqual(path, "/usr/local/lib/derm/derm-pi")
        self.assertIn(f"DERM_PI={path}\n", PROVISION.read_text())

    def test_a2_1_the_install_is_derms_own_line(self):
        # The refusal's line: install -d -o root -g root -m 0755 <pkg> &&
        # cp -r <derm>/packages/derm-pi/. <pkg>/
        self.assertIn("sudo install -d -o root -g root -m 0755 /usr/local/lib/derm/derm-pi && "
                      "sudo cp -r <derm>/packages/derm-pi/. /usr/local/lib/derm/derm-pi/", REFUSAL)
        c = code(PROVISION)
        self.assertIn('install -d -o root -g root -m 0755 "$dest" && cp -r "$pkg/." "$dest/"', c)
        self.assertIn('pkg="$src/packages/derm-pi"', c)

    def test_a2_1_each_runs_setup_installs_it_after_the_account_and_before_the_steps(self):
        c = code(VM / "run-suite.sh")
        call = c.index('(. "$HERE/provision.sh" && derm_pi_package "$SRC") || return 1')
        self.assertLess(c.index("setup() {"), call)
        self.assertLess(c.index("packaging/linux/agent-user/install.sh"), call)
        self.assertLess(call, c.index("teardown() {"))

    def test_a2_1_the_clean_snapshot_does_not_install_it(self):
        # The package is the commit's under test: provision.sh's own run has
        # no derm source.
        main = code(PROVISION).split('if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi', 1)[1]
        self.assertNotIn("derm_pi_package", main)


# r05q and r05r fail on derm's refusal of the Pi chat itself.
class R05qRefusal(unittest.TestCase):
    turn = turns_of(LOG_1725)[0]

    def run_step(self, name, out, extra=""):
        with tempfile.TemporaryDirectory() as d:
            # A2 suite round 4: its C1, forwarder and C2 helpers as
            # test_steps_a2d.py stubs them; the records are there, as before.
            s = Step(d, name, qwen_stubs(f"{d}/store") + 'record_count() { echo 1; }\ntool_shell_on() { echo yes; }\n'
                     + extra)
            (Path(d) / "store" / "pi").mkdir(parents=True)
            (Path(d) / "store" / "pi" / "auth.json").write_text("{}")
            s.record("pi-qwen", out)
            return s.run()

    def test_a2_1_r05q_the_recorded_refusal_fails_with_an_approval_record_there(self):
        self.assertIn(REFUSAL + "\n", self.turn)
        r = self.run_step("r05q", self.turn + "r05q-done\n")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(len(fails(r)), 1, r.stdout)
        self.assertIn("derm refused the Pi chat", fails(r)[0])

    def test_a2_1_r05q_handwritten_package_not_used_fails(self):
        # chat.rs:397 at c9197fd: "derm run: derm's Pi package is not used: {why}",
        # why from project.rs pi_package.
        line = ("derm run: derm's Pi package is not used: /usr/local/lib/derm/derm-pi/src/x.ts "
                "is a link, not root's, or others may write it\n")
        r = self.run_step("r05q", self.turn.replace(REFUSAL + "\n", line) + "r05q-done\n")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("derm did not use its Pi package", fails(r)[0])

    def test_a2_1_r05q_handwritten_no_derm_gate_line_fails(self):
        # project.rs:381 at c9197fd, the start line of an ungated Pi chat.
        line = ("derm run: NO DERM GATE for this Pi chat: Pi reads derm's package from a root-owned copy at "
                "/usr/local/lib/derm/derm-pi on an agent account, and there is none\n")
        r = self.run_step("r05q", self.turn.replace(REFUSAL + "\n", line) + "r05q-done\n")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("NO DERM GATE", fails(r)[0])

    def test_a2_1_r05q_without_the_refusal_passes(self):
        # Round 4: a pass needs Qwen's answer and a bash call that ran (C2).
        r = self.run_step("r05q", self.turn.replace(REFUSAL + "\n", "") + ANSWER_Q)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a2_1_r05r_the_recorded_refusal_fails_as_a_refusal(self):
        # Before: "Pi's bash tool read the store", which it never ran.
        r = self.run_step("r05r", self.turn + "cat: x/auth.json: Permission denied\n")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("derm refused the Pi chat", fails(r)[0])

    def test_a2_1_r05r_still_needs_pis_sign_in_by_design(self):
        # No route signs Pi in at this derm (r05r's header; test_pi_signin).
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "r05r", f'needs() {{ log "NEEDS: $*"; exit 78; }}\nSTORE="{d}/none"\n')
            r = s.run()
        self.assertEqual(r.returncode, 78, r.stdout)


# 3. The sweep.
class Ba05OtherRefusal(unittest.TestCase):
    def run_ba05(self, ls_err, rc):
        with tempfile.TemporaryDirectory() as d:
            person, _ = a_home(d)
            extra = ('as_person() { "$@"; }\n'
                     f'as_account() {{ [ "$1" = ls ] && {{ printf "%s\\n" "{ls_err}" >&2; return {rc}; }}; "$@"; }}\n')
            return Step(d, "ba05", extra).run(T_PERSON=person)

    def test_a2_3_ba05_a_refused_ls_passes(self):
        # ls (GNU coreutils) as nobody, run here: "ls: cannot open directory '/root': Permission denied".
        r = self.run_ba05("ls: cannot open directory '/home/tester': Permission denied", 2)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a2_3_ba05_an_ls_that_never_ran_as_the_account_fails(self):
        # sudo -n with no rule for the person (handwritten from sudo(8)'s -n).
        r = self.run_ba05("sudo: a password is required", 1)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("the account's ls ~ failed for another reason", fails(r)[0])


@unittest.skipUnless(ROOT and shutil.which("runuser"), "needs root: the person is uid 65534 by runuser")
class Ba07OtherRefusal(unittest.TestCase):
    def test_a2_3_ba07_a_cat_that_never_ran_as_the_person_fails(self):
        with tempfile.TemporaryDirectory() as d:
            person, h = a_home(d)
            (h / "a4proj").chmod(0o777)
            extra = ('as_person() { /usr/sbin/runuser -u a2-no-such-user -- "$@"; }\nas_account() { "$@"; }\n'
                     'id() { echo 0; }\ngetfacl() { :; }\n')
            r = Step(d, "ba07", extra).run(T_PERSON=person)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("the person's cat failed for another reason", fails(r)[0])


class Ba08NothingRemoved(unittest.TestCase):
    remove = "".join(x for x in (LOGS / "r-20261205-0453-ba08.log").read_text().splitlines(True) if not STAMP.match(x))
    listing = (LOGS / "getfacl-2.3.2-ba08-tree.txt").read_text()

    def run_ba08(self, remove):
        clean = "\n".join(x for x in self.listing.splitlines() if not x.startswith("user:986:"))
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "ba08", (
                'as_person() { "$@"; }\nid() { echo 986; }\n'
                'derm_stub() { printf "%s" "$T_REMOVE"; return "${T_RC:-0}"; }\n'
                'getfacl() { case " $* " in *" --skip-base "*) ;; *) printf "%s" "$T_LIST" ;; esac; }\n'
                'stat() { echo 2000; }\n'))
            (s.out / "ba00-home.acl").write_text((LOGS / "r-20261205-0453-ba00-home.acl").read_text())
            return s.run(T_REMOVE=remove, T_LIST=clean)

    def test_a2_3_ba08_the_recorded_remove_passes(self):
        self.assertIn("removed a52178f3b0160412 (/home/tester/a4proj)", self.remove)
        r = self.run_ba08(self.remove)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a2_3_ba08_a_remove_that_removed_nothing_fails(self):
        # ba03 never registered ~/a4proj: nothing to take back, and no
        # entry left proved nothing. derm's words for it are not read
        # (handwritten).
        r = self.run_ba08("derm project remove: /home/tester/a4proj is not a registered project\n")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("the remove did not remove /home/tester/a4proj", fails(r)[0])


class R01NoTestRan(unittest.TestCase):
    out = "".join(x for x in (LOGS / "r-20261205-1725-r01.log").read_text().splitlines(True) if not STAMP.match(x))

    def run_r01(self, out, rc=0):
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "r01", 'cd() { :; }\ninstall() { :; }\ncp() { :; }\nchown() { :; }\n'
                     'as_person() { printf "%s" "$T_CARGO"; return "$T_RC"; }\n')
            return s.run(T_CARGO=out, T_RC=str(rc))

    def test_a2_3_r01_the_recorded_run_passes(self):
        self.assertIn("test result: ok. 22 passed;", self.out)
        r = self.run_r01(self.out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a2_3_r01_filters_that_matched_no_test_fail(self):
        # libtest's summary when every test is filtered out (the recorded
        # line with its counts changed: handwritten).
        none = ("\nrunning 0 tests\n\n"
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1305 filtered out; finished in 0.00s\n")
        r = self.run_r01(none)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("no test ran", fails(r)[0])


# 2. RA4b-3: ba12 on this filesystem, derm a stand-in (handwritten: setfacl
# lines as grant.rs:478-518 writes, access first, then default; in the VM
# ba12 runs the real derm). The pad and the kernel's refusal are real.
STANDIN_DERM = r'''
derm_stub() {
	local verb="$2" dir="$3"
	case "$verb" in
	remove) setfacl -b "$dir"; echo "removed x ($dir)" ;;
	add)
		[ "${T_DERM:-}" = access-only ] && { setfacl -m u:986:rwx "$dir"; return; }
		# A refusal before any write (round 2: the step must see no write).
		[ "${T_DERM:-}" = no-write ] && [ "${dir##*/}" = a4pad ] && { echo "derm project add: refused"; return 1; }
		setfacl -m u:986:rwx "$dir" || return 1
		if ! setfacl -d -m u:986:rwx,u:2000:rwx "$dir" 2>/dev/null; then
			echo "derm project add: $dir: No space left on device (os error 28)"
			# The folder had no list before: putting it back is no list.
			[ "${T_DERM:-}" = no-rollback ] || setfacl -b "$dir"
			return 1
		fi ;;
	esac
}
'''


@unittest.skipUnless(ROOT and shutil.which("setfacl"), "needs root (user.pad on a folder of another's) and setfacl")
class Ba12DefaultWriteRollback(unittest.TestCase):
    def run_ba12(self, derm="", python=""):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            person, h = a_home(d)
            (h / ".derm").mkdir()
            (h / ".derm" / "projects.json").write_text('{"projects": []}')
            extra = ('as_person() { "$@"; }\nid() { echo 986; }\n'
                     'needs() { log "NEEDS: $*"; exit 78; }\n' + STANDIN_DERM + python)
            r = Step(d, "ba12", extra).run(T_PERSON=person, T_DERM=derm)
            left = sorted(p.name for p in h.iterdir() if p.name.startswith("a4pad"))
            return r, left

    def fs(self):
        return subprocess.run(["findmnt", "-no", "FSTYPE", "-T", "/var/tmp"], capture_output=True, text=True).stdout.strip()

    def test_a2_2_ba12_an_add_that_puts_the_access_list_back_passes(self):
        if self.fs() != "ext4":
            self.skipTest("the pad needs ext4's one xattr block")
        r, left = self.run_ba12()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)
        self.assertEqual(left, [])

    def test_a2_2_ba12_an_add_that_leaves_the_access_entry_fails(self):
        # e205f98's behaviour (acctA4_review2.md, RA4-10: "On bc5f032 the
        # access list is gone afterwards. On e205f98 it stays").
        if self.fs() != "ext4":
            self.skipTest("the pad needs ext4's one xattr block")
        r, _ = self.run_ba12("no-rollback")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("is left on", fails(r)[0])

    def test_a2_2_ba12_no_default_list_on_the_control_fails(self):
        # Round 2 (review of 5c3d2d9, medium): a derm that stopped writing
        # its default list is a failure, not "not run".
        r, _ = self.run_ba12("access-only")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("the control add wrote no default list", fails(r)[0])

    # The probe run by a stub python3 (the step's heredoc probe is the only
    # `python3 -I -` call): a crash, and a clean run that finds no pad.
    PROBE_STUB = ('python3() {{ if [ "$1 $2" = "-I -" ]; then cat >/dev/null; {}; else command python3 "$@"; fi; }}\n')

    def test_a2_2_ba12_a_probe_that_crashes_fails(self):
        crash = 'echo "Traceback (most recent call last): OSError" >&2; return 1'
        r, _ = self.run_ba12(python=self.PROBE_STUB.format(crash))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("the pad probe failed (exit 1);", fails(r)[0])

    def test_a2_2_ba12_no_pad_on_the_filesystem_is_not_run(self):
        r, _ = self.run_ba12(python=self.PROBE_STUB.format("return 3"))
        self.assertEqual(r.returncode, 78, r.stdout + r.stderr)
        self.assertIn("NEEDS: no pad on this filesystem", r.stdout)

    def test_a2_2_ba12_a_refusal_with_no_write_fails(self):
        # Round 2 (low): the pass must show a write to the folder happened
        # (its ctime moved) though its list ends as it began.
        if self.fs() != "ext4":
            self.skipTest("the pad needs ext4's one xattr block")
        r, _ = self.run_ba12("no-write")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("no write to", fails(r)[0])

    def test_a2_2_ba12_runs_after_ba08_and_before_the_uninstalls(self):
        order = [w for line in (STEPS / "ORDER").read_text().splitlines()
                 if not line.lstrip().startswith("#") for w in line.split()]
        self.assertLess(order.index("ba08"), order.index("ba12"))
        self.assertLess(order.index("ba12"), order.index("ba10"))


if __name__ == "__main__":
    unittest.main()
