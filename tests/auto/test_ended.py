"""rig-undo.sh and the sign-in volume (research note vm2_research.md, section
7; reviews R2-2, R3-1, R3-4, R3-5): before its step 1, as a plain exit, it
refuses to delete the sign-in volume unless each harness with a store on it
has a valid ENDED record from `signin.sh --end`, or Tony types the
per-harness sentence at /dev/tty. Under a prefix with a stand-in Incus; the
/dev/tty cases run through a pseudo-terminal that is the run's controlling
terminal, and every other run has no terminal at all (a session of its own)."""

import fcntl
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

from helpers import REPO

UNDO = REPO / "scripts" / "auto" / "rig-undo.sh"
ENDED = REPO / "scripts" / "auto" / "lib" / "autolib" / "ended.py"
SIGNIN = REPO / "tests" / "vm" / "signin.sh"
FILES = {"claude-code": ".credentials.json", "codex": "auth.json"}


class Gate(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.p = Path(t.name)
        undo = self.p / "etc/derm-auto/undo"
        undo.mkdir(parents=True)
        (undo / "incus").write_text("vm derm-vm\nvolume derm signin\n")
        self.folder = self.p / "var/lib/incus/storage-pools/derm/custom/default_signin"
        for h, f in FILES.items():
            (self.folder / h).mkdir(parents=True)
            (self.folder / h / f).write_text('{"tokens": "stand-in %s"}\n' % h)
        root = self.p / "var/lib/derm-auto-root"
        root.mkdir(parents=True, mode=0o700)
        self.ended = root / "ended"
        self.log = self.p / "incus.log"
        self.incus = self.p / "incus"
        # The stand-in logs each call, and what the records' folder holds when
        # the volume is deleted.
        # `storage show <pool>` answers from the file driver ("dir" unless a
        # test says otherwise; none, and it fails), and is not logged.
        self.driver = self.p / "driver"
        self.driver.write_text("dir\n")
        self.incus.write_text('#!/bin/sh\ncase "$*" in "storage show "*)\n'
                              '  [ -f "%s" ] || exit 1\n'
                              '  printf "config: {}\\nname: %%s\\ndriver: %%s\\n" "$3" "$(cat "%s")"\n'
                              '  exit 0 ;;\nesac\n'
                              'echo "$*" >>"%s"\ncase "$*" in "storage volume delete"*)\n'
                              '  ls "%s" 2>/dev/null | sed "s/^/ended: /" >>"%s" ;;\nesac\n'
                              % (self.driver, self.driver, self.log, self.ended, self.log))
        self.incus.chmod(0o755)

    def record(self, h, volume="signin", pool="derm", vm="derm-vm"):
        p = subprocess.run([sys.executable, "-I", str(ENDED), "write", str(self.ended), volume, pool, vm, h,
                            str(self.folder / h / FILES[h]), "ENDED. stand-in"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def argv(self, *extra):
        return ["bash", str(UNDO), "--no-system", "--prefix=" + str(self.p), *extra]

    def env(self):
        return dict(os.environ, DERM_AUTO_TEST_INCUS=str(self.incus))

    def undo(self, *extra, stdin=subprocess.DEVNULL):
        """No terminal: a session of its own, stdin as given."""
        return subprocess.run(self.argv(*extra), stdin=stdin, capture_output=True, text=True, env=self.env(),
                              start_new_session=True, timeout=120)

    def undo_tty(self, answers):
        """With a pseudo-terminal as the controlling terminal; each prompt for
        a harness is answered with answers[harness]."""
        master, slave = os.openpty()

        def ctty():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        p = subprocess.Popen(self.argv(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=self.env(), preexec_fn=ctty, pass_fds=(slave,))
        os.close(slave)
        seen, said, end = "", set(), time.monotonic() + 60
        while p.poll() is None and time.monotonic() < end:
            if select.select([master], [], [], 0.2)[0]:
                try:
                    seen += os.read(master, 4096).decode("utf-8", "replace")
                except OSError:
                    break
            for h, a in answers.items():
                if h not in said and ("sign-in unproven, type it for %s" % h) in seen and seen.rstrip().endswith(">"):
                    os.write(master, (a + "\n").encode())
                    said.add(h)
        out = p.communicate(timeout=60)[0].decode("utf-8", "replace")
        os.close(master)
        return p.returncode, out, seen

    def deleted(self):
        return self.log.exists() and "storage volume delete derm signin" in self.log.read_text()

    def assert_refused_before_step_1(self, rc, out):
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("== 1. timers and units", out)
        self.assertFalse(self.deleted())
        self.assertTrue((self.p / "etc/derm-auto/undo/incus").exists(), "nothing of the install was removed")

    def test_1_no_record_and_no_answer_exits_before_step_1(self):
        p = self.undo()
        self.assert_refused_before_step_1(p.returncode, p.stdout + p.stderr)
        self.assertIn("missing claude-code: no ENDED record", p.stdout)
        self.assertIn("no terminal", p.stderr)

    def test_2_a_valid_record_for_both_harnesses_deletes_the_volume(self):
        self.record("claude-code")
        self.record("codex")
        p = self.undo()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("ended claude-code", p.stdout)
        self.assertIn("ended codex", p.stdout)
        self.assertTrue(self.deleted())

    def test_3_one_record_and_the_typed_sentence_for_the_other_deletes_and_writes_unproven(self):
        self.record("claude-code")
        rc, out, tty = self.undo_tty({"codex": "give up the old codex sign-in unproven"})
        self.assertEqual(rc, 0, out + tty)
        self.assertTrue(self.deleted())
        self.assertIn("ended: signin.codex.unproven", self.log.read_text())
        self.assertNotIn("give up the old claude-code", tty)

    def test_4_a_wrong_sentence_deletes_nothing(self):
        self.record("claude-code")
        for answer in ("give up the old claude-code sign-in unproven", "yes", "give up the old codex sign-in"):
            with self.subTest(answer):
                rc, out, tty = self.undo_tty({"codex": answer})
                self.assert_refused_before_step_1(rc, out + tty)
                self.assertFalse((self.ended / "signin.codex.unproven").exists())

    def test_5_a_stale_record_is_refused(self):
        self.record("claude-code")
        self.record("codex")
        f = self.folder / "codex" / "auth.json"
        f.write_text('{"tokens": "a new sign-in"}\n')  # T4 again, after the proof
        os.utime(f, ns=(f.stat().st_atime_ns, f.stat().st_mtime_ns + 10**9))
        p = self.undo()
        self.assert_refused_before_step_1(p.returncode, p.stdout + p.stderr)
        self.assertIn("missing codex: the store file changed after the proof", p.stdout)

    def test_6_a_record_for_another_volume_or_vm_is_refused(self):
        self.record("claude-code")
        for what in ({"vm": "derm-vm2"}, {"volume": "signin-vm2"}, {"pool": "other"}):
            with self.subTest(what):
                self.record("codex")
                r = self.ended / "signin.codex.json"
                rec = json.loads(r.read_text())
                rec.update(what)
                r.write_text(json.dumps(rec))
                p = self.undo()
                self.assert_refused_before_step_1(p.returncode, p.stdout + p.stderr)
                self.assertIn("missing codex: the record names another volume, pool, VM or harness", p.stdout)

    def test_7_a_record_not_roots_writable_by_others_or_a_link_is_refused(self):
        self.record("claude-code")
        cases = {"writable by others": lambda r: r.chmod(0o622),
                 "a link": lambda r: (os.replace(r, self.p / "elsewhere.json"), r.symlink_to(self.p / "elsewhere.json"))}
        if os.geteuid() == 0:
            cases["not root's"] = lambda r: os.chown(r, 65534, 65534)
        for name, spoil in cases.items():
            with self.subTest(name):
                self.record("codex")
                spoil(self.ended / "signin.codex.json")
                p = self.undo()
                self.assert_refused_before_step_1(p.returncode, p.stdout + p.stderr)
                self.assertIn("missing codex: ", p.stdout)
                os.unlink(self.ended / "signin.codex.json")

    def test_8_the_right_sentence_piped_on_stdin_with_no_terminal_is_refused(self):
        self.record("claude-code")
        p = subprocess.run(self.argv(), input="give up the old codex sign-in unproven\n", capture_output=True, text=True,
                           env=self.env(), start_new_session=True, timeout=120)
        self.assert_refused_before_step_1(p.returncode, p.stdout + p.stderr)
        self.assertFalse((self.ended / "signin.codex.unproven").exists())

    def test_9_a_harness_with_no_store_needs_no_record(self):
        shutil.rmtree(self.folder / "codex")
        self.record("claude-code")
        p = self.undo()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("none codex: no store on the volume", p.stdout)
        self.assertTrue(self.deleted())

    def test_ru1_a_pool_that_is_not_dir_is_unseen_even_with_records(self):
        """Review round 25, RU-1: zfs and lvm mount a custom volume only while
        it is in use, so the path is an empty folder otherwise and every store
        would read "none". Only `driver: dir` (incus storage show) is read."""
        self.record("claude-code")
        self.record("codex")
        for driver in ("zfs", "lvm", "btrfs", None):
            with self.subTest(driver=driver):
                if driver:
                    self.driver.write_text(driver + "\n")
                elif self.driver.exists():
                    self.driver.unlink()  # incus storage show fails
                p = self.undo()
                self.assert_refused_before_step_1(p.returncode, p.stdout + p.stderr)
                self.assertIn("missing claude-code: the pool derm is not a dir pool", p.stdout)
                self.assertIn("missing codex: the pool derm is not a dir pool", p.stdout)

    def test_a_volume_whose_files_cannot_be_seen_is_refused(self):
        shutil.rmtree(self.folder)
        p = self.undo()
        self.assert_refused_before_step_1(p.returncode, p.stdout + p.stderr)
        self.assertIn("missing claude-code: the volume's files are not at", p.stdout)

    def test_dry_run_shows_the_check_and_what_it_would_refuse(self):
        self.record("claude-code")
        p = self.undo("--dry-run")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("ended claude-code", p.stdout)
        self.assertIn("would refuse unless typed at the terminal: give up the old codex sign-in unproven", p.stdout)
        self.assertIn("== 1. timers and units", p.stdout)
        self.assertFalse(self.log.exists())

    def test_the_refusal_is_a_plain_exit_before_step_1_never_through_run(self):
        text = UNDO.read_text()
        gate = text[text.index("# The sign-in volume's sign-ins"):text.index('say "1. timers and units"')]
        code = [x.strip() for x in gate.splitlines() if x.strip() and not x.strip().startswith("#")]
        self.assertIn("exit 1", gate)
        self.assertFalse([x for x in code if x.startswith(("run ", "sys "))], "the gate goes through run")
        self.assertIn("exec 3<>/dev/tty", gate)
        reads = [x for x in code if "read " in x and "while read" not in x]
        self.assertEqual(reads, ["IFS= read -r answer <&3"])  # the terminal alone, never stdin


class Records(unittest.TestCase):
    """The writer signin.sh calls, and a new sign-in deleting the record."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name) / "ended"
        self.store = Path(t.name) / "auth.json"
        self.store.write_text("{}\n")

    def ended(self, *args):
        return subprocess.run([sys.executable, "-I", str(ENDED), *map(str, args)], capture_output=True, text=True)

    def test_a_record_is_0600_whole_holds_no_token_and_names_the_store_file(self):
        self.store.write_text('{"tokens": {"refresh_token": "s3cret"}}\n')
        self.assertEqual(self.ended("write", self.d, "signin", "derm", "derm-vm", "codex", self.store, "ENDED. x").returncode, 0)
        r = self.d / "signin.codex.json"
        self.assertEqual(os.stat(r).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.d).st_mode & 0o777, 0o700)
        rec = json.loads(r.read_text())
        st = os.stat(self.store)
        self.assertEqual(rec["store"], {"dev": st.st_dev, "ino": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns})
        self.assertNotIn("s3cret", r.read_text())

    def test_forget_deletes_the_record_and_its_unproven_answer(self):
        self.ended("write", self.d, "signin", "derm", "derm-vm", "codex", self.store, "ENDED. x")
        self.ended("unproven", self.d, "signin", "codex")
        self.assertEqual(self.ended("forget", self.d, "signin", "codex").returncode, 0)
        self.assertEqual(list(self.d.iterdir()), [])

    def test_no_record_for_a_store_file_that_is_a_link(self):
        link = self.store.with_name("link.json")
        link.symlink_to(self.store)
        self.assertNotEqual(self.ended("write", self.d, "signin", "derm", "derm-vm", "codex", link, "ENDED. x").returncode, 0)


class SigninEnd(unittest.TestCase):
    """signin.sh --end, by its text: it runs on the rig only, against the
    providers (no stand-in here)."""

    TEXT = SIGNIN.read_text()

    def test_end_proves_each_harness_and_writes_a_record_only_for_ended(self):
        t = self.TEXT
        self.assertIn("--end) END=1", t)
        self.assertIn('ENDED_ONES="$ENDED_ONES $h"', t)
        # The record is written from the host's view of the store file, after
        # the VM is stopped, only for the harnesses that said ENDED.
        w = t[t.index("write_records() {"):]
        w = w[:w.index("\n}\n")]
        self.assertIn("for h in $ENDED_ONES", w)
        self.assertIn('"$ENDED_PY" write "$ENDED_DIR" signin derm "$VM" "$h" "$HOSTVOL/$h/', w)

    def test_end_exits_non_zero_unless_every_harness_with_a_store_said_ended(self):
        t = self.TEXT
        self.assertIn('[ -z "$NOT_ENDED" ] || { echo "   NOT ENDED:$NOT_ENDED', t)

    def test_end_offers_no_sign_in_without_proof(self):
        c = self.TEXT[self.TEXT.index("choose() {"):]
        c = c[:c.index("\n}\n")]
        self.assertIn('[ "$END" = 0 ] && [ "$answer" = "give up the old $h sign-in unproven" ]', c)

    def test_a_new_sign_in_deletes_the_harness_record_before_it_writes(self):
        t = self.TEXT
        loop = t[t.index('for h in "${HARNESSES[@]}"; do\n\techo'):]
        forget = loop.index('"$ENDED_PY" forget "$ENDED_DIR" signin "$h"')
        self.assertLess(forget, loop.index("end_old\n"))
        self.assertLess(forget, loop.index("login || echo"))

    def run_end(self, codes, answers="", end=1, record=None):
        """signin.sh from its old() to its end, as test_c40.Rotation runs it:
        a stand-in old_signin.py whose exit codes are `codes` in turn, and
        the volume's files in a folder of the test's own. (rc, what ran,
        output, the records' folder, the volume folder)."""
        text = SIGNIN.read_text()
        body = text[text.index("old() { incus exec"):]
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        vol = Path(d, "vol")
        for h, f in FILES.items():
            (vol / h).mkdir(parents=True)
            (vol / h / f).write_text('{"tokens": "stand-in"}\n')
        Path(d, "codes").write_text("\n".join(map(str, codes)) + "\n")
        if record:
            subprocess.run([sys.executable, "-I", str(ENDED), "write", d + "/ended", "signin", "derm", "derm-vm", record,
                            str(vol / record / FILES[record]), "ENDED. before"], check=True)
        pre = f"""set -euo pipefail
VM=derm-vm STORE=/s PERSON=p PERSON_UID=1 uid=1 ROTATE={1 - end} END={end} HARNESSES=(claude-code codex)
ENDED_DIR={d}/ended ENDED_PY={ENDED} HOSTVOL={vol} ENDED_ONES="" NOT_ENDED=""
incus() {{
  case "$*" in
  *old_signin.py*) local rc; echo "${{*: -2:1}} ${{*: -1}}" >>{d}/did
    rc="$(sed -n 1p {d}/codes)"; sed -i 1d {d}/codes; return "${{rc:-0}}" ;;
  *"agents login"*) echo "LOGIN $h" >>{d}/did ;;
  esac
}}
"""
        p = subprocess.run(["bash", "-c", pre + body], input=answers, capture_output=True, text=True, timeout=30)
        did = Path(d, "did").read_text().splitlines() if Path(d, "did").exists() else []
        return p.returncode, did, p.stdout + p.stderr, Path(d, "ended"), vol

    ENDS = [0, 4, 0, 5]  # keep, renewed, logout, refused: ENDED

    def check(self, ended, vol):
        return subprocess.run([sys.executable, "-I", str(ENDED), "check", str(ended), "signin", "derm", str(vol), "derm-vm"],
                              capture_output=True, text=True)

    def test_end_run_both_ended_writes_both_records_and_makes_no_sign_in(self):
        rc, did, out, ended, vol = self.run_end(self.ENDS * 2)
        self.assertEqual(rc, 0, out)
        self.assertEqual(did, [x.format(h) for h in ("claude-code", "codex") for x in
                               ("keep {}", "renew {}", "logout {}", "check {}")])
        self.assertEqual(sorted(x.name for x in ended.iterdir()), ["signin.claude-code.json", "signin.codex.json"])
        c = self.check(ended, vol)
        self.assertEqual(c.returncode, 0, c.stdout)

    def test_end_run_not_certain_exits_non_zero_and_writes_no_record(self):
        """4.8's red test: a harness that ends NOT CERTAIN (the provider refuses
        the stored copy before this run renewed it) gives no record."""
        for answers in ("stop\n", "", "give up the old claude-code sign-in unproven\n"):
            with self.subTest(answers=answers):
                rc, did, out, ended, vol = self.run_end([0, 5], answers)
                self.assertNotEqual(rc, 0, out)
                self.assertIn("NOT CERTAIN", out)
                self.assertNotIn("LOGIN", " ".join(did))
                self.assertFalse(ended.exists() and list(ended.iterdir()), out)

    def test_end_run_keeps_the_record_of_one_ended_before_another_stopped(self):
        rc, did, out, ended, vol = self.run_end([*self.ENDS, 0, 5], "stop\n")
        self.assertNotEqual(rc, 0, out)
        self.assertEqual([x.name for x in ended.iterdir()], ["signin.claude-code.json"])
        self.assertIn("ended claude-code", self.check(ended, vol).stdout)

    def test_end_run_a_harness_with_no_store_needs_no_record(self):
        rc, did, out, ended, vol = self.run_end([*self.ENDS, 10])
        self.assertEqual(rc, 0, out)
        self.assertEqual([x.name for x in ended.iterdir()], ["signin.claude-code.json"])

    def test_a_record_followed_by_a_new_sign_in_no_longer_counts(self):
        """4.8's other red test: T4 (here with --rotate's proof, then the new
        sign-in) deletes the harness's record before it writes anything."""
        good = [0, 4, 0, 5, 0, 0]  # ENDED, then the new sign-in works (new, drop)
        rc, did, out, ended, vol = self.run_end(good * 2, end=0, record="codex")
        self.assertEqual(rc, 0, out)
        self.assertIn("LOGIN codex", did)
        self.assertFalse((ended / "signin.codex.json").exists())

    def test_the_volumes_host_folder_is_incus_own(self):
        # Incus v6.0.5: VarPath("storage-pools", pool, "custom", "<project>_<volume>")
        # (internal/server/storage/drivers/utils.go:248-254, project/project.go:16, :57-58).
        self.assertIn("HOSTVOL=/var/lib/incus/storage-pools/derm/custom/default_signin", self.TEXT)
        # RU-1: --end too reads the files there only for a dir pool.
        self.assertIn("[ \"$(/usr/bin/incus storage show derm | sed -n 's/^driver: //p')\" = dir ]", self.TEXT)
        self.assertIn('folder="$PREFIX/var/lib/incus/storage-pools/$pool/custom/default_$name"', UNDO.read_text())


if __name__ == "__main__":
    unittest.main()
