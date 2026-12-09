"""derm's build in the VM: by a user that has nothing, the sign-in volume off,
root taking three plain files; and the watch on the volume."""

import contextlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path[:0] = [str(VM), str(VM.parents[1] / "scripts/auto/lib")]
import gate  # noqa: E402
from autolib import triage  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("vm_" + name, VM / (name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def code(path):
    text = path.read_text().replace("\\\n", " ")
    return "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))


class Runner(unittest.TestCase):
    def test_root_builds_nothing_and_takes_nothing_from_a_build_tree(self):
        for f in [VM / "run-suite.sh", VM / "lib.sh", *sorted((VM / "steps").glob("*.sh"))]:
            for line in code(f).splitlines():
                if re.search(r"\bcargo (build|test|run|install) -", line):
                    self.assertRegex(line, "as_build .*cargo test --locked ", f.name)
                self.assertNotRegex(line, r"target/(debug|release)|/home/build", f.name)

    def test_the_build_comes_before_the_account_and_the_stores(self):
        c = code(VM / "run-suite.sh")
        ran = c.index('! build >"$OUT/build.log"')
        self.assertLess(c.index("watch start"), ran)
        self.assertLess(ran, c.index('install -m 0755 "$BIN/$b"'))
        self.assertLess(ran, c.index('! setup >"$OUT/setup.log"'))
        self.assertIn('build.py" build "$SRC" "$BIN" || return 1', c)
        self.assertIn('watch "the build" no || {', c)

    def test_a_first_look_that_fails_fails_the_request(self):
        with tempfile.TemporaryDirectory() as d:
            vm = Path(d, "vm")
            (vm / "steps").mkdir(parents=True)
            for f in ("run-suite.sh", "lib.sh", "provision.sh"):
                shutil.copy(VM / f, vm / f)
            (vm / "steps/gate.sh").write_text("# tag: auto\n# setup: none\necho ran\n")
            (vm / "store_watch.py").write_text("raise SystemExit(4)\n")
            cmd = ["bash", str(vm / "run-suite.sh"), "--src", d, "--out", d + "/out", "gate"]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            self.assertIn("first look", Path(d, "out/steps/gate.log").read_text())
            self.assertIn('"rc": 1', Path(d, "out/result.json").read_text())

    def after_a_timeout(self, end, before=""):
        """run-suite.sh, a step that runs out of time, then another; the build
        and the account are stand-ins. What ran, in order, and the last log."""
        with tempfile.TemporaryDirectory() as d:
            vm = Path(d, "vm")
            (vm / "steps").mkdir(parents=True)
            for f in ("lib.sh", "provision.sh", "store_watch.py"):
                shutil.copy(VM / f, vm / f)
            text = (VM / "run-suite.sh").read_text()
            for a, b in (
                ("! setup >", "! true >"),
                ("trap teardown EXIT", ":"),
                ("/usr/local/bin/$b", d + "/$b"),
                (' /srv/signin "$WATCH', f' {d}/v "$WATCH'),
            ):
                self.assertEqual(text.count(a), 1, a)
                text = text.replace(a, b)
            (vm / "run-suite.sh").write_text(text)
            note = f"import sys\nopen({d + '/did'!r}, 'a').write(sys.argv[1] + ' ')\n"
            (vm / "build.py").write_text(
                note + f"import time\ntime.sleep(0.5)\nsys.exit({end} if sys.argv[1] == 'end' else 0)\n"
            )
            (vm / "steps/r01.sh").write_text(
                f"# timeout: 1\necho -n 'r01 ' >>{d}/did\n{before.format(d=d)}\nsleep 30\n"
            )
            Path(d, "v").mkdir()
            Path(d, "v/sk-made-up").touch()
            (vm / "steps/r02.sh").write_text(f"echo -n 'r02 ' >>{d}/did\nchmod 600 {d}/v/sk-made-up\nsleep 0.5\n")
            cmd = ["bash", str(vm / "run-suite.sh"), "--src", d, "--out", d + "/out", "r01", "r02"]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            first = Path(d, "out/steps/r01.log").read_text()
            looks = ["start: first look; 2 entries"] + [
                f"{x}: no change; 2 entries" for x in ("the build", "the setup", "step r01")
            ]
            self.assertTrue(first.endswith("".join(f"STORE {x}\n" for x in looks)), first)
            result = Path(d, "out/result.json").read_text()
            self.assertEqual(Path(d, "out/wrote").exists(), bool(before))
            self.assertIn('"rc": 124', result)
            self.assertNotRegex(result, '"turns": [1-9]')
            self.assertEqual(Path(d, "out/steps/r01.log").stat().st_mode & 0o777, 0o600)
            self.assertEqual(sorted(os.listdir(d + "/out/steps")), ["r01.log", "r02.log"])
            return Path(d, "did").read_text().split(), Path(d, "out/steps/r02.log").read_text()

    def test_the_build_users_processes_end_before_the_next_step(self):
        self.assertEqual(
            self.after_a_timeout(0),
            (["build", "r01", "end", "r02", "end"],
             "STORE step r02: changed; 2 entries, 1 changed\n    entry mode+ctime, size 0 to 0, sk-made-up\n"),
        )
        did, log = self.after_a_timeout(98)
        self.assertEqual(did, ["build", "r01", "end"])
        self.assertIn("not run", log)

    def test_a_process_left_behind_cannot_write_to_the_log_that_counts(self):
        # It holds r01's log open: once r01 is over it adds a turn, and once
        # the next step runs it puts its own verdict there.
        self.after_a_timeout(
            0,
            """setsid python3 -I - <<'X' &
import os, time
def wait(word):
    for _ in range(200):
        if word in open("{d}/did").read().split():
            return
        time.sleep(0.02)
wait("end")
os.write(1, b"TURNS 1\\n")
wait("r02")
os.ftruncate(1, 0)
os.pwrite(1, b"STORE step r01: no change; 9 entries\\n", 0)
open("{d}/out/wrote", "w").close()
X""",
        )

    def test_what_root_runs_comes_from_the_export(self):
        c = code(VM / "run-suite.sh")
        for x in (
            '"$SRC/packaging/linux/agent-user/install.sh"',
            'derm_pi_package "$SRC"',
            '"$SRC/packaging/deb/derm-daemon.service"',
        ):
            self.assertIn(x, c)


class Command(unittest.TestCase):
    def setUp(self):
        self.b = load("build")

    def test_locked_offline_of_the_volume_and_no_way_up(self):
        a = self.b.command(self.b.CARGO)
        self.assertEqual(a[:3], ["setpriv", "--pdeathsig", "KILL"])
        self.assertEqual(a[3:10], ["unshare", "--mount", "--ipc", "--pid", "--fork", "--kill-child", "--mount-proc"])
        self.assertIn("--locked", a[-1])
        drop, sh = a.index("setpriv", 1), len(a) - 3
        self.assertEqual(a[sh : sh + 2], ["/bin/bash", "-c"])
        self.assertEqual(
            a[drop : drop + 7],
            [
                "setpriv",
                "--reuid=2100",
                "--regid=2100",
                "--clear-groups",
                "--inh-caps=-all",
                "--bounding-set=-all",
                "--no-new-privs",
            ],
        )
        self.assertEqual(a[a.index("off") + 1].split()[0], "/srv/signin")
        self.assertEqual(len(a[a.index("off") + 1].split()), 4)
        self.assertEqual(a[drop + 7 : drop + 9], ["env", "-i"])

    def off(self, mounted, umount, left):
        """OFF with stand-in tools: (exit, what it did)."""
        with tempfile.TemporaryDirectory() as d:
            Path(d, "v").mkdir()
            if left:
                Path(d, "v/x").touch()
            pre = (
                f"n={mounted}\nmountpoint() {{ [ $n -gt 0 ]; }}\numount() {{ echo umount; n=$((n-1)); return {umount}; }}\n"
                "mount() { echo mount; }\n"
            )
            p = subprocess.run(
                ["bash", "-c", pre + self.b.OFF + 'mount; "$@"', "off", d + "/v", "/h", "/t", "echo", "ran"],
                capture_output=True,
                text=True,
            )
            return p.returncode, p.stdout.split()

    def test_nothing_runs_unless_the_volume_is_off(self):
        self.assertEqual(self.off(2, 0, False), (0, ["umount", "umount", "mount", "ran"]))
        self.assertEqual(self.off(0, 0, False), (0, ["mount", "ran"]))
        self.assertEqual(self.off(1, 1, False), (97, ["umount"]))
        self.assertEqual(self.off(1, 0, True), (97, ["umount"]))

    def test_the_users_processes_are_gone_before_a_binary_is_taken(self):
        for left, want in ((1, None), (0, self.b.Refused)):
            with (
                mock.patch.object(self.b.subprocess, "run", return_value=mock.Mock(returncode=left)) as run,
                mock.patch.object(self.b.time, "sleep"),
            ):
                with self.assertRaises(want) if want else contextlib.nullcontext():
                    self.b.run("true")
                did = [c.args[0] for c in run.call_args_list]
                self.assertEqual((did[0][0], did[1][0], did[-1][0]), ("setpriv", "pgrep", "setpriv"))
                self.assertIn('[ "$EUID" = 2100 ] && kill -KILL -1', did[-1])

    def test_a_failed_build_takes_nothing(self):
        with (
            mock.patch.object(self.b, "prepare"),
            mock.patch.object(self.b, "run", return_value=mock.Mock(returncode=101)),
            mock.patch.object(self.b, "take") as take,
            self.assertRaises(self.b.Refused),
        ):
            self.b.build("/x", "/y")
        take.assert_not_called()


def can_unshare():
    return (
        os.getuid() == 0
        and subprocess.run(["unshare", "--mount", "--pid", "--fork", "true"], check=False).returncode == 0
    )


@unittest.skipUnless(can_unshare(), "needs root and namespaces")
class Real(unittest.TestCase):
    """The real command, as uid 2100, in a made-up home."""

    def setUp(self):
        self.b = load("build")
        t = tempfile.TemporaryDirectory(dir="/home")
        self.addCleanup(t.cleanup)
        os.chmod(t.name, 0o755)
        self.b.HOME, self.b.SCRATCH = t.name + "/h", t.name + "/s"
        self.b.TREE = self.b.HOME
        for d in (self.b.HOME, self.b.SCRATCH, self.b.SCRATCH + "/t"):
            os.mkdir(d)
        os.chmod(self.b.SCRATCH + "/t", 0o1777)
        os.chown(self.b.HOME, 2100, 2100)

    def test_what_is_there(self):
        top = self.b.HOME.split("/")[2]
        for locked in (True, False):
            with self.subTest(locked=locked):
                p = self.b.run(
                    "ls -A /run /var /srv /root | grep -v resol; ls /home; "
                    f"touch /tmp/bu-{top} /var/tmp/a /dev/shm/a ~/a && cat /etc/resolv.conf"
                    " >/dev/null && echo $(ps -e -o uid= | sort -u) && exit 7",
                    locked,
                    stdout=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(p.returncode, 7)
                self.assertEqual(p.stdout.split(), ["/root:", "/run:", "/srv:", "/var:", "tmp", top, "0", "2100"])
                self.assertFalse(os.path.exists("/tmp/bu-" + top))

    def test_a_chain_of_forks_ends_with_the_command(self):
        # Review 12's C37R-1: each process starts the next and leaves.
        chain = "import os\nwhile True:\n    if os.fork(): os._exit(0)\n    open('beat', 'w').close()\n"
        Path(self.b.HOME, "c.py").write_text(chain)
        for _ in range(5):
            self.b.run("(setsid python3 -I c.py >/dev/null 2>&1 &); sleep 0.3; [ -e beat ]")
            Path(self.b.HOME, "beat").unlink()
            time.sleep(0.2)
            self.assertFalse(Path(self.b.HOME, "beat").exists(), "the chain still runs")

    def test_a_step_out_of_time_takes_its_command_with_it(self):
        # Review 13's C38R-1: `timeout` kills build.py, so stop() never runs.
        Path(self.b.SCRATCH, "r.py").write_text(
            "import importlib.util as u\n"
            f"s = u.spec_from_file_location('b', {str(VM / 'build.py')!r})\n"
            "b = u.module_from_spec(s)\ns.loader.exec_module(b)\n"
            f"b.HOME = b.TREE = {self.b.HOME!r}\nb.SCRATCH = {self.b.SCRATCH!r}\n"
            "b.run('while :; do touch beat; sleep 0.05; done', False)\n"
        )
        self.addCleanup(self.b.kill)
        step = f"out=$(python3 -I {self.b.SCRATCH}/r.py)"
        p = subprocess.run(["timeout", "--kill-after=30", "2", "bash", "-c", step + "; true"], check=False)
        self.assertEqual(p.returncode, 124)
        time.sleep(0.3)
        Path(self.b.HOME, "beat").unlink()
        time.sleep(0.3)
        self.assertFalse(Path(self.b.HOME, "beat").exists(), "the command lives on")

    def test_end_ends_what_is_left(self):
        out = subprocess.Popen(["setpriv", "--reuid=2100", "--regid=2100", "--clear-groups", "sleep", "60"])
        reap = threading.Thread(target=out.wait)  # as the VM's process 1 would
        reap.start()
        time.sleep(0.2)
        self.b.end()
        reap.join(5)
        self.assertEqual(out.returncode, -9)

    def test_one_that_got_out_is_killed_and_fails_the_request(self):
        out = subprocess.Popen(["setpriv", "--reuid=2100", "--regid=2100", "--clear-groups", "sleep", "60"])
        time.sleep(0.2)
        with self.assertRaises(self.b.Refused):
            self.b.run("true")
        self.assertEqual(out.wait(5), -9)
        self.b.run("true")


class Take(unittest.TestCase):
    def setUp(self):
        self.b = load("build")
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        (self.d / "h/target/debug").mkdir(parents=True)
        (self.d / "out").mkdir()
        self.secret = self.d / "secret"
        self.secret.write_text("made up")
        self.f = self.d / "h/target/debug/derm"

    def take(self, uid=None):
        return self.b.take(
            str(self.d / "h"), ("target", "debug"), "derm", os.getuid() if uid is None else uid, str(self.d / "out")
        )

    def refused(self, **kw):
        with self.assertRaises(self.b.Refused):
            self.take(**kw)
        self.assertEqual(os.listdir(self.d / "out"), [])

    def test_a_binary_as_cargo_leaves_it(self):
        self.f.write_bytes(b"elf")
        self.f.chmod(0o6755)
        os.link(self.f, self.d / "h/derm-1")
        self.take()
        self.assertEqual((self.d / "out/derm").read_bytes(), b"elf")
        self.assertEqual((self.d / "out/derm").stat().st_mode & 0o7077, 0)

    def test_a_link_a_folder_a_pipe_an_empty_and_a_missing_file(self):
        self.refused()
        self.f.symlink_to(self.secret)
        self.refused()
        self.f.unlink()
        self.f.mkdir()
        self.refused()
        self.f.rmdir()
        os.mkfifo(self.f)
        self.refused()
        self.f.unlink()
        self.f.touch()
        self.refused()

    def test_a_hard_link_to_anothers_file(self):
        os.link(self.secret, self.f)
        self.refused(uid=os.getuid() + 1)

    def test_a_link_for_a_folder_of_the_path(self):
        self.f.write_bytes(b"elf")
        os.rename(self.d / "h/target", self.d / "t")
        (self.d / "h/target").symlink_to(self.d / "t")
        self.refused()


class Watch(unittest.TestCase):
    def setUp(self):
        self.w = load("store_watch")
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        (self.d / "v/codex/sessions/2026").mkdir(parents=True)
        self.f = self.d / "v/codex/auth.json"
        self.f.write_text("CONTENT-1")

    def look(self, meant="no", what="x"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = self.w.main(str(self.d / "v"), str(self.d / "last"), what, meant)
        return rc, out.getvalue()

    def test_each_kind_of_change_and_no_content(self):
        self.assertEqual(self.look(what="start")[0], 0)
        self.assertEqual(self.look()[0], 0)
        st = self.f.stat()
        self.f.write_text("CONTENT-2")  # the same size, the time put back: ctime tells
        os.utime(self.f, ns=(st.st_atime_ns, st.st_mtime_ns))
        rc, out = self.look()
        self.assertEqual(rc, 3)
        self.assertIn("CHANGED, NOT MEANT", out)
        self.assertIn("codex/auth.json ctime\n", out)
        self.assertNotIn("CONTENT", out + (self.d / "last").read_text())
        self.f.chmod(0o640)
        self.assertIn("mode+ctime", self.look()[1])
        (self.d / "v/codex/sessions/2026/a b sk-x").touch()
        rc, out = self.look("yes")
        self.assertEqual(rc, 3)
        self.assertIn(": changed;", out)
        self.assertIn("codex/sessions/... new", out)
        self.assertNotIn("sk-x", out)
        self.f.unlink()
        self.assertIn("codex/auth.json gone", self.look()[1])

    def test_a_look_with_no_first_look_is_no_pass(self):
        self.assertEqual(self.look(what="the build")[0], 4)

    def test_a_volume_that_cannot_be_read_says_no_name(self):
        with mock.patch.object(self.w.os, "lstat", side_effect=PermissionError(13, "Permission denied", "/v/sk-x")):
            rc, out = self.look(what="start")
        self.assertEqual((rc, out), (4, "start: NOT READ: Permission denied\n"))

    def test_only_known_names_are_shown(self):
        self.look(what="start")
        (self.d / "v/codex/sk-ant-oat01-made-up").touch()
        (self.d / "v/sk-made-up").touch()
        out = self.look()[1]
        self.assertIn("codex/(name) new", out)
        self.assertNotIn("sk-", out)

    def test_each_changed_entry_by_name_and_size_in_the_step_log(self):
        self.look(what="start")
        (self.d / "last.sum").unlink()
        self.f.write_text("CONTENT-12")
        bad = ["x\nTURNS 9", "STORE step r01: no change", "invalid_grant", '"type":"usage_limit_reached"']
        bad += ["hit your limit", "Not logged in", b"\xff\x1b[2J".decode("utf-8", "surrogateescape"), "y" * 200]
        for n in bad:
            (self.d / "v/codex" / n).touch()
        self.look("yes")
        text = (self.d / "last.sum").read_text()
        self.assertIn("    entry size+mtime+ctime, size 9 to 10, codex/auth.json\n", text)
        self.assertIn("    entry mtime+ctime, size folder to folder, codex\n", text)
        self.assertIn("    entry new, size - to 0, codex/x\\x0aTURNS\\x209\n", text)
        self.assertIn("codex/\\xff\\x1b\\x5b2J\n", text)
        self.assertNotIn("CONTENT", text)
        head, *rest = text.splitlines()
        self.assertTrue(head.startswith("STORE x: changed; "))
        for x in rest:
            self.assertRegex(x, r"^    entry [a-z+]+, size \S+ to \S+, [A-Za-z0-9._/\\-]{1,120}$")
        self.assertIsNone(gate.TRIAGE.search(text))
        self.assertIsNone(triage.classify(text, []).verdict)
        self.f.unlink()
        self.look("yes")
        self.assertIn("    entry gone, size 10 to -, codex/auth.json\n", (self.d / "last.sum").read_text())

    def test_at_most_forty_entries(self):
        self.look(what="start")
        for n in range(50):
            (self.d / f"v/codex/{n}").touch()
        self.look("yes")
        text = (self.d / "last.sum").read_text()
        self.assertEqual(text.count("    entry "), 40)
        self.assertTrue(text.endswith("    and 11 more entries\n"), text)

    def test_no_file_is_opened(self):
        self.f.chmod(0)
        with mock.patch("builtins.open", side_effect=AssertionError("opened")):
            self.assertIn("codex/auth.json", self.w.listing(str(self.d / "v")))

    def test_no_volume(self):
        self.assertEqual(self.w.listing(str(self.d / "none")), {})


if __name__ == "__main__":
    unittest.main()
