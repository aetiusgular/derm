"""derm's build in the VM: by a user that has nothing, the sign-in volume off,
root taking three plain files; and the watch on the volume."""

import contextlib
import importlib.util
import io
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"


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
        self.assertEqual(a[:2], ["unshare", "--mount"])
        self.assertIn("--locked", a[-1])
        drop, sh = a.index("setpriv"), len(a) - 3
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
                ["bash", "-c", pre + self.b.OFF, "off", d + "/v", "/a", "echo", "ran"], capture_output=True, text=True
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
                self.assertEqual(run.call_args_list[1].args[0][:2], ["pkill", "-KILL"])

    def test_a_failed_build_takes_nothing(self):
        with (
            mock.patch.object(self.b, "prepare"),
            mock.patch.object(self.b, "run", return_value=mock.Mock(returncode=101)),
            mock.patch.object(self.b, "take") as take,
            self.assertRaises(self.b.Refused),
        ):
            self.b.build("/x", "/y")
        take.assert_not_called()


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

    def look(self, meant="no"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = self.w.main(str(self.d / "v"), str(self.d / "last"), "x", meant)
        return rc, out.getvalue()

    def test_each_kind_of_change_and_no_content(self):
        self.assertEqual(self.look()[0], 0)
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

    def test_no_file_is_opened(self):
        self.f.chmod(0)
        with mock.patch("builtins.open", side_effect=AssertionError("opened")):
            self.assertIn("codex/auth.json", self.w.listing(str(self.d / "v")))

    def test_no_volume(self):
        self.assertEqual(self.w.listing(str(self.d / "none")), {})


if __name__ == "__main__":
    unittest.main()
