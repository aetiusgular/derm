"""The step s8hooks, and lib.sh's line on remote-settings.json, on stand-ins."""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import s8hooks  # noqa: E402


class Hooks(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.root = t.name + "/"
        self.build = self.put("home/tester/derm/out/derm", "elf")
        self.put("home/tester/derm/out/.cargo-lock", "")
        self.put("usr/local/bin/derm", "elf")
        self.put(
            "home/tester/.claude/settings.json", f'{{"hooks": "{self.root}usr/local/bin/derm hook", "k": "canary"}}'
        )
        p = mock.patch.object(
            s8hooks.pwd, "getpwall", return_value=[mock.Mock(pw_dir="/home/tester"), mock.Mock(pw_dir="/")]
        )
        p.start()
        self.addCleanup(p.stop)

    def put(self, rel, text):
        f = self.d / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        return str(f)

    def find(self):
        return s8hooks.find(self.root, self.root + "usr/local/bin")

    def step(self):
        out = io.StringIO()
        with mock.patch.object(s8hooks, "find", return_value=self.find()), contextlib.redirect_stdout(out):
            return s8hooks.main(), out.getvalue()

    def test_a_clean_vm_passes(self):
        rc, out = self.step()
        self.assertEqual((rc, out.startswith("PASS: none of ")), (0, True), out)

    def test_each_planted_stand_in_is_found_and_only_paths_are_said(self):
        text = f'{{"command": "{self.build} hook claude-code pre", "secret": "canary"}}'
        project = "var/lib/derm/agents/box/projects/0123/home/"
        want = {
            self.put(x, text)
            for x in (
                "home/tester/.claude/settings.local.json",
                "home/tester/.claude/plugins/derm/hooks/hooks.json",
                "root/.codex/hooks.json",
                "home/tester/.pi/agent/settings.json",
                project + ".claude/settings.json",
                "etc/claude-code/managed-settings.json",
                "etc/codex/config.toml",
                "home/tester/.claude/plugins/cache/m/derm/1.0/hooks/hooks.json",
                "home/tester/.codex/plugins/cache/m/derm/1.0/hooks.json",
                "home/tester/.pi/agent/npm/node_modules/derm-pi/index.js",
                "home/tester/.claude/plugins/logs/hooks.json",
            )
        }
        want.add(self.put("etc/systemd/system/x.service", f"[Service]\nExecStart={self.build}-daemon --foreground\n"))
        want.add(self.put("home/tester/.codex/config.toml", "command = '~/derm/out/derm'\n"))
        want.add(
            self.put("home/tester/.gemini/settings.json", "k:canary,https://u:canary@/gone/target/debug/derm hook")
        )
        (self.d / "usr/local/bin/derm-link").symlink_to(self.build)
        want.add(str(self.d / "usr/local/bin/derm-link"))
        # Through a link: the hook names an installed path that leads to the build.
        (self.d / "home/tester/.local/bin").mkdir(parents=True)
        (self.d / "home/tester/.local/bin/derm").symlink_to(self.build)
        want.add(str(self.d / "home/tester/.local/bin/derm"))
        want.add(self.put("home/tester/.cursor/hooks.json", '"$HOME/.local/bin/derm" hook cursor'))
        self.assertEqual({f for f, _ in self.find()[0]}, want)
        rc, out = self.step()
        self.assertEqual(rc, 1)
        self.assertIn(f"FAIL: {len(want)} of ", out)
        self.assertNotIn("canary", out)
        self.assertNotIn("claude-code pre", out)

    def test_f7_a_relative_path_is_no_hook_and_a_real_one_still_is(self):
        """The suite installs derm-pi with its tests, which name a relative build."""
        pi = self.d / "usr/local/lib/derm/derm-pi"
        shutil.copytree(VM.parents[1] / "packages/derm-pi", pi, ignore=shutil.ignore_patterns("node_modules"))
        said = [f for f in pi.rglob("*.ts") if '"target/debug/derm"' in f.read_text()]
        self.assertGreater(len(said), 1)
        shutil.copytree(pi, self.d / "home/tester/.claude/plugins/cache/derm-pi")
        self.assertEqual(self.step()[0], 0, self.find()[0])
        p = "/target/debug/derm"
        for text in (
            "target/debug/derm",
            "./target/debug/derm hook",
            "../d" + p,
            "(target/release/derm, or",
            "x/y" + p,
        ):
            self.assertEqual(list(s8hooks.named(text)), [], text)
        for text, want in (
            ('"/srv' + p, "/srv" + p),
            ("ExecStart=-/srv" + p, "/srv" + p),
            ("ExecStart=@/srv" + p, "/srv" + p),
            ("~/d" + p, "~/d" + p),
            ("~tester/d" + p, "/d" + p),
            ("$HOME/d" + p, "$HOME/d" + p),
            ("$CLAUDE_PROJECT_DIR" + p, p),
            ("${CLAUDE_PLUGIN_ROOT}" + p, p),
            ("set -e\\n/srv" + p, "/srv" + p),
            ("\\u0022/srv" + p, "/srv" + p),
            ("/b" * 3000 + p, None),
        ):
            got = list(s8hooks.named(text))
            self.assertEqual(len(got), 1, text[:40])
            self.assertIn(want, (None, got[0]))

    def test_f8_derms_own_unit_pointed_at_a_build_is_found(self):
        """derm's units say %h, the home of the user whose unit it is."""
        real = (VM.parents[1] / "crates/derm-daemon/units/derm-daemon.service").read_text()
        own, at = "ExecStart=%h/.local/bin/derm-daemon ", "home/tester/.config/systemd/user/derm-daemon.service"
        self.assertIn(own, real)
        self.put(at, real)
        self.assertEqual(self.find()[0], [])
        # By its text (no such file here), and by the .cargo-lock beside it.
        for to in ("%h/derm/target/debug/derm-daemon", "%h/derm/out/derm-daemon"):
            f = self.put(at, real.replace(own, f"ExecStart={to} "))
            self.assertEqual(self.find()[0], [(f, to)])

    def test_a_linked_folder_is_followed_once_or_fails(self):
        self.put("srv/dots/hooks/pre.sh", f"{self.build} hook claude-code pre\n")
        at = self.d / "home/tester/.claude"
        (at / "hooks").symlink_to(self.d / "srv/dots/hooks")
        (self.d / "srv/dots/hooks/back").symlink_to(at)
        self.assertEqual(self.find()[0], [(str(at / "hooks/pre.sh"), self.build)])
        self.assertEqual(self.find()[2], [])
        for to in ("/", "/proc/self"):
            (at / "odd").symlink_to(to)
            self.assertEqual(self.find()[2], [str(at / "odd")])
            (at / "odd").unlink()

    def test_a_long_path_like_line_is_quick(self):
        text = "/a" * 200_000 + "/derm" * 20_000 + " /gone/target/debug/derm"
        t = time.monotonic()
        self.assertEqual(list(s8hooks.named(text))[-1], "/gone/target/debug/derm")
        self.assertLess(time.monotonic() - t, 10)

    def test_no_sign_in_file_is_opened(self):
        own = (
            ".claude/.credentials.json",
            ".codex/auth.json",
            ".gemini/oauth_creds.json",
            ".config/goose/secrets.yaml",
        )
        for x in (*own, "signin/codex/config.toml"):
            self.put("home/tester/" + x, self.build)
        (self.d / "home/tester/.codex/x.json").symlink_to(self.d / "home/tester/.codex/auth.json")
        (self.d / "var/lib/derm/agents/box/signin/claude-code").mkdir(parents=True)
        self.put("var/lib/derm/agents/box/signin/claude-code/settings.json", self.build)
        (self.d / "var/lib/derm/agents/box/.claude").symlink_to("signin/claude-code")
        opened, real = [], os.open
        with mock.patch.object(s8hooks.os, "open", side_effect=lambda p, *a: opened.append(str(p)) or real(p, *a)):
            self.assertEqual(self.find()[0], [])
        self.assertEqual(opened, [str(self.d / "home/tester/.claude/settings.json")])

    def test_a_file_it_cannot_read_whole_fails(self):
        self.put("home/tester/.codex/config.toml", "x" * 99)
        with mock.patch.object(s8hooks, "MOST", 98):
            rc, out = self.step()
        self.assertEqual(rc, 1)
        self.assertIn("not read: ", out)

    def test_by_name_only(self):
        self.assertNotIn("s8hooks", (VM / "steps/ORDER").read_text().split())


class RemoteSettings(unittest.TestCase):
    def test_the_line_never_holds_the_content(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "r.json")

            def said():
                argv = [sys.executable, "-I", "-c", (VM / "remote_settings.py").read_text(), str(f)]
                return subprocess.run(argv, capture_output=True, text=True, check=True).stdout

            self.assertIn("there: no", said())
            for text, want in (("{}", "yes"), (" { }\n", "yes"), ('{"k": "canary"}', "no"), ("", "no"), ("[]", "no")):
                f.write_text(text)
                self.assertRegex(said(), f"^there: yes, .* bytes; exactly an empty object: {want}\n$")
                self.assertNotIn("canary", said())

    def test_one_line_after_the_first_claude_turn_and_no_verdict(self):
        with tempfile.TemporaryDirectory() as d:
            script = f""". {VM}/lib.sh
ACCOUNT_HOME={d}; PA={d}
as_person() {{ echo model-says; return "$T_RC"; }}
as_account() {{ "$@"; }}
turn codex x; out="$(turn claude-code x)"; echo "rc $?"; echo "out $out"; turn claude-code x >/dev/null
"""
            for rc in "03":
                out = Path(d, "out" + rc)
                out.mkdir()
                env = dict(os.environ, DERM_VM_OUT=str(out), T_RC=rc)
                p = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
                self.assertIn(f"rc {rc}\nout model-says\n", p.stdout, p.stderr)
                self.assertEqual(p.stderr.count("remote-settings.json in the project home: there: no"), 1, p.stderr)


if __name__ == "__main__":
    unittest.main()
