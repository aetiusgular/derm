"""The Mac runner's own tests that need no Mac and no root (goal G2a,
acceptance 1 (b), (c) in part, and the free-space floor). They run mac-run
from a copy whose constant lines point into a temporary folder, on Linux or
macOS:

    python3 -m unittest discover -s scripts/auto/mac -p 'test_*.py'

What only a Mac shows (sshd, sudo, the user, Remote Login) is in
scripts/auto/ci/mac-runner.sh for GitHub's macOS runner, and in the research
note's list of Mac-only checks (auto_G2a_P1b.md).
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


class MacRun(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = Path(t.name)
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
        ):
            text, n = re.subn(rf"(?m)^{name}=.*$", f"{name}={value}", text)
            self.assertEqual(n, 1, name)
        self.run_copy = self.top / "mac-run"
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


class Block(unittest.TestCase):
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBk5u5b7c0bWq0n8m2C8bXo1d0nQd8Bh6x0aVZ3hJ9zE rig"

    def inputs(self, key=None, addr="100.101.102.103", floor="23"):
        """The block run up to its input checks, as no one in particular: its
        first STOPPED line."""
        body = (HERE / "block-body.sh").read_text()
        for name, value in (("RIG_KEY", key or self.KEY), ("RIG_ADDR", addr), ("FLOOR_GB", floor)):
            body, n = re.subn(rf"(?m)^{name}=.*$", f"{name}='{value}'", body)
            self.assertEqual(n, 1, name)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "b.sh").write_text(body)
            p = subprocess.run(["bash", f"{d}/b.sh"], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        return p.stderr.strip().splitlines()[-1]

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
                # Past the input checks: the next stop is the root check.
                self.assertIn("run it as root", self.inputs(addr=addr))

    def test_the_inputs_are_checked_before_anything_else(self):
        self.assertIn("FLOOR_GB", self.inputs(floor="ten"))
        self.assertIn("RIG_KEY", self.inputs(key="ssh-rsa AAAAB3 x"))
        self.assertIn("run it as root", self.inputs())

    def test_the_key_line_names_the_rigs_address_alone(self):
        body = (HERE / "block-body.sh").read_text()
        self.assertIn('from="$RIG_ADDR"\n', body)
        self.assertNotIn("100.64.0.0/10,fd7a", body)

    def test_the_block_ends_with_the_command_tony_reads_the_undo_with(self):
        body = (HERE / "block-body.sh").read_text().rstrip().splitlines()
        self.assertEqual(
            body[-2:],
            [
                'echo "After the runner\'s undo step, read its result with: cat /private/var/db/derm-runner-undo.txt"',
                'echo "derm-runner block: done"',
            ],
        )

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
        body = (HERE / "block-body.sh").read_text()
        awk = re.search(r"awk '(\$2 == \"root\".*?)' \"\$LIB/steps.list\"", body)[1]
        rules = subprocess.run(
            ["awk", awk, str(HERE / "steps.list")], capture_output=True, text=True, check=True
        ).stdout
        roots = [
            x.split()[2]
            for x in (HERE / "steps.list").read_text().splitlines()
            if x and x[0] != "#" and x.split()[1] == "root"
        ]
        self.assertEqual(rules.splitlines(), [f'derm-runner ALL=(root) NOPASSWD: {p} ""' for p in roots])
        self.assertNotRegex(rules, r"[*?\[\]]|ALL$|SETENV|/bin/(ba|z)?sh")
        self.assertIn("Defaults:$R env_reset, !setenv, secure_path=", body)

    def test_the_block_never_prints_the_password_and_never_removes_by_a_bare_variable(self):
        body = (HERE / "block-body.sh").read_text()
        uses = [x.strip() for x in body.splitlines() if "$pw" in x]
        self.assertEqual(
            uses[0],
            'printf \'%s\\n\' "$pw" | sysadminctl -addUser "$R" -fullName "$MARK" -UID "$id" -GID "$gid" -shell /bin/sh \\',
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


if __name__ == "__main__":
    unittest.main()
