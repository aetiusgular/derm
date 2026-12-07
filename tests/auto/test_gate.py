"""tests/vm/gate.py, the Linux gate in the VM (D8): a planted failing test, a
formatting error and zero tests run must each fail the step."""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "vm"))
sys.path.insert(0, str(REPO / "scripts" / "auto" / "lib"))
import gate  # noqa: E402
from autolib import limits, triage  # noqa: E402

GOOD = "fn main() {}\n\n#[test]\nfn one() {\n    assert_eq!(1, 1);\n}\n"
CARGO = [x for x in gate.RUST if x[1] in ("cargo fmt --all --check", "cargo test --workspace --no-fail-fast")]


class Gate(unittest.TestCase):
    def said(self, plan, run):
        with mock.patch("builtins.print") as p:
            bad = gate.run_all(plan, run)
        return bad, "\n".join(str(c.args[0]) for c in p.call_args_list)

    @unittest.skipUnless(shutil.which("cargo"), "no cargo")
    def test_a_planted_failure_a_format_error_and_zero_tests_each_fail_with_the_real_cargo(self):
        for src, bad, word in (
            (GOOD, [], "1 passed, 0 failed"),
            (GOOD.replace("1, 1", "1, 2"), ["cargo test --workspace --no-fail-fast"], "test one ... FAILED"),
            (GOOD.replace("    assert", "  assert"), ["cargo fmt --all --check"], "Diff in "),
            ("fn main() {}\n", ["cargo test --workspace --no-fail-fast"], "NO TEST RAN"),
        ):
            with tempfile.TemporaryDirectory() as d:
                Path(d, "src").mkdir()
                Path(d, "src/main.rs").write_text(src)
                Path(d, "Cargo.toml").write_text(
                    '[package]\nname = "planted"\nversion = "0.0.0"\nedition = "2021"\n\n[workspace]\n'
                )

                def run(cmd, d=d):
                    p = subprocess.run(
                        ["/bin/bash", "-c", cmd],
                        cwd=d,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        env=dict(os.environ, CARGO_TARGET_DIR=d + "/t", CARGO_NET_OFFLINE="true"),
                    )
                    return p.returncode, p.stdout.decode()

                got, text = self.said(CARGO, run)
                self.assertEqual(got, bad, text)
                self.assertIn(word, text)

    def test_the_counts_of_each_kind(self):
        for kind, rc, text, ok in (
            (
                "cargo",
                0,
                "test result: ok. 3 passed; 0 failed; 1 ignored\ntest result: ok. 0 passed; 0 failed; 0 ignored\n",
                True,
            ),
            ("cargo", 0, "test result: ok. 0 passed; 0 failed; 9 filtered out\n", False),
            ("cargo", 0, "", False),
            ("cargo", 101, "test result: FAILED. 3 passed; 1 failed; 0 ignored\n", False),
            ("cargo", 101, "test result: ok. 3 passed; 0 failed; 0 ignored\nerror: could not compile\n", False),
            ("vitest", 0, " Test Files  2 passed (2)\n      Tests  5 passed | 1 skipped (6)\n", True),
            ("vitest", 1, "      Tests  1 failed | 5 passed (6)\n", False),
            ("vitest", 0, "No test files found\n", False),
            ("unittest", 0, "Ran 4 tests in 0.1s\n\nOK (skipped=1)\n", True),
            ("unittest", 0, "Ran 0 tests in 0.0s\n\nOK\n", False),
            ("unittest", 0, "Ran 3 tests in 0.0s\n\nOK (skipped=3)\n", False),
            ("vitest", 0, "      Tests  6 skipped (6)\n", False),
            ("cargo", 0, "test result: ok. 0 passed; 0 failed; 5 ignored\n", False),
            ("unittest", 1, "Ran 4 tests in 0.1s\n\nFAILED (failures=1, errors=2)\n", False),
            ("plain", 0, "", True),
            ("plain", 1, "", False),
        ):
            self.assertIs(gate.judge(kind, rc, text)[0], ok, (kind, text))

    def test_every_command_runs_after_one_failed_and_the_log_is_short(self):
        ran = []
        bad, text = self.said([("plain", "a"), ("plain", "b")], lambda c: ran.append(c) or (c == "a", "x\n" * 5000))
        self.assertEqual((bad, ran), (["a"], ["a", "b"]))
        self.assertLess(len(text.splitlines()), gate.FIRST + 5)

    def test_it_covers_ci_yml_and_a_new_command_there_fails_it(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        for jobs, plan in ((["rust", "node"], gate.RUST + gate.NODE), (["auto"], gate.AUTO)):
            self.assertEqual(gate.drift(ci, jobs, plan), [])
        more = ci.replace(
            "      - run: npx tsc --noEmit\n", "      - run: npx tsc --noEmit\n      - run: node new.mjs\n"
        )
        self.assertEqual(gate.drift(more, ["node"], gate.NODE), ["node: node new.mjs"])
        self.assertEqual(gate.drift("", ["rust"], gate.RUST), ["rust: no steps read from ci.yml"])

    def test_the_trusted_home_step_runs_as_root_only_where_ci_yml_has_it(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        step = """      - name: trusted home (root)
        shell: bash
        run: |
          set -euo pipefail
          cargo build --workspace
          t=$(cargo test -p derm-cli --test trusted_home --no-run --message-format=json | jq -r 'select(.target.name == "trusted_home" and .executable != null) | .executable')
          cd crates/derm-cli && sudo env "PATH=$PATH" "$t" --ignored
"""  # noqa: E501
        at, plan = "      - name: macOS workspaces\n", gate.RUST + gate.NODE
        self.assertIn(at, ci)
        built = f'{{"executable":"{gate.TREE}/target/debug/deps/trusted_home-0a1b"}}'
        good = "test result: ok. 14 passed; 0 failed; 0 ignored"
        for name, text, build, ran, moved, want, runs in (
            ("no such step", ci, built, (0, good), False, 0, 0),
            ("there", ci.replace(at, step + at), built, (0, good), False, 0, 1),
            ("changed", ci.replace(at, step.replace(" --ignored", "") + at), built, (0, good), False, 1, 0),
            (
                "one fails",
                ci.replace(at, step + at),
                built,
                (101, "test result: FAILED. 13 passed; 1 failed;"),
                False,
                1,
                1,
            ),
            ("none ran", ci.replace(at, step + at), built, (0, "test result: ok. 0 passed; 0 failed;"), False, 1, 1),
            ("not built", ci.replace(at, step + at), "", (0, good), False, 1, 0),
            ("the machine changed", ci.replace(at, step + at), built, (0, good), True, 1, 1),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                os.makedirs(d + "/.github/workflows")
                Path(d, ".github/workflows/ci.yml").write_text(text)
                with (
                    mock.patch.object(gate, "prepare", return_value=None),
                    mock.patch.object(gate, "RUST", []),
                    mock.patch.object(gate, "NODE", []),
                    mock.patch.object(gate, "drift", lambda t, jobs, _, f=gate.drift: f(t, jobs, plan)),
                    mock.patch.object(gate, "as_gate", return_value=(0, build)),
                    mock.patch.object(gate, "as_root", return_value=ran) as root,
                    mock.patch.object(gate, "machine", side_effect=[1, 2 if moved else 1]),
                    mock.patch.object(gate, "log"),
                    mock.patch("builtins.print"),
                ):
                    self.assertEqual(gate.main("gate", d), want)
                self.assertEqual(root.call_count, runs)

    @unittest.skipUnless(os.geteuid() == 0, "needs root for its namespaces")
    def test_the_root_step_reaches_no_sign_in_and_leaves_the_machine_as_it_was(self):
        with tempfile.TemporaryDirectory(dir="/var/lib") as d:
            os.makedirs(d + "/crates/derm-cli")
            exe = Path(d, "t")
            exe.write_text(
                "#!/bin/sh\necho x > /tmp/p; mount --bind /tmp/p /etc/passwd && cat /etc/passwd\n"
                "ls -A /root /srv/signin 2>/dev/null; ls -d /proc/[0-9]* | wc -l; echo $1; sleep 600 &\n"
            )
            exe.chmod(0o755)
            before = gate.machine()
            with mock.patch.object(gate, "TREE", d):
                rc, text = gate.as_root(str(exe))
            if "Operation not permitted" in text or "unshare failed" in text:
                self.skipTest(text.strip()[:200])
            self.assertEqual((rc, text.split()[0], text.split()[-1]), (0, "x", "--ignored"), text)
            self.assertLess(int(text.split()[-2]), 6, text)
            self.assertEqual(gate.machine(), before)

    def test_a_tests_own_text_never_reads_as_a_usage_limit_or_a_sign_in(self):
        for words in (
            "You’ve hit your usage limit.",
            "You've hit your weekly limit",
            '"type": "usage_limit_reached"',
            "Not logged in",
            "Please run /login",
            "refresh token was revoked",
            "Your workspace is out of credits",
            "You hit your spend cap",
            "invalid_grant",
            "Your access token could not be refreshed",
            "Failed to refresh token",
        ):
            _, text = self.said([("plain", "x")], lambda c, w=words: (1, f"error: {w}\n"))
            self.assertIn(triage.classify(text, []).verdict, (None, "env"), words)
            self.assertIsNone(limits.detect("codex", text, datetime.now(timezone.utc)))

    def test_the_steps_are_by_name_only_with_no_setup_and_no_harness(self):
        steps = REPO / "tests/vm/steps"
        order = (steps / "ORDER").read_text().split("\n")
        for name in ("gate", "gate-suite"):
            text = (steps / f"{name}.sh").read_text()
            self.assertNotIn(name, order)
            for line in ("# tag: auto", "# harness: none", "# setup: none", "# kernel: no"):
                self.assertIn(line + "\n", text)
            self.assertNotIn("TURNS", text)

    def test_c19r6_every_new_or_changed_step_of_ci_yml_is_drift(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        at = "      - run: npx tsc --noEmit\n"
        for new in (
            "      - run: |\n          node new.mjs\n",
            "      - if: always()\n        run: node new.mjs\n",
            "      - working-directory: x\n        run: npx tsc --noEmit\n",
            "      - name: new\n        run: node new.mjs\n",
            "      - uses: someone/else@v1\n",
            "      - run: npx tsc --noEmit\n        env:\n          X: 1\n",
        ):
            self.assertEqual(len(gate.drift(ci.replace(at, at + new), ["node"], gate.NODE)), 1, new)
        # A block known by name is held to its text; a comment is not text.
        self.assertTrue(gate.drift(ci.replace("cargo test --workspace 2>&1", "cargo test 2>&1"), ["rust"], gate.RUST))
        self.assertEqual(gate.drift(ci.replace(at, "      # a note\n" + at), ["node"], gate.NODE), [])

    def test_c19r3_a_home_that_is_there_stops_the_step_before_root_writes(self):
        # The other gate step of one request: its code owns /home/gate, and
        # root would write through links it planted.
        with tempfile.TemporaryDirectory() as d:
            with (
                mock.patch.object(gate, "HOME", d),
                mock.patch.object(gate, "sh") as sh,
                mock.patch.object(gate, "fetch") as fetch,
                mock.patch.object(gate, "as_gate") as ran,
                mock.patch.object(gate.os.path, "isdir", return_value=True),
            ):
                for suite in (False, True):
                    self.assertIn("one gate step a request", gate.prepare("/x", suite))
                for m in (sh, fetch, ran):
                    m.assert_not_called()

    def test_c19r3_root_writes_nothing_once_the_gates_user_has_run(self):
        did = []

        def ran(cmd):
            did.append("gate")
            return 0, "gate\n" if cmd.startswith("id -Gn") else f"v{gate.NODE_VERSION}\nversion: 0.11.0\n"

        for suite in (False, True):
            did.clear()
            with (
                tempfile.TemporaryDirectory() as d,
                mock.patch.multiple(
                    gate, HOME=d + "/home", TOOLS=d + "/tools", as_gate=ran, sh=lambda *a: did.append(a)
                ),
                mock.patch.object(gate, "fetch", lambda pin, dest: did.append(("fetch", dest))),
                mock.patch.object(gate.os.path, "isdir", lambda p: p.startswith("/root/.rustup")),
                mock.patch.object(gate.os, "makedirs"),
                mock.patch.object(gate.os, "symlink"),
                mock.patch.object(gate, "log"),
            ):
                self.assertIsNone(gate.prepare("/x", suite))
                first = did.index("gate")
                self.assertEqual(set(did[first:]), {"gate"})
                # What is fetched goes to root's own folder, never the user's.
                got = [x[1] for x in did[:first] if x[0] == "fetch"]
                self.assertTrue(got and all(x.startswith(d + "/tools/") for x in got), got)

    def test_the_pinned_node_is_the_major_ci_yml_names(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        self.assertIsNone(gate.node_drift(ci))
        self.assertIn("names Node 26", gate.node_drift(ci.replace('node-version: "24"', 'node-version: "26"')))
        self.assertIn("names Node None", gate.node_drift(""))

    def test_a_failed_or_mismatched_fetch_stops_the_step(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "f").write_text("x")
            url, sha = Path(d, "f").as_uri(), hashlib.sha256(b"x").hexdigest()
            self.assertIsNone(gate.fetch((url, sha), d + "/out"))
            self.assertIn("is not the pinned file", gate.fetch((url, "0" * 64), d + "/out"))
            self.assertIn("could not fetch", gate.fetch((url + "gone", sha), d + "/out"))
            # prepare hands it on and runs nothing after it.
            (Path(d) / "bin").mkdir()
            for suite in (False, True):
                with (
                    mock.patch.object(gate, "HOME", d + "/home"),
                    mock.patch.object(gate, "TOOLS", f"{d}/tools{suite}"),
                    mock.patch.object(gate, "sh"),
                    mock.patch.object(gate.os.path, "exists", return_value=False),
                    mock.patch.object(gate.os.path, "isdir", return_value=True),
                    mock.patch.object(gate, "fetch", return_value="is not the pinned file"),
                    mock.patch.object(gate, "as_gate") as ran,
                ):
                    self.assertEqual(gate.prepare("/x", suite), "is not the pinned file")
                    ran.assert_not_called()

    def test_an_agent_account_on_the_machine_stops_the_step(self):
        with mock.patch.object(gate.os.path, "exists", return_value=True):
            self.assertIn("agent account", gate.prepare("/x", False))

    def suite(self, steps):
        """run-suite.sh over stand-in steps: what it built, set up and ran."""
        with tempfile.TemporaryDirectory() as d:
            vm, src = Path(d, "vm"), Path(d, "src")
            (vm / "steps").mkdir(parents=True)
            for f in ("run-suite.sh", "lib.sh", "provision.sh"):
                shutil.copy(REPO / "tests/vm" / f, vm / f)
            for s, head in steps.items():
                (vm / "steps" / f"{s}.sh").write_text(f"# tag: auto\n{head}\necho ran\n")
            src.mkdir()
            Path(d, "bin").mkdir()
            Path(d, "bin/cargo").write_text(f"#!/bin/sh\ntouch {d}/built\nexit 1\n")
            Path(d, "bin/cargo").chmod(0o755)
            subprocess.run(
                ["bash", str(vm / "run-suite.sh"), "--src", str(src), "--out", d + "/out", *steps],
                check=True,
                stdout=subprocess.DEVNULL,
                env=dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}"),
            )
            logs = {s: Path(d, "out/steps", s + ".log").read_text() for s in steps}
            return Path(d, "built").exists(), Path(d, "out/setup.log").exists(), logs

    def test_run_suite_skips_the_build_and_the_account_only_when_every_step_says_so(self):
        self.assertEqual(self.suite({"gate": "# setup: none"}), (False, False, {"gate": "ran\n"}))
        built, _, logs = self.suite({"gate": "# setup: none", "r01": "#"})
        self.assertTrue(built)
        self.assertIn("build failed", logs["gate"])


if __name__ == "__main__":
    unittest.main()
