"""tests/vm/gate.py, the Linux gate in the VM (D8): a planted failing test, a
formatting error and zero tests run must each fail the step."""

import hashlib
import os
import re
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

    STEP = """      - name: trusted home (root)
        shell: bash
        run: |
          set -euo pipefail
          sudo apt-get update -q
          sudo apt-get install -y -q bubblewrap
          sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
          cargo build --workspace
          t=$(cargo test -p derm-cli --test trusted_home --no-run --message-format=json | jq -r 'select(.target.name == "trusted_home" and .executable != null) | .executable')
          cd crates/derm-cli && sudo env "PATH=$PATH" "$t" --ignored
"""  # noqa: E501
    SEAM = """      - name: model seam (its unit test ran)
        shell: bash
        run: |
          t=run::user::macos::model_seam_core::tests::only_a_loopback_url_is_taken_and_it_replaces_the_tap
          grep -Fxq "test $t ... ok" test.log \\
            || { echo "::error::$t did not run and pass in cargo test"; exit 1; }
"""
    SEAM_OK = "test run::user::macos::model_seam_core::tests::only_a_loopback_url_is_taken_and_it_replaces_the_tap ... ok"
    BRIDGE = "python3 scripts/auto/ci/test_bridge_mac.py"
    RUNNER = "DERM_TEST_STRACE=1 python3 -m unittest discover -s scripts/auto/mac -p 'test_*.py'"
    STRACE = "sudo apt-get update -q && sudo apt-get install -y strace"

    def candidate(self):
        """This tree's ci.yml with the steps the launch candidate's adds."""
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        for at, new in (
            ("      - name: macOS workspaces\n", self.SEAM + self.STEP),
            (
                "      - run: node scripts/windows-holders.test.mjs\n",
                f"      - run: {self.STRACE}\n      - run: {self.RUNNER}\n",
            ),
            ("      - run: node tests/cli-contract/lib/procs.selftest.mjs\n", f"      - run: {self.BRIDGE}\n"),
        ):
            head, job, rest = ci.partition("\n  node:\n" if "run: node " in at else "\n  rust:\n")
            self.assertIn(at, rest)
            ci = head + job + rest.replace(at, new + at, 1)
        return ci

    def ran(self, ci, out, files=()):
        """gate.main over a ci.yml and a tree with `files`, each command's
        output from `out`: its exit code, the commands it ran, and its log."""
        did = []

        def as_gate(cmd):
            did.append(cmd)
            return 0, out(cmd)

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + "/.github/workflows")
            Path(d, ".github/workflows/ci.yml").write_text(ci)
            for f in files:
                Path(d, f).parent.mkdir(parents=True, exist_ok=True)
                Path(d, f).touch()
            with (
                mock.patch.object(gate, "prepare", return_value=None),
                mock.patch.object(gate, "as_gate", as_gate),
                mock.patch("builtins.print") as p,
            ):
                rc = gate.main("gate", d)
        return rc, did, "\n".join(str(c.args[0]) for c in p.call_args_list)

    @staticmethod
    def green(cmd):
        return "test result: ok. 1 passed; 0 failed;\n Tests  1 passed\nRan 1 test in 1s\n\nOK\n"

    def test_the_candidates_new_steps_are_known_and_held_to_their_text_and_job(self):
        ci, plan = self.candidate(), gate.RUST + gate.NODE
        self.assertEqual(gate.drift(ci, ["rust", "node"], plan), [])
        # Any other text of either block is drift, the older root step's too.
        for a, b in (
            ("          sudo apt-get install -y -q bubblewrap\n", ""),
            ("... ok\" test.log", "\" test.log"),
            ("model_seam_core::tests::only", "model_seam_core::tests::another"),
        ):
            self.assertIn(a, ci)
            self.assertEqual(len(gate.drift(ci.replace(a, b), ["rust", "node"], plan)), 1, a)
        at = "      - run: npx tsc --noEmit\n"
        moved = gate.drift(ci.replace(at, self.SEAM + at), ["rust", "node"], plan)
        self.assertEqual([x.split(" [")[0] for x in moved], ["node: model seam (its unit test ran)"])
        # It is known by the command whose output it reads: no such command, drift.
        fewer = [x for x in plan if x[1] != "cargo test --workspace --no-fail-fast"]
        self.assertEqual(
            [x.split(" [")[0] for x in gate.drift(ci, ["rust", "node"], fewer)], ["rust: model seam (its unit test ran)"]
        )

    def test_the_model_seams_test_must_have_run_and_passed_as_ci_ymls_own_step_says(self):
        ci, whole = self.candidate(), "cargo test --workspace --no-fail-fast"
        ok = self.SEAM_OK
        script = "".join(x[10:] for x in self.SEAM.splitlines(True)[3:])
        for line, want in (
            (ok, True),
            ("", False),
            (ok.replace("... ok", "... FAILED"), False),
            (ok.replace("... ok", "... ignored, needs a Mac"), False),
            (ok.replace("test run::", "test other::run::"), False),
            (ok + " ", False),
            ("x " + ok, False),
            ("x\r" + ok, False),
            (ok.replace("_the_tap", "_the_tap_2"), False),
        ):
            with self.subTest(line):
                log = f"test a ... ok\n{line}\n{self.green(whole)}"
                with tempfile.TemporaryDirectory() as d:
                    Path(d, "test.log").write_bytes(log.encode())
                    own = subprocess.run(["bash", "-c", script], cwd=d, stdout=subprocess.DEVNULL).returncode
                self.assertEqual(own == 0, want)
                rc, _, text = self.ran(ci, lambda c, log=log: log if c == whole else self.green(c))
                self.assertEqual(rc == 0, want, text)
                self.assertEqual("did not run and pass" in text, not want)
        # In another command's output it does not count.
        rc, _, _ = self.ran(ci, lambda c: self.green(c) + ("" if c == whole else ok + "\n"))
        self.assertEqual(rc, 1)

    def test_the_bridge_helpers_and_the_mac_runners_tests_run_and_zero_of_them_fails(self):
        seam, none = self.SEAM_OK + "\n", "Ran 0 tests in 0.0s\n\nOK\n"
        rc, did, text = self.ran(self.candidate(), lambda c: seam + self.green(c))
        for tests in (self.BRIDGE, self.RUNNER):
            with self.subTest(tests):
                self.assertEqual((rc, did.count(tests)), (0, 1), text)
                bad, _, said = self.ran(
                    self.candidate(), lambda c, tests=tests: none if c == tests else seam + self.green(c)
                )
                self.assertEqual(bad, 1)
                self.assertIn(f"FAIL {tests}: exit 0, 0 passed, 0 failed: NO TEST RAN", said)

    def test_ci_ymls_own_install_of_strace_is_known_in_its_job_alone(self):
        # It needs sudo, which the gate's user has not; the VM's image has it.
        self.assertRegex((REPO / "tests/vm/provision.sh").read_text(), r"(?m)^\t.*\bstrace$")
        ci, plan, line = self.candidate(), gate.RUST + gate.NODE, f"      - run: {self.STRACE}\n"
        self.assertEqual(ci.count(line), 1)
        other = self.STRACE.replace("strace", "gdb")
        self.assertEqual(gate.drift(ci.replace(self.STRACE, other), ["node"], plan), ["node: " + other])
        at = "      - name: macOS workspaces\n"
        self.assertEqual(gate.drift(ci.replace(at, line + at), ["rust", "node"], plan), ["rust: " + self.STRACE])

    def test_a_commit_from_before_the_new_steps_is_judged_by_its_own_ci_yml(self):
        # main has none of the bridge's tests, the Mac runner's and the seam's:
        # none is asked of it, and the log says what was left out.
        at = "      - name: macOS workspaces\n"
        main = (REPO / ".github/workflows/ci.yml").read_text().replace(at, self.STEP + at)
        rc, did, text = self.ran(main, self.green)
        self.assertEqual(rc, 0, text)
        for tests in (self.BRIDGE, self.RUNNER):
            self.assertNotIn(tests, did)
            self.assertIn(f"not in this commit's ci.yml, so not run: {tests}", text)
        self.assertEqual(len(did), len(gate.RUST + gate.NODE) - 2)
        self.assertRegex(text, r"not in this commit's ci\.yml, so not asked for: model seam \(its unit test ran\)")
        self.assertRegex(text, rf"PASS: {len(did)} of {len(did)} commands, 3 left out(?m:$)")

    BRIDGE_FILE = "scripts/auto/ci/test_bridge_mac.py"
    RUNNER_FILE = "scripts/auto/mac/test_mac_runner.py"
    SEAM_FILE = "crates/derm-cli/src/run/user/macos/model_seam_core.rs"

    def test_m1_a_ci_yml_that_drops_either_ones_tests_is_drift_while_their_file_is_there(self):
        for tests, file in ((self.BRIDGE, self.BRIDGE_FILE), (self.RUNNER, self.RUNNER_FILE)):
            with self.subTest(tests):
                dropped = self.candidate().replace(f"      - run: {tests}\n", "")
                rc, did, text = self.ran(dropped, lambda c: self.SEAM_OK + "\n" + self.green(c), [file])
                self.assertEqual((rc, did.count(tests)), (1, 1), text)
                self.assertIn(f"FAIL: {file} is in the tree and ci.yml does not run it", text)
                # Named with no file: it runs, and its own failure shows.
                _, did, _ = self.ran(self.candidate(), self.green)
                self.assertIn(tests, did)

    def test_m1_the_seams_test_is_asked_for_while_its_file_is_there(self):
        dropped = self.candidate().replace(self.SEAM, "")
        for out, want in ((self.SEAM_OK + "\n", 0), ("", 1)):
            rc, _, text = self.ran(dropped, lambda c, out=out: out + self.green(c), [self.SEAM_FILE])
            self.assertEqual(rc, want, text)
            self.assertEqual("did not run and pass" in text, bool(want))
            self.assertNotIn("so not asked for", text)

    def test_l2_a_step_that_is_cis_alone_is_logged_when_ci_yml_has_lost_it(self):
        def green(c):
            return self.SEAM_OK + "\n" + self.green(c)

        ci = self.candidate()
        _, _, text = self.ran(ci.replace(self.STEP, ""), green)
        self.assertIn("CI's own step is not in this commit's ci.yml: rust: trusted home (root) [2033364d8742]", text)
        _, _, text = self.ran(ci, green)
        self.assertNotIn("trusted home", text)
        # The other gate step's job is not this one's.
        self.assertNotIn("pip install", text)

    def test_c36r2_a_step_that_is_not_run_here_is_drift_in_another_job(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        for at, want in (
            ("      - name: macOS workspaces\n", []),
            ("      - run: npx tsc --noEmit\n", ["node: trusted home (root) [2033364d8742]"]),
        ):
            self.assertIn(at, ci)
            text = ci.replace(at, self.STEP + at)
            self.assertEqual(gate.drift(text, ["rust", "node"], gate.RUST + gate.NODE), want)

    def test_c36r1_root_runs_no_file_the_gates_user_can_write(self):
        """Every program gate.py starts, in a whole run of each step, with all
        of them stubbed. Once the gate's user has run, root starts one thing:
        the line that covers the sign-in volume and becomes that user."""
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        at = "      - name: macOS workspaces\n"
        as_user = (
            r"if \[ -d /srv/signin \]; then mount -t tmpfs -o mode=0755 none /srv/signin \|\| exit 97; fi; "
            r"exec runuser -u gate -- env -i [^;|&]*? /bin/bash -c (?:'.*'|\S+)"
        )
        exists, isdir = os.path.exists, os.path.isdir
        for step in ("gate", "gate-suite"):
            for text in (ci, ci.replace(at, self.STEP + at), self.candidate()):
                ran, wrong = [], []

                def start(argv, *a, ran=ran, wrong=wrong, **kw):
                    script = (
                        argv[4]
                        if list(argv[:4]) == ["unshare", "--mount", "/bin/bash", "-c"] and len(argv) == 5
                        else ""
                    )
                    user = bool(re.fullmatch(as_user, script, re.S)) and set(kw) <= {"stdin", "stdout", "stderr"}
                    if not user and (any(ran) or argv[0].startswith(gate.HOME) or kw.get("shell") or kw.get("cwd")):
                        wrong.append(argv)
                    ran.append(user)
                    out = (
                        "test result: ok. 1 passed; 0 failed;\n Tests  1 passed\nRan 1 test in 1s\nversion: 0.11.0\n"
                    )
                    out += self.SEAM_OK + "\n"
                    out += f'"executable":"{gate.TREE}/target/debug/deps/trusted_home-0a"'
                    out = "gate" if "id -Gn" in script else "v" + gate.NODE_VERSION + "\n" + out
                    return subprocess.CompletedProcess(argv, 0, out.encode())

                with tempfile.TemporaryDirectory() as d, self.subTest(step, root_step=text != ci):
                    os.makedirs(d + "/.github/workflows")
                    Path(d, ".github/workflows/ci.yml").write_text(text)
                    with (
                        mock.patch.object(subprocess, "run", start),
                        mock.patch.object(
                            subprocess, "Popen", side_effect=AssertionError("another way to start one")
                        ),
                        mock.patch.object(os, "system", side_effect=AssertionError("another way to start one")),
                        mock.patch.object(gate, "fetch", return_value=None),
                        mock.patch.object(os, "makedirs"),
                        mock.patch.object(os, "symlink"),
                        mock.patch.object(os.path, "exists", lambda p: p != "/etc/derm/agents.json" and exists(p)),
                        mock.patch.object(
                            os.path, "isdir", lambda p: str(p).startswith("/root/.rustup/") or isdir(p)
                        ),
                        mock.patch.object(gate, "log") as log,
                        mock.patch("builtins.print"),
                    ):
                        rc = gate.main(step, d)
                    self.assertEqual(wrong, [])
                    self.assertEqual(rc, 0, log.call_args_list[-3:])
                    self.assertGreater(sum(ran), len(gate.AUTO))
        # No other file of the suite knows that user or its home.
        for path in (REPO / "tests/vm").rglob("*"):
            if path.suffix in (".sh", ".py") and path.name != "gate.py":
                self.assertNotRegex(path.read_text(), r"/home/gate\b|-u gate\b|runuser -l gate", str(path))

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

    def test_a_vm_without_unzip_gets_the_archives_before_the_gates_user_is_made(self):
        # The Mac runner's tests run its step with the machine's own unzip.
        answers = f"v{gate.NODE_VERSION}\nversion: 0.11.0\n"
        did = []
        for has, suite in ((False, False), (True, False), (False, True)):
            did.clear()
            with (
                tempfile.TemporaryDirectory() as d,
                mock.patch.multiple(
                    gate,
                    HOME=d + "/home",
                    UNZIP=d + ("" if has else "/none"),
                    tools=lambda suite: None,
                    sh=lambda *a: did.append(a),
                    as_gate=lambda cmd: (0, "gate\n" if cmd.startswith("id -Gn") else answers),
                    log=lambda m: None,
                ),
                mock.patch.object(gate.os.path, "isdir", lambda p: p.startswith("/root/.rustup")),
                mock.patch.object(gate.os, "makedirs"),
            ):
                self.assertIsNone(gate.prepare("/x", suite))
            apt = [i for i, x in enumerate(did) if "apt-get" in x]
            if has or suite:
                self.assertEqual(apt, [])
                continue
            self.assertEqual([did[i][-1] for i in apt], ["update", "unzip"])
            self.assertIn("install", did[apt[1]])
            self.assertLess(apt[1], [x[0] for x in did].index("useradd"))

    def test_an_archive_that_fails_settles_nothing(self):
        # sh raises, and main says so with no command run.
        def sh(*argv):
            if "apt-get" in argv:
                raise subprocess.CalledProcessError(100, argv)

        with tempfile.TemporaryDirectory() as d:
            Path(d, ".github/workflows").mkdir(parents=True)
            shutil.copy(REPO / ".github/workflows/ci.yml", Path(d, ".github/workflows/ci.yml"))
            with (
                mock.patch.multiple(gate, HOME=d + "/home", UNZIP=d + "/none", tools=lambda suite: None, sh=sh),
                mock.patch.object(gate.os.path, "isdir", lambda p: p.startswith("/root/.rustup")),
                mock.patch.object(gate, "as_gate") as ran,
                mock.patch.object(gate, "log") as log,
            ):
                self.assertEqual(gate.main("gate", d), 1)
                ran.assert_not_called()
        self.assertIn("not settled: CalledProcessError", log.call_args_list[-1].args[0])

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
            for f in ("run-suite.sh", "lib.sh", "provision.sh", "store_watch.py"):
                shutil.copy(REPO / "tests/vm" / f, vm / f)
            for s, head in steps.items():
                (vm / "steps" / f"{s}.sh").write_text(f"# tag: auto\n{head}\necho ran\n")
            src.mkdir()
            # The build is build.py's since the build user: a stand-in for it.
            (vm / "build.py").write_text(f"open({d + '/built'!r}, 'w').close()\nraise SystemExit(1)\n")
            subprocess.run(
                ["bash", str(vm / "run-suite.sh"), "--src", str(src), "--out", d + "/out", *steps],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            # Without run-suite.sh's own last lines (test_build_user.py).
            logs = {s: re.sub("(?m)^STORE .*\n", "", Path(d, "out/steps", s + ".log").read_text()) for s in steps}
            return Path(d, "built").exists(), Path(d, "out/setup.log").exists(), logs

    def test_run_suite_skips_the_build_and_the_account_only_when_every_step_says_so(self):
        self.assertEqual(self.suite({"gate": "# setup: none"}), (False, False, {"gate": "ran\n"}))
        built, _, logs = self.suite({"gate": "# setup: none", "r01": "#"})
        self.assertTrue(built)
        self.assertIn("build failed", logs["gate"])


if __name__ == "__main__":
    unittest.main()
