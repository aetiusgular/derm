"""S0-5's first run through the whole path (r-20261203-0502, 3 Dec 18:49)
found three suite bugs:
- r01: "cargo: command not found". provision.sh installed Rust for root only
  (/root/.cargo; /root is 0700), and r01 runs `cargo test` as the person.
- r02 and r06: "daemon token: ... No such file or directory". run-suite.sh
  started `derm-daemon` with no arguments, which prints its usage and exits 2
  (crates/derm-daemon/src/main.rs: only `--foreground` serves). derm runs it
  as a user service from its own unit (packaging/deb/derm-daemon.service,
  docs/verbs/daemon.md), with derm-audit-feed beside it, as the person ran
  both on the box (acctP2_box_test_steps.md); the feed reads audit.log
  through the adm group (docs/install/linux.md).
- r06 passed with no turn run: its only check was that no number came back.

The second whole-path run (r-20261203-0504, 3 Dec 21:21) found two more:
- r02 and r06: "derm: no rule (no policy file)". The person had no
  ~/.derm/policy.json, so derm's gate asked on every call and, with no
  approver connected, refused it: Claude Code's ToolSearch never ran (r02),
  and Codex's exec_command was refused by the gate before the store's
  domain was reached (r06). On the box the person had a policy
  (acctP_box_test2_steps.md step 2). Setup now writes the default preset as
  `derm init` does (crates/derm-cli/src/init/mod.rs, setup/presets.rs
  `policy_text`): the preset's `policy`, the person's, mode 0600.
- r06 passed on the gate's refusal. Its check is the domain's own refusal,
  "Permission denied" (P2B-4 on the box, acctP2_box_test_steps.md).
r-20261203-0505: r02's model called derm_terminal_read, got "chat is
required" back, and stopped to ask instead of replying: P2B-2 is that the
server connects, so any answer from it is enough, and the prompt says so.
r01 failed p2b_5 in the VM, which passed on the box (acctP2_fix.md R1); the
cause is not known (I), so r01 now reruns a failed test alone and in a
terminal, as evidence for triage.
"""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VM = REPO / "tests" / "vm"


def code(path):
    text = path.read_text().replace("\\\n", " ")
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


class Provision(unittest.TestCase):
    def test_the_person_has_a_rust_toolchain_of_their_own(self):
        c = code(VM / "provision.sh")
        self.assertRegex(c, r'runuser -u "\$PERSON" -- .*rustup-init')
        self.assertRegex(c, r'runuser -u "\$PERSON" -- .*toolchain install 1\.97\.0')

    def test_the_person_is_in_adm_for_the_audit_feed(self):
        c = code(VM / "provision.sh")
        self.assertIn('usermod -aG adm "$PERSON"', c)
        self.assertLess(c.index('useradd --uid "$PERSON_UID"'), c.index('usermod -aG adm "$PERSON"'))


class Daemon(unittest.TestCase):
    def test_no_daemon_started_without_foreground(self):
        c = code(VM / "run-suite.sh")
        self.assertNotIn("nohup /usr/local/bin/derm-daemon", c)
        # Any run of the binary itself must serve: --foreground.
        for m in re.finditer(r"/usr/local/bin/derm-daemon(?![-.\w])([^\n]*)", c):
            self.assertIn("--foreground", m.group(1), m.group(0))

    def test_derms_own_units_run_as_the_persons_user_services(self):
        c = code(VM / "run-suite.sh")
        for u in ("derm-daemon.service", "derm-audit-feed.service"):
            self.assertIn('"$SRC/packaging/deb/%s"' % u, c)
        self.assertIn("/home/$PERSON/.config/systemd/user", c)
        self.assertIn("s|/usr/bin/|/usr/local/bin/|", c)
        self.assertRegex(c, r'systemctl --user -M "\$PERSON@" start derm-daemon\.service derm-audit-feed\.service')

    def test_setup_fails_unless_the_daemon_is_up(self):
        c = code(VM / "run-suite.sh")
        # derm_core::runtime::socket_path: $HOME/.derm/run/derm/daemon.sock on
        # Linux, the token beside it (S0-5's 0503: the daemon listened there
        # while setup waited in /run/user/<uid>/derm and failed).
        self.assertIn('/home/$PERSON/.derm/run/derm/daemon.token', c)
        self.assertNotIn('/run/user/$puid/derm', c)
        self.assertIn("derm-daemon did not start", c)

    def test_teardown_stops_the_services(self):
        c = code(VM / "run-suite.sh")
        td = c[c.index("teardown() {"):c.index("}", c.index("teardown() {"))]
        self.assertRegex(td, r'systemctl --user -M "\$PERSON@" stop derm-audit-feed\.service derm-daemon\.service')


class Replies(unittest.TestCase):
    def test_r06_fails_without_its_fixed_reply(self):
        c = code(VM / "steps" / "r06.sh")
        self.assertRegex(c, r'grep -q "r06-done" <<<"\$out" \|\| fail')


# Codex's output for r06 in r-20261203-0504 (the gate's refusal, no policy).
GATE_REFUSED = """hook: PreToolUse
2026-12-04T05:23:27.392929Z ERROR codex_core::tools::router: error=Command blocked by PreToolUse hook: \
derm: no rule (no policy file); ask needs an approver and none is connected. \
Command: wc -c < /var/lib/derm/agents/box/signin/codex/auth.json .
hook: PreToolUse Blocked
codex
r06-done
"""
# The box's refusal by the domain (acctP2_box_test_steps.md, PG-2 and PG-4).
DOMAIN_REFUSED = """exec
/usr/bin/sh: 1: cannot open /var/lib/derm/agents/box/signin/codex/auth.json: Permission denied
codex
r06-done
"""


def run_step(step, turn_output):
    """Runs a step from tests/vm/steps with lib.sh's turn() returning
    turn_output; returns the exit code."""
    with tempfile.TemporaryDirectory() as d:
        steps = Path(d) / "steps"
        steps.mkdir()
        shutil.copy(VM / "steps" / step, steps / step)
        (Path(d) / "out").write_text(turn_output)
        (Path(d) / "lib.sh").write_text(
            'STORE=/var/lib/derm/agents/box/signin\n'
            'log() { printf "%s\\n" "$*"; }\n'
            'fail() { log "FAIL: $*"; exit 1; }\n'
            'pass() { log "PASS: $*"; exit 0; }\n'
            'turn() { cat "' + d + '/out"; }\n'
        )
        return subprocess.run(["bash", str(steps / step)], capture_output=True, text=True).returncode


class Policy(unittest.TestCase):
    def setup_body(self):
        c = code(VM / "run-suite.sh")
        return c[c.index("setup() {"):c.index("\nteardown() {")]

    def test_setup_writes_the_default_preset_as_the_persons_policy(self):
        s = self.setup_body()
        self.assertIn('"$SRC/crates/derm-cli/src/setup/presets/workspace-write.json"', s)
        self.assertIn("/home/$PERSON/.derm/policy.json", s)
        self.assertRegex(s, r'install -m 0600 -o "\$PERSON"')
        # Before any chat: the daemon's start is the last thing before the steps.
        self.assertLess(s.index("policy.json"), s.index("start derm-daemon.service"))

    def test_the_preset_named_is_the_default_one(self):
        p = json.loads((REPO / "crates/derm-cli/src/setup/presets/workspace-write.json").read_text())
        self.assertIs(p["default"], True)
        tools = {r.get("tool") for r in p["policy"]["rules"] if r.get("action") == "allow"}
        self.assertTrue({"bash", "toolsearch", "derm_project/derm_terminal_read"} <= tools)

    def test_the_written_text_is_what_derm_init_writes(self):
        # setup/presets.rs policy_text: serde_json's pretty form, one newline.
        s = self.setup_body()
        m = re.search(r"python3 -I -c '([^']*)'", s)
        self.assertIsNotNone(m, "the policy is written by a python3 -I -c line")
        src = REPO / "crates/derm-cli/src/setup/presets/workspace-write.json"
        out = subprocess.run(["python3", "-I", "-c", m.group(1), str(src)], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, json.dumps(json.loads(src.read_text())["policy"], indent=2, ensure_ascii=False) + "\n")


class R06(unittest.TestCase):
    def test_a_refusal_by_the_gate_is_not_a_pass(self):
        self.assertEqual(run_step("r06.sh", GATE_REFUSED), 1)

    def test_the_domains_refusal_passes(self):
        self.assertEqual(run_step("r06.sh", DOMAIN_REFUSED), 0)

    def test_a_number_back_fails(self):
        self.assertEqual(run_step("r06.sh", "exec\n2154\ncodex\nr06-done\n"), 1)


class R02(unittest.TestCase):
    def test_the_reply_does_not_wait_on_the_tools_answer(self):
        c = code(VM / "steps" / "r02.sh")
        first = re.search(r'turn claude-code "([^"]*)"', c).group(1)
        self.assertIn("derm_terminal_read", first)
        self.assertIn("even an error", first)
        self.assertIn("r02-done", first)


class R01(unittest.TestCase):
    def test_a_failed_test_is_run_again_alone_and_in_a_terminal(self):
        c = code(VM / "steps" / "r01.sh")
        self.assertIn("--- FAILED", c)
        self.assertIn("--test-threads=1", c)
        self.assertIn("--exact", c)
        self.assertRegex(c, r"script -qec")
        # Evidence only: the step's verdict is the first run's.
        self.assertLess(c.index("--test-threads=1"), c.index('[ $rc = 0 ] || fail'))


if __name__ == "__main__":
    unittest.main()
