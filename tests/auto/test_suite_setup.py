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
"""

import re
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
        self.assertRegex(c, r'grep -q "r06-done" \|\| fail')


if __name__ == "__main__":
    unittest.main()
