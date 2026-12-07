"""T4's sign-ins go the product's way (Tony, 3 Dec 18:06). At 662d83e
signin.sh started each harness as derm-box directly; the account's table
(/etc/derm/agents.nft) leaves it loopback only, so Claude Code got EAI_AGAIN
and nothing was signed in. derm's own route is `derm agents login <harness>
--account <name>` (crates/derm-cli/src/agents/mod.rs `login`): run by the
owner at a terminal, it opens derm's sign-in tunnel (a loopback proxy that
admits only the harness's sign-in hosts on 443, agents/tunnel.rs) and runs the
harness's own sign-in as the account through it, writing into the account's
store (agents/signin.rs `store_dir`, `login_env`). It knows claude-code and
codex only (agents/harness.rs ALL), so Pi has no product sign-in at this derm.
The same run's installer could not set the account's audit rules: signin.sh
ran install.sh with no derm-audit-feed installed; run-suite.sh installs it
before install.sh, so T4 does the same."""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SIGNIN = (REPO / "tests" / "vm" / "signin.sh").read_text()
RUN_SUITE = (REPO / "tests" / "vm" / "run-suite.sh").read_text()


def code(text):
    """The script without comments, each continued line joined."""
    text = text.replace("\\\n", " ")
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


class Route(unittest.TestCase):
    def test_no_harness_is_started_as_the_account_around_the_tunnel(self):
        for line in code(SIGNIN).splitlines():
            if "derm-box" in line and re.search(r"/usr/local/bin/(claude|codex|pi)\b", line):
                self.fail("signin.sh starts a harness as the account with no route out: " + line.strip())

    def test_each_sign_in_is_derm_agents_login_as_the_owner(self):
        c = code(SIGNIN)
        self.assertRegex(c, r'runuser -u (tester|"\$PERSON") -- .*derm agents login "\$h" --account box')

    def test_the_agent_table_is_left_alone(self):
        c = code(SIGNIN)
        for word in ("nft ", "agents.nft", "iptables", "ufw "):
            self.assertNotIn(word, c)

    def test_the_store_is_bound_before_the_login_and_released_after(self):
        c = code(SIGNIN)
        bind = c.index('mount --bind "$s" "$STORE/$h"')
        # The sign-in is the function login, called in both of T4's forms.
        self.assertIn("/usr/local/bin/derm agents login", c[c.index("login() {"):bind])
        login = c.index("until login &&")
        release = c.index('umount "$STORE/$h"', c.index("login ||", login))
        self.assertLess(bind, login)
        self.assertLess(login, release)

    def test_pi_is_not_signed_in_without_a_product_route(self):
        c = code(SIGNIN)
        self.assertNotIn("pi auth login", c)
        self.assertIn("no sign-in route for Pi", c)


class Audit(unittest.TestCase):
    def check(self, text, name):
        c = code(text)
        installer = c.index("packaging/linux/agent-user/install.sh")
        feed = c.find("derm-audit-feed")
        self.assertNotEqual(feed, -1, "%s never installs derm-audit-feed" % name)
        self.assertLess(feed, installer, "%s runs install.sh before derm-audit-feed is installed" % name)
        self.assertRegex(c[:installer], r'install -m 0755 .*/usr/local/bin/\$b')

    def test_signin_installs_the_feed_before_the_installer(self):
        self.check(SIGNIN, "signin.sh")

    def test_run_suite_does_too(self):
        self.check(RUN_SUITE, "run-suite.sh")

    def test_signin_builds_derm_from_the_whole_tree(self):
        c = code(SIGNIN)
        self.assertNotRegex(c, r'git archive --format=tar "refs/check/\$BRANCH" packaging')
        # build.py runs cargo, as a user that has nothing (C40).
        self.assertIn("build.py build /root/derm-src /root/derm-bin", c)
        self.assertIn("cargo build --locked", (REPO / "tests/vm/build.py").read_text())


if __name__ == "__main__":
    unittest.main()
