#!/usr/bin/env python3
"""Checks that need no Mac of the runs a person starts by hand: with sudo from a
terminal, so that the work runs as derm-runner in an audit session the Mac
runner's step opened, with no terminal (scripts/auto/mac/steps/g2a-bridge,
open_session).

test_bridge_mac.py, which CI runs on Linux and on macOS (bash 3.2), loads these
classes; the whole runs are for Linux alone. What only a Mac shows is in
by-hand.sh, on the macOS runners.

    python3 scripts/auto/ci/test_by_hand.py
"""

import sys
import unittest

import test_g2b_turns


def alone(cls):
    """Of a class whose set-up is borrowed, the borrowed tests are not run again."""
    for n in dir(cls):
        if n.startswith("test_") and n not in cls.__dict__:
            setattr(cls, n, None)
    return cls


@alone
@unittest.skipUnless(sys.platform.startswith("linux"), "the by-hand job runs the script itself on macOS")
class TurnsByHand(test_g2b_turns.Turns):
    """turns.sh, whole, as CI starts it by hand: the person is derm-runner."""

    def setUp(self):
        super().setUp()
        self.write("users", (self.d / "users").read_text() + "derm-runner 501\n")
        self.state.write_text(self.state.read_text().replace("person runner", "person derm-runner"))

    def test_the_macs_own_user_rehearses_only_where_sip_is_off(self):
        out = self.turns(SUDO_USER="derm-runner")
        self.assertIn("g2b-stage1: REHEARSAL OK\n", out)
        self.clean()

    def test_and_nowhere_else(self):
        for sip in (test_g2b_turns.SIP_ON, "", "System Integrity Protection status: unknown"):
            with self.subTest(sip):
                self.write("sip", sip + "\n")
                self.assertIn("rehearsal is not for derm-runner", self.turns(code=64, SUDO_USER="derm-runner"))
                self.assertEqual(self.ran(), [])


if __name__ == "__main__":
    unittest.main()
