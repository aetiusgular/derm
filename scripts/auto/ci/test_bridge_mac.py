#!/usr/bin/env python3
"""Linux-runnable checks of bridge-mac.sh's record and clean-up (G2a line 6,
fix round 2; status doc g2a_bridge_fix2.md).

Run m-20261219-0142 on Tony's Mac stopped at `FAIL: install.sh` and the
record kept no reason: the script printed install.sh's tail as bare lines,
which the Mac runner's step drops (it keeps only `  pass|FAIL|note|LEFT: `,
`== ` and `bridge-mac: ` lines). And its clean-up ran derm's undo only when
the account existed, so a stop before the account left derm's root copies
and 100-derm.conf with no undo even tried.

These tests source bridge-mac.sh (sourced, it defines its functions and
returns before any check or change) in bash with stand-ins defined as shell
functions, and run its helpers and its EXIT trap's clean-up. Nothing runs as
root on purpose and nothing outside a temporary folder is touched.

    python3 scripts/auto/ci/test_bridge_mac.py
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "bridge-mac.sh"

# Stand-ins that look like what must never reach the record.
GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
PAT = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"
ANT = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz0123456789"
PF_TOKEN = "9941715821290441041"
URL_SECRET = "s3cr3tpass"


def bash(body, env=None):
    """Sources bridge-mac.sh, then runs `body`, in a fresh bash."""
    prog = f'source "{SCRIPT}" || exit 97\n{body}\n'
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    e.update(env or {})
    return subprocess.run(
        ["/bin/bash", "-c", prog], capture_output=True, text=True, env=e, timeout=60
    )


class Sourced(unittest.TestCase):
    def test_sourcing_changes_nothing_and_returns_before_the_checks(self):
        # Sourced with none of the variables a run needs: a run would stop
        # ("set DERM_ROOT_MACOS_TEST=1", exit 2); sourced, it returns 0.
        p = bash('echo "after"')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout, "after\n")
        self.assertNotIn("DERM_ROOT_MACOS_TEST", p.stderr)

    def test_run_directly_it_still_refuses_without_its_switch(self):
        p = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin"},
            timeout=60,
        )
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("set DERM_ROOT_MACOS_TEST=1", p.stderr)


class Notes(unittest.TestCase):
    """(a) install.sh's and the undo's tails reach the record as note lines,
    cut, with nothing token-like."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)

    def notes(self, label, text, n=None):
        f = self.d / "out"
        f.write_bytes(text.encode() if isinstance(text, str) else text)
        arg = f" {n}" if n is not None else ""
        p = bash(f'notes_of "{label}" "{f}"{arg}')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_install_out_tail_becomes_note_lines_the_step_keeps(self):
        out = self.notes(
            "install",
            "== 3. system extensions (contract C4: one may answer DNS in front of pf)\n"
            "0 extension(s)\n"
            "== 4. the account derm-cim15, by derm's root copy\n"
            "   $ /usr/local/lib/derm/bin/derm agents macos-install --account cim15 --subscription CI\n"
            "derm agents: /usr/lib/cron/tabs/derm-cim15 could not be read: Operation not permitted (os error 1); "
            "so derm cannot tell whether derm-cim15 has a crontab\n"
            "install.sh: the root copy's 'agents macos-install' stopped (above); undo with: "
            "sudo /usr/local/lib/derm/agent-user/uninstall.sh --account cim15\n",
        )
        lines = out.splitlines()
        self.assertTrue(lines)
        # The step's own filter (steps/g2a-bridge line 303) keeps every one.
        keep = re.compile(r"^(  (pass|FAIL|note|LEFT): |== |bridge-mac: )")
        for line in lines:
            self.assertTrue(line.startswith("  note: install: "), line)
            self.assertRegex(line, keep)
        self.assertIn("Operation not permitted", out)
        self.assertIn("/usr/lib/cron/tabs/derm-cim15", out)
        self.assertIn("uninstall.sh --account cim15", out)
        self.assertIn("== 4. the account derm-cim15", out)

    def test_only_the_tail_and_each_line_cut(self):
        text = "".join(f"line {i} " + "x" * 600 + "\n" for i in range(40))
        lines = self.notes("install", text, 12).splitlines()
        self.assertEqual(len(lines), 12)
        self.assertTrue(lines[0].startswith("  note: install: line 28 "), lines[0])
        self.assertTrue(lines[-1].startswith("  note: install: line 39 "), lines[-1])
        for line in lines:
            self.assertLessEqual(len(line), 340, line)

    def test_the_default_is_twelve_lines(self):
        text = "".join(f"l{i}\n" for i in range(30))
        self.assertEqual(len(self.notes("install", text).splitlines()), 12)

    def test_nothing_token_like_reaches_the_record(self):
        text = (
            f"curl: Authorization: Bearer {GH_TOKEN}\n"
            f"token={PAT}\n"
            f"key {ANT} here\n"
            f"pf token {PF_TOKEN} kept\n"
            f"proxy http://derm:{URL_SECRET}@127.0.0.1:4711/ up\n"
            "password: hunter2hunter2\n"
            "a sha256 " + "a" * 64 + " read back\n"
        )
        out = self.notes("undo", text)
        for secret in (GH_TOKEN, PAT, ANT, PF_TOKEN, URL_SECRET, "hunter2hunter2", "a" * 64):
            self.assertNotIn(secret, out)
        # What is not a secret stays readable.
        self.assertIn("127.0.0.1:4711", out)
        self.assertIn("kept", out)
        self.assertEqual(len(out.splitlines()), 7)
        for line in out.splitlines():
            self.assertTrue(line.startswith("  note: undo: "), line)

    def test_control_characters_go(self):
        out = self.notes("install", b"a\x1b[31mred\x07\x00b\r\nnext\n")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertNotIn("\r", out)
        self.assertIn("  note: install: a[31mredb\n", out)
        self.assertIn("  note: install: next\n", out)

    def test_an_empty_or_missing_output_says_so(self):
        self.assertEqual(self.notes("install", ""), "  note: install: (no output)\n")
        p = bash(f'notes_of install "{self.d}/none"')
        self.assertEqual(p.stdout, "  note: install: (no output)\n")


# The stand-ins every clean-up test uses: `id` answers for the accounts as
# the test says, pkill does nothing, and derm's undo is a fake that logs its
# arguments and answers as derm's does with no registry.
STUBS = r"""
id() {
	case "$1" in
		-A) printf 'auid=%s\nmask.success=0x00000000\nasid=100004\ntermid_addr.port=0x0000c350\ntermid_addr.addr[0]=0x0a000001\nflags=0x6000\n' "$T_AUID"; return 0 ;;
		-u) [ "$2" = "$P" ] && { echo "$T_PUID"; return 0; }; return 1 ;;
	esac
	case " $T_ACCOUNTS " in *" $1 "*) echo "uid=601($1)"; return 0 ;; esac
	return 1
}
pkill() { echo "pkill $*" >>"$T_LOG"; }
"""

UNDO = """#!/bin/sh
echo "undo $*" >>"{log}"
echo "== 0. this copy and derm's root copy, with the root helper, against /private/etc/derm/install.sha256"
echo "== 1. the account derm-$2, and with the last account derm's root files, by derm's root copy"
echo "derm agents: no registry at /private/etc/derm/agents.json: derm knows no account to remove"
echo "uninstall.sh: the root copy's 'agents macos-uninstall' did not finish (above); run this again" >&2
exit {code}
"""


class Cleanup(unittest.TestCase):
    """(b) the EXIT trap runs derm's own undo after an install was tried,
    whether or not the account exists, and records why it stopped."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.lib = self.d / "lib"
        (self.lib / "agent-user").mkdir(parents=True)
        self.log = self.d / "log"
        self.log.write_text("")
        self.s = self.d / "s"
        self.s.mkdir()

    def undo(self, code=1):
        u = self.lib / "agent-user/uninstall.sh"
        u.write_text(UNDO.format(log=self.log, code=code))
        u.chmod(0o755)

    def cleanup(self, tried_a, tried_b, accounts="", daemon=""):
        body = (
            STUBS
            + f'LIB="{self.lib}" SLUG=cim15 A=derm-cim15 P=derm-runner S="{self.s}"\n'
            + f'SWITCH="{self.d}/switch" DAEMON="{daemon}"\n'
            + f"TRIED_A={tried_a} TRIED_B={tried_b}\n"
            + "cleanup\n"
        )
        p = bash(
            body,
            {"T_LOG": str(self.log), "T_ACCOUNTS": accounts, "T_AUID": "502", "T_PUID": "502"},
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout, self.log.read_text()

    def test_a_tried_install_whose_account_is_not_there_still_gets_derms_undo(self):
        self.undo(code=1)
        out, log = self.cleanup(tried_a=1, tried_b=0)
        self.assertEqual(log, "undo --account cim15 --yes\n")
        self.assertIn("  LEFT: the undo failed\n", out)
        # Why, in the record: derm's undo's own words, as notes.
        self.assertIn("  note: the undo: derm agents: no registry at /private/etc/derm/agents.json", out)
        self.assertIn("  note: the undo: uninstall.sh: the root copy's 'agents macos-uninstall' did not finish", out)
        self.assertIn(f"  LEFT: {self.lib}\n", out)
        self.assertFalse(self.s.exists())

    def test_both_tried_both_undone_second_account_first(self):
        self.undo(code=0)
        out, log = self.cleanup(tried_a=1, tried_b=1)
        self.assertEqual(log, "undo --account cim15b --yes\nundo --account cim15 --yes\n")
        self.assertNotIn("failed", out)

    def test_nothing_tried_and_no_account_runs_no_undo(self):
        # The refusal checks' exits, before any install: nothing of derm's
        # to undo, and no undo note.
        self.undo(code=1)
        out, log = self.cleanup(tried_a=0, tried_b=0)
        self.assertEqual(log, "")
        self.assertNotIn("undo", out)

    def test_an_account_that_is_there_is_undone_as_before(self):
        self.undo(code=0)
        out, log = self.cleanup(tried_a=0, tried_b=0, accounts="derm-cim15 derm-cim15b")
        self.assertEqual(log, "undo --account cim15b --yes\nundo --account cim15 --yes\n")

    def test_no_undo_program_means_no_undo_and_no_failure_claimed(self):
        out, log = self.cleanup(tried_a=1, tried_b=1)
        self.assertEqual(log, "")
        self.assertNotIn("undo failed", out)

    def test_the_second_accounts_undo_failing_is_said_apart(self):
        self.undo(code=1)
        out, _ = self.cleanup(tried_a=0, tried_b=1)
        self.assertIn("  LEFT: the second account's undo failed\n", out)
        self.assertIn("  note: the second account's undo: derm agents: no registry", out)


class Before(unittest.TestCase):
    """What the record says before the first real install: the two things
    derm's root copy refuses on before any change that a run over SSH can
    differ in (fix 2 triage, causes 1 and 2), read only."""

    def test_audit_user_and_cron_reads_are_noted_without_the_terminal_address(self):
        with tempfile.TemporaryDirectory() as d:
            body = (
                STUBS
                + "P=derm-runner A=derm-cim15\n"
                + f'CRON="{d}/cron"\n'
                + f'mkdir -p "$CRON/jobs"\n'
                + f'SUDOERS_D="{d}/sudoers.d"\n'
                + 'mkdir -p "$SUDOERS_D" && : >"$SUDOERS_D/derm-runner" && : >"$SUDOERS_D/derm-derm-runner.derm-new" && : >"$SUDOERS_D/other"\n'
                + "before_install\n"
            )
            p = bash(body, {"T_AUID": "4294967295", "T_PUID": "502", "T_LOG": f"{d}/log", "T_ACCOUNTS": ""})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        out = p.stdout
        self.assertIn("  note: before the install: the audit user id here is 4294967295; derm-runner is uid 502", out)
        self.assertIn("  note: before the install: lstat ", out)
        self.assertIn("tabs/derm-cim15: No such file or directory", out)
        self.assertIn("  note: before the install: read ", out)
        # Cause 1 of the triage (root_cmd.rs other_rules): a derm-* file in
        # sudoers.d that is not derm-<person> refuses the install; names only.
        self.assertIn(
            "  note: before the install: derm-* files in sudoers.d: derm-derm-runner.derm-new derm-runner "
            "(derm's root copy refuses an install while one is there that is not derm-derm-runner)",
            out,
        )
        self.assertNotIn(" other", out)
        self.assertNotIn("0x0a000001", out)
        self.assertNotIn("termid", out)
        for line in out.splitlines():
            self.assertTrue(line.startswith("  note: before the install: "), line)


class Wiring(unittest.TestCase):
    """The run's own lines use the helpers (read from the script's text)."""

    def setUp(self):
        self.text = SCRIPT.read_text()

    def test_every_install_and_undo_output_goes_through_notes_of(self):
        for label, out in (
            ("install", "install.out"),
            ("the second account's install", "install-b.out"),
            ("the second account's undo", "undo-b.out"),
            ("the undo", "undo.out"),
        ):
            self.assertRegex(self.text, re.escape(f'notes_of "{label}" "$S/{out}"'))
        # No bare tail of an output: the step would drop it.
        self.assertNotRegex(self.text, r'(?m)^[^#]*\btail -[0-9]+ "\$S/(install|undo)')

    def test_each_install_is_marked_tried_before_it_runs_and_untried_after_its_undo(self):
        t = self.text
        self.assertLess(t.index("TRIED_A=1"), t.index('sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS'))
        self.assertLess(t.index("TRIED_B=1"), t.index('sh "$PKG/install.sh" --account "${SLUG}b"'))
        self.assertRegex(t, r'uninstall\.sh" --account "\$\{SLUG\}b" --yes >"\$S/undo-b\.out" 2>&1 && TRIED_B=0')
        self.assertRegex(t, r'uninstall\.sh" --account "\$SLUG" --yes >"\$S/undo\.out" 2>&1 && TRIED_A=0')

    def test_the_audit_and_cron_notes_come_before_the_first_real_install(self):
        t = self.text
        self.assertLess(t.index("\nbefore_install\n"), t.index('echo "== one real account chat (M1-4)"'))


if __name__ == "__main__":
    unittest.main()
