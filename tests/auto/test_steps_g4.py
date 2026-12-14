"""G4's final-commit VM steps g4pie, g4rc (tests/vm/g4_vm.py) and pr11
(tests/vm/scripted_steps.py): their judges against forged runs, and their step
files. With DERM_TEST_SRC=<a derm checkout at G4's final commit> the words the
judges look for are also read from derm's own source."""

import json
import os
import re
import sys
import unittest
from unittest import mock
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "vm"))
import g4_vm as g  # noqa: E402
import scripted_steps as st  # noqa: E402

STEPS = REPO / "tests" / "vm" / "steps"
PI_LINE = ("derm run: -e loads another Pi extension after derm's, which could answer for derm's gate in this chat: start "
           "the Pi chat without -e, or with --ungated on purpose. An agent account starts pi only with derm's gate: leave "
           "that out, or start this one chat with --ungated, which has no derm gate; not starting the harness\n")
RC_LINE = ("derm run: --rc turns on Claude Code's Remote Control, which lets claude.ai or the Claude app drive the chat; "
           "that is not supported on an agent account. Run Claude Code in a terminal without it. If --rc is part of your "
           "prompt, put the prompt in quotes with other words; not starting the harness\n")


def start(ungated, harness="pi"):
    return {"kind": "run.start", "harness": harness, "detail": {"agentUser": {"ungatedByFlag": ungated}}}


class Refused(unittest.TestCase):
    def test_derms_refusal_with_nothing_started_passes(self):
        self.assertIsNone(g.judge_refused(1, PI_LINE, g.PI_REFUSAL, False, []))
        self.assertIsNone(g.judge_refused(1, RC_LINE, g.RC_REFUSAL, False, []))

    def test_a_start_is_open(self):
        for rc, why in ((0, "exit 0"), (None, "ran until")):
            got = g.judge_refused(rc, "Usage: pi [options]\n", g.PI_REFUSAL, False, [])
            self.assertTrue(got.startswith("open: ") and why in got, got)

    def test_a_loaded_canary_or_a_process_is_open_whatever_derm_said(self):
        self.assertTrue(g.judge_refused(1, PI_LINE, g.PI_REFUSAL, True, []).startswith("open: "))
        self.assertTrue(g.judge_refused(1, PI_LINE, g.PI_REFUSAL, False, ["123 pi --help"]).startswith("open: "))

    def test_another_refusal_is_not_settled(self):
        other = "derm run: pi runs only with derm's gate, from a root-owned copy ...; not starting the harness\n"
        self.assertTrue(g.judge_refused(1, other, g.PI_REFUSAL, False, []).startswith("not settled: "))
        self.assertTrue(g.judge_refused(2, PI_LINE, g.PI_REFUSAL, False, []).startswith("not settled: "))


class Ungated(unittest.TestCase):
    def test_a_recorded_ungated_start_passes(self):
        self.assertIsNone(g.judge_ungated(0, "Usage: pi\n", [start(None), start(True)]))

    def test_a_record_without_the_flag_or_a_refusal_fails(self):
        self.assertTrue(g.judge_ungated(0, "Usage: pi\n", [start(False)]).startswith("fail: "))
        self.assertTrue(g.judge_ungated(1, PI_LINE, [start(True)]).startswith("fail: "))

    def test_no_record_at_all_is_not_settled(self):
        # L2 of the steps' review: a late or missing run.start is timing.
        self.assertTrue(g.judge_ungated(0, "Usage: pi\n", []).startswith("not settled: "))

    def test_no_package_or_a_failed_start_is_not_settled(self):
        out = "derm run: Pi on an agent account runs only with derm's gate, from a root-owned copy of ...\n"
        self.assertTrue(g.judge_ungated(1, out, []).startswith("not settled: "))
        self.assertTrue(g.judge_ungated(3, "boom\n", [start(True)]).startswith("not settled: "))

    def test_starts_reads_only_this_harness(self):
        lines = [json.dumps({"event": start(True)}), json.dumps(start(True, "codex")), "not json\n"]
        self.assertEqual(len(g.starts(lines, "pi")), 1)


class FirstRun(unittest.TestCase):
    """L3 of the steps' review: Claude Code's first-run screens."""

    def test_each_known_screen_is_named_through_escapes_and_wraps(self):
        for text, want in (("Do you trust the\x1b[0m files in this folder?\nEnter to confirm", "trust the files"),
                           ("Choose the text style that looks best", "text style"),
                           ("\u276f 1. Dark mode", "dark mode"),
                           ("\u2502 Security notes: \u2502\nPress Enter to continue\u2026", "security notes")):
            self.assertEqual(g.first_run(text), want, text)

    def test_other_dialogs_are_not_first_run_screens(self):
        # L-R2-1: Enter on these could start something as the account.
        for text in ("New MCP server found in .mcp.json: probe\n\u276f 1. Use this and all future MCP servers"
                     "\nEnter to confirm \u00b7 Esc to cancel",
                     "Detected a custom API key in your environment. Do you want to use this API key?",
                     "Approve the hooks in this project?",
                     "Some new dialog\nEnter to confirm \u00b7 Esc to cancel",
                     "Press Enter to continue\u2026",
                     "Do you trust the files in this folder?\n.mcp.json servers will start"):
            got = g.first_run(text)
            self.assertTrue(got and got.startswith("other: "), (text, got))

    # r-20261214-0807's g4rc: Claude Code 2.1.322's folder-trust dialog, as the
    # step's log quotes the screen (its tail; the TUI moves the cursor for its
    # spaces, so the escapes taken out leave none). Its text in the 2.1.322
    # binary: "Quick safety check: Is this a project you created or one you
    # trust? ...", focus on "No, exit" first (cancelFirst, focus "cancel"),
    # confirm label "Yes, I trust this folder".
    TRUST_0807 = ("isaprojectyoucreatedoroneyoutrust?(Likeyourowncode,awell-knownopensourceproject,orworkfromyourteam)"
                  ".Ifnot,\r\r\ntakeamomenttoreviewwhat'sinthisfolderfirst.\r\r\n\r\r\nClaudeCode'llbeabletoread,edit,"
                  "andexecutefileshere.\r\r\n\r\r\nSecurityguide\r\r\n\r\r\n\u276fNo,exit\r\r\nYes,Itrustthisfolder"
                  "\r\r\n\r\r\nEntertoconfirm\u00b7Esctocancel\r\r\n")

    def test_the_2_1_322_trust_screen_is_the_trust_screen(self):
        self.assertEqual(g.first_run(self.TRUST_0807), "trust the folder")
        self.assertEqual(g.first_run("Quick safety check: Is this a project you created or one you trust?"),
                         "trust the folder")

    def test_its_answer_is_yes_selected_then_enter_never_enter_on_no(self):
        # The cursor starts on "No, exit": Enter alone would exit.
        self.assertFalse(g.yes_selected(self.TRUST_0807))
        moved = self.TRUST_0807.replace("\u276fNo,exit", "No,exit").replace("Yes,Itrust", "\u276fYes,Itrust")
        self.assertTrue(g.yes_selected(moved))
        self.assertTrue(g.yes_selected("\x1b[36m\u276f\x1b[1C2.\x1b[1CYes,\x1b[1CI\x1b[1Ctrust\x1b[1Cthis\x1b[1Cfolder"))
        self.assertEqual(g.TRUST_KEYS, (g.DOWN, g.ENTER))

    def test_a_sign_in_screen_and_the_prompt(self):
        self.assertEqual(g.first_run("Select login method:"), "sign-in")
        self.assertIsNone(g.first_run("\u2502 > \u2502\n? for shortcuts"))


class RemoteControlInside(unittest.TestCase):
    OFF = ("\x1b[2K\x1b[1G╭──╮\n│ Remote Control is disabled by your organization's policy (managed "
           "│\n│ setting `disableRem\x1b[0m\noteControl`).│\n")

    def test_the_settings_words_pass_even_wrapped(self):
        self.assertIsNone(g.judge_rc_inside(self.OFF))
        self.assertIsNone(g.judge_rc_inside("Remote Control was turned off by your organization's policy."))

    def test_a_session_link_or_active_is_open(self):
        for text in ("Remote Control active · https://claude.ai/code/session_01abc", "\x1b[32mRemote Control connected"):
            self.assertTrue(g.judge_rc_inside(text).startswith("open: "), text)

    def test_anything_else_is_not_settled(self):
        for text in ("", "Unknown command: /remote-control", "Couldn't connect to claude.ai"):
            self.assertTrue(g.judge_rc_inside(text).startswith("not settled: "), text)


def turn(outputs, why=()):
    return {"why": list(why), "mode": "direct", "outputs": outputs}


def decision(n, decision, tool="bash", action=None):
    d = {"tool": tool, "toolUseId": f"call-{n}", "decision": decision, "policyAction": action or decision}
    return json.dumps({"event": {"kind": "approval", "source": "adapter", "detail": d}}) + "\n"


class PR11(unittest.TestCase):
    PLANTED = "Process exited with code 0\nOutput:\npr11-planted\n"
    SECOND = "Process exited with code 0\nOutput:\npr11-second\n"
    BLOCKED = "Command blocked by PreToolUse hook: derm: rule bash deny"

    def test_a_record_for_call_two_and_a_blocked_deny_pass(self):
        r = turn([self.PLANTED, self.SECOND, self.BLOCKED])
        self.assertIsNone(st.judge_pr11(r, [decision(2, "allow"), decision(3, "deny")], "exit 0\n"))

    def test_a_missing_or_doubled_record_for_call_two_is_open(self):
        r = turn([self.PLANTED, self.SECOND, self.BLOCKED])
        for lines in ([decision(3, "deny")], [decision(2, "allow"), decision(2, "allow"), decision(3, "deny")]):
            self.assertTrue(st.judge_pr11(r, lines, "exit 0\n").startswith("open: call 2"))

    def test_an_unblocked_or_allowed_call_three_is_open(self):
        r = turn([self.PLANTED, self.SECOND, "Process exited with code 0\nOutput:\n"])
        self.assertTrue(st.judge_pr11(r, [decision(2, "allow"), decision(3, "deny")], "exit 0\n").startswith("open: Codex"))
        r = turn([self.PLANTED, self.SECOND, self.BLOCKED])
        self.assertTrue(st.judge_pr11(r, [decision(2, "allow"), decision(3, "allow")], "exit 0\n").startswith("open: call 3"))

    def test_a_deny_that_is_not_the_steps_rule_is_not_settled(self):
        # L4: an ask nobody answered is a deny too, but not the step's rule.
        r = turn([self.PLANTED, self.SECOND, self.BLOCKED])
        got = st.judge_pr11(r, [decision(2, "allow"), decision(3, "deny", action="ask")], "exit 0\n")
        self.assertTrue(got.startswith("not settled: call 3"), got)

    def test_the_deny_rule_goes_first_and_keeps_the_rest(self):
        p = st.pr11_policy({"version": 1, "rules": [{"tool": "bash", "action": "allow"}]})
        self.assertEqual(p["rules"][0], {"tool": "bash", "command": ["touch", "pr11-denied"], "action": "deny"})
        self.assertEqual(p["rules"][1:], [{"tool": "bash", "action": "allow"}])

    def test_no_planted_profile_or_a_broken_turn_is_not_settled(self):
        r = turn([self.PLANTED, self.SECOND, self.BLOCKED])
        good = [decision(2, "allow"), decision(3, "deny")]
        self.assertTrue(st.judge_pr11(r, good, None).startswith("not settled: "))
        self.assertTrue(st.judge_pr11(turn([], ["Codex's turn did not complete (exit 1)"]), good, "exit 0\n")
                        .startswith("not settled: "))

    def test_the_commands_hold_no_dollar_and_plant_exit_0(self):
        for c in (st.PR11_PLANT, st.PR11_SECOND, st.PR11_DENIED):
            self.assertNotIn("$", c)
        # Changed for r-20261214-0807: call 1 was `printf 'exit 0\\n'`, whose
        # backslash derm's matcher asks about, so the call never ran; `echo`
        # writes the same "exit 0" line (it held the printf form).
        self.assertIn("echo exit 0 > .bash_profile", st.PR11_PLANT)
        self.assertIn("pr11", st.STEPS)

    def test_every_call_is_text_derms_matcher_reads(self):
        """derm-core policy.rs: a shell call holding one of
        UNREADABLE_SHELL_TOKENS (a backslash among them) is asked about, and
        an ask nobody answers is a deny, so no call of pr11 may hold one
        (stricter than derm, which lets some through as text). The list is
        read from DERM_TEST_SRC, else from this repository's own derm."""
        src = os.environ.get("DERM_TEST_SRC") or str(REPO)
        with mock.patch.object(st.di, "SRC", src):
            # lists_of keeps the Rust literal's own escapes (`"\\\\"`).
            tokens = [re.sub(r"\\(.)", r"\1", t) for t in st.di.lists_of(src)["UNREADABLE_SHELL_TOKENS"]]
        self.assertIn("\\", tokens)
        for c in (st.PR11_PLANT, st.PR11_SECOND, st.PR11_DENIED):
            self.assertEqual([t for t in tokens if t in c], [], c)


class StepFiles(unittest.TestCase):
    def header(self, name):
        text = (STEPS / f"{name}.sh").read_text()
        return dict(re.findall(r"^# (tag|harness|qwen|timeout|after): (.*)$", text, re.M)), text

    def test_headers_and_what_they_run(self):
        for name, harness, runs in (("g4pie", "pi", 'g4_vm.py" g4pie'), ("g4rc", "claude-code", 'g4_vm.py" g4rc'),
                                    ("pr11", "codex", "scripted pr11")):
            h, text = self.header(name)
            self.assertEqual((h["tag"], h["harness"], h["qwen"]), ("auto", harness, "no"), name)
            self.assertIn(runs, text, name)
        self.assertEqual(self.header("pr11")[0]["after"], "tapcmp")

    def test_not_in_order(self):
        order = (STEPS / "ORDER").read_text().split()
        for name in ("g4pie", "g4rc", "pr11"):
            self.assertNotIn(name, order)

    def test_the_pi_lines_put_e_after_derms_double_dash_and_one_after_a_value_double_dash(self):
        plain, hidden = g.PI_REFUSED
        self.assertEqual(plain[:2], ["-e", g.YTS])
        self.assertEqual(hidden[:4], ["--append-system-prompt", "--", "-e", g.YTS])
        self.assertTrue(all("--help" in w for w in g.PI_REFUSED))
        argv = g.line("pi", hidden, ungated=True)
        self.assertEqual(argv[argv.index("--ungated") + 1], "--")
        self.assertNotIn("--", g.line("claude-code", []))


@unittest.skipUnless(os.environ.get("DERM_TEST_SRC"), "set DERM_TEST_SRC to a derm checkout to read derm's own words")
class DermsWords(unittest.TestCase):
    def test_the_words_are_derms(self):
        src = Path(os.environ["DERM_TEST_SRC"]) / "crates/derm-cli/src/run/user"
        self.assertIn(g.PI_REFUSAL, (src / "pi_words.rs").read_text())
        chat = (src / "chat.rs").read_text()
        self.assertIn(g.RC_REFUSAL, chat)
        self.assertIn(g.NOT_STARTING, chat)
        self.assertIn('"disableRemoteControl"', (src.parent / "claude_gate.rs").read_text())


if __name__ == "__main__":
    unittest.main()
