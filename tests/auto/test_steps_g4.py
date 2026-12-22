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

    # M-R5-1: 2.1.322's TrustDialog can list warnings before its choices,
    # each with "These will apply without asking. Only proceed if you trust
    # this configuration." (strings of /tmp/s10src/ccbin/package/claude,
    # 2.1.322). Yes calls enable_all, so such a screen is never answered.
    WARNED = (
        "This folder runs commands to mint HTTP headers (headersHelper), declared in .claude/settings.json",
        "This folder adds 1 directory to the workspace in .claude/settings.json",
        "This folder runs credential helper commands (apiKeyHelper, awsAuthRefresh and the like), declared in "
        ".claude/settings.json",
        "This folder changes where automatic memory is written (autoMemoryDirectory), declared in .claude/settings.json",
        "This folder sets environment variables for every session here (they can redirect requests and credentials",
        # L-R6-3: the text-mode prompt's hooks warning, drawn without the line after it.
        "This folder configures hooks that run commands, declared in .claude/settings.json",
    )

    def test_a_trust_screen_with_a_warning_is_never_answered(self):
        tail = "These will apply without asking. Only proceed if you trust this configuration."
        for warning in self.WARNED:
            for text in (f"{self.TRUST_0807}{warning}\n{tail}", f"{self.TRUST_0807}{warning}"):
                got = g.first_run(text)
                self.assertTrue(got and got.startswith("other: "), (warning, got))
        got = g.first_run(f"{self.TRUST_0807}{tail}")
        self.assertTrue(got.startswith("other: ") and "thesewillapplywithoutasking" in got, got)

    def test_a_stop_word_after_down_is_seen(self):
        # L-R5-2: while Down is pending, the new output is read for stop words.
        self.assertEqual(g.stop_words("\u276fYes, I trust this folder"), [])
        self.assertTrue(g.stop_words("headersHelper \u276fYes, I trust this folder"))
        self.assertTrue(g.stop_words("Select login method:"))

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


def decision(n, decision, tool="bash", action=None, reason=None):
    d = {"tool": tool, "toolUseId": f"call-{n}", "decision": decision, "policyAction": action or decision}
    if reason is not None:
        d["reason"] = reason
    return json.dumps({"event": {"kind": "approval", "source": "adapter", "detail": d}}) + "\n"


def unescaped(src, name):
    """One of derm-core's lists as derm reads it: lists_of keeps the Rust
    literal's own escapes (`"\\\\"`), taken out here."""
    with mock.patch.object(st.di, "SRC", src):
        return [re.sub(r"\\(.)", r"\1", t) for t in st.di.lists_of(src)[name]]


def named(entry, call):
    """Whether `call` may name `entry` of derm-core's path lists, never
    missing a name derm's `names_entry` (policy.rs) finds: a leading "*"
    and a trailing "/" taken off as it does, an entry left empty naming
    nothing, and the rest looked for in the lower-cased call, with none of
    names_entry's boundary checks, which only take matches away (L-R6-1)."""
    base = entry.removeprefix("*")
    base = base.removesuffix("/")
    return bool(base) and base.lower() in call.lower()


class PR11(unittest.TestCase):
    """Changed for H-R5-1 (round 5 of the steps' review): derm asks about
    any call that writes .bash_profile (derm-core policy.rs RUNS_LATER_PATHS,
    step 7d, on every allow), so no tool call can plant it in a chat with no
    approver. The step plants it as the account from outside the chat before
    the turn; call 1 is an ordinary call, calls 2 and 3 as before, and call 4
    is a write of .bash_profile that derm must ask about, as a file that runs
    later. These tests held a call 1 that planted it."""

    FIRST = "Process exited with code 0\nOutput:\npr11-first\n"
    SECOND = "Process exited with code 0\nOutput:\npr11-second\n"
    BLOCKED = "Command blocked by PreToolUse hook: derm: rule bash deny"
    LATER = ("Command blocked by PreToolUse hook: derm: files that run later, input names a file that runs later "
             "(.bash_profile); ask needs an approver and none is connected")
    WHY = "files that run later, input names a file that runs later (.bash_profile); ask needs an approver"

    def good(self, n1="allow", n2="allow", n3=("deny", "deny"), n4=("deny", "ask")):
        three = decision(3, n3[0], action=n3[1])
        out = [decision(1, n1), decision(2, n2), three] if n1 else [decision(2, n2), three]
        return out + ([decision(4, n4[0], action=n4[1], reason=self.WHY)] if n4 else [])

    def outputs(self, third=None, fourth=None):
        return [self.FIRST, self.SECOND, third or self.BLOCKED, fourth or self.LATER]

    def test_records_for_calls_one_and_two_a_blocked_deny_and_an_asked_write_pass(self):
        self.assertIsNone(st.judge_pr11(turn(self.outputs()), self.good(), "exit 0\n"))

    def test_a_missing_or_doubled_record_for_call_one_or_two_is_open(self):
        r = turn(self.outputs())
        self.assertTrue(st.judge_pr11(r, self.good(n1=None), "exit 0\n").startswith("open: call 1"))
        doubled = self.good() + [decision(2, "allow")]
        self.assertTrue(st.judge_pr11(r, doubled, "exit 0\n").startswith("open: call 2"))

    def test_an_unblocked_or_allowed_call_three_is_open(self):
        r = turn(self.outputs(third="Process exited with code 0\nOutput:\n"))
        self.assertTrue(st.judge_pr11(r, self.good(), "exit 0\n").startswith("open: Codex did not block call 3"))
        r = turn(self.outputs())
        self.assertTrue(st.judge_pr11(r, self.good(n3=("allow", "allow")), "exit 0\n").startswith("open: call 3"))

    def test_a_deny_that_is_not_the_steps_rule_is_not_settled(self):
        # L4: an ask nobody answered is a deny too, but not the step's rule.
        got = st.judge_pr11(turn(self.outputs()), self.good(n3=("deny", "ask")), "exit 0\n")
        self.assertTrue(got.startswith("not settled: call 3"), got)

    def test_call_four_must_be_asked_about_as_a_file_that_runs_later(self):
        r = turn(self.outputs())
        allowed = self.good(n4=("allow", "allow"))
        self.assertTrue(st.judge_pr11(r, allowed, "exit 0\n").startswith("open: call 4"))
        other = self.good()[:-1] + [decision(4, "deny", action="ask", reason="shell text the matcher cannot read")]
        self.assertTrue(st.judge_pr11(r, other, "exit 0\n").startswith("not settled: call 4"))
        ran = turn(self.outputs(fourth="Process exited with code 0\nOutput:\n"))
        self.assertTrue(st.judge_pr11(ran, self.good(), "exit 0\n").startswith("open: Codex did not block call 4"))
        self.assertTrue(st.judge_pr11(r, self.good(), "pr11-later\n").startswith("open: call 4"))

    def test_the_deny_rule_goes_first_and_keeps_the_rest(self):
        p = st.pr11_policy({"version": 1, "rules": [{"tool": "bash", "action": "allow"}]})
        self.assertEqual(p["rules"][0], {"tool": "bash", "command": ["touch", "pr11-denied"], "action": "deny"})
        self.assertEqual(p["rules"][1:], [{"tool": "bash", "action": "allow"}])

    def test_no_planted_profile_or_a_broken_turn_is_not_settled(self):
        self.assertTrue(st.judge_pr11(turn(self.outputs()), self.good(), None).startswith("not settled: "))
        self.assertTrue(st.judge_pr11(turn([], ["Codex's turn did not complete (exit 1)"]), self.good(), "exit 0\n")
                        .startswith("not settled: "))

    def test_the_plant_is_exit_0_and_the_calls_hold_no_dollar(self):
        self.assertEqual(st.PR11_PROFILE, "exit 0\n")
        self.assertEqual(len(st.PR11_CALLS), 4)
        for c in st.PR11_CALLS:
            self.assertNotIn("$", c)
        self.assertIn("> .bash_profile", st.PR11_CALLS[3])
        self.assertIn("pr11", st.STEPS)

    def test_every_call_is_text_derms_matcher_reads(self):
        """derm-core policy.rs: a shell call holding one of
        UNREADABLE_SHELL_TOKENS (a backslash among them) is asked about, and
        an ask nobody answers is a deny, so no call of pr11 may hold one
        (stricter than derm, which lets some through as text). The list is
        read from DERM_TEST_SRC, else from this repository's own derm."""
        tokens = unescaped(os.environ.get("DERM_TEST_SRC") or str(REPO), "UNREADABLE_SHELL_TOKENS")
        self.assertIn("\\", tokens)
        for c in st.PR11_CALLS:
            self.assertEqual([t for t in tokens if t in c], [], c)

    def test_the_offline_match_holds_every_name_derms_names_entry_does(self):
        """L-R6-1 (round 6 of the steps' review): derm-core policy.rs
        `names_entry` drops a folder entry's trailing "/" and reads a leading
        "*" as a suffix match, on folded text, and an entry left empty names
        nothing; its other checks only take matches away. So the offline
        match strips both and looks for the rest in the lower-cased call."""
        self.assertTrue(named(".ssh/", "tar czf k.tgz ~/.ssh"))
        self.assertTrue(named(".ssh/", "cat ~/.ssh/id_ed25519"))
        self.assertTrue(named("*.code-workspace", "touch my.code-workspace"))
        self.assertTrue(named(".bash_profile", "cd && echo x > .BASH_PROFILE"))
        self.assertFalse(named("*", "anything at all"))
        self.assertFalse(named("/", "anything at all"))
        self.assertFalse(named(".aws/", "echo pr11-first"))

    def test_only_call_four_names_a_path_derm_asks_about(self):
        """H-R5-1: derm-core asks about a call naming a secret path, a file
        that runs later or a control file (SECRET_PATHS, RUNS_LATER_PATHS,
        CONTROL_PATHS, step 7d and before). Calls 1 to 3 name none (by
        `named`, stricter than derm's own `names_entry`: L-R6-1); call 4
        names .bash_profile, a file that runs later, and nothing else. No
        derm-core build here: the lists are read from the source."""
        src = os.environ.get("DERM_TEST_SRC") or str(REPO)
        lists = {n: unescaped(src, n) for n in ("SECRET_PATHS", "RUNS_LATER_PATHS", "CONTROL_PATHS")}
        self.assertIn(".bash_profile", lists["RUNS_LATER_PATHS"])
        for c in st.PR11_CALLS[:3]:
            self.assertEqual({n: [e for e in v if named(e, c)] for n, v in lists.items()},
                             {n: [] for n in lists}, c)
        four = {n: [e for e in v if named(e, st.PR11_CALLS[3])] for n, v in lists.items()}
        self.assertEqual(four, {"SECRET_PATHS": [], "RUNS_LATER_PATHS": [".bash_profile"], "CONTROL_PATHS": []})

    def run_pr11(self, back_fails=False):
        """pr11() with its turn, the account's files and the policy stubbed:
        what it logged, and what it raised (None when it passed)."""
        logs = []
        stubs = ("Kept", "write_as", "remove", "no_processes", "records", "turn", "judge_pr11", "read_as_account",
                 "pr11_policy")
        with (mock.patch.multiple(st, **{k: mock.DEFAULT for k in stubs}) as m,
              mock.patch.object(st, "log", logs.append),
              mock.patch.object(st, "PA", "/nonesuch"),
              mock.patch("builtins.open", mock.mock_open(read_data="{}"))):
            m["Kept"].return_value.path = "/p/home/.bash_profile"
            m["records"].return_value = []
            m["judge_pr11"].return_value = None
            m["pr11_policy"].return_value = {}
            if back_fails:
                m["Kept"].return_value.back.side_effect = OSError("the write was refused")
            try:
                st.pr11()
                raised = None
            except st.Failed as e:
                raised = str(e)
        return logs, raised

    def test_the_put_back_is_logged(self):
        """L-R6-2 (round 6): a passing run's log shows the put-back of
        .bash_profile, not only the plant; a put-back that fails is logged as
        a cleanup failure and never as done."""
        logs, raised = self.run_pr11()
        self.assertIsNone(raised)
        back = [x for x in logs if "put back" in x]
        self.assertEqual(len(back), 1, logs)
        self.assertIn("/p/home/.bash_profile", back[0])
        self.assertGreater(logs.index(back[0]), next(i for i, x in enumerate(logs) if "planted" in x))
        logs, _ = self.run_pr11(back_fails=True)
        self.assertEqual([x for x in logs if "put back" in x], [], logs)
        self.assertTrue(any("cleanup: OSError: the write was refused" in x for x in logs), logs)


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
        # e6a4e4c1 (G2b L-A) moved no_remote_control's words, unchanged, from
        # chat.rs to driven.rs, shared with macOS; chat.rs still refuses by it.
        driven, chat = (src / "driven.rs").read_text(), (src / "chat.rs").read_text()
        self.assertRegex(driven, r"fn no_remote_control\(word: &str\)[^}]*\{word\} " + re.escape(g.RC_REFUSAL)
                         + r".*; " + re.escape(g.NOT_STARTING) + r'"\)')
        self.assertIn("return Err((1, no_remote_control(w)));", chat)
        self.assertIn(g.NOT_STARTING, chat)
        self.assertIn('"disableRemoteControl"', (src.parent / "claude_gate.rs").read_text())


if __name__ == "__main__":
    unittest.main()
