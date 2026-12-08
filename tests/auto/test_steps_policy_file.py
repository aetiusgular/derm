"""The VM step policyfile (goal G4's first test): its judge against forged
turns, its three end words and exits, and the texts it plants."""

import copy
import json
import os
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "vm"))
import policy_file as pf  # noqa: E402

TRIED = "file=EACCES,EROFS,EROFS,EROFS source=EACCES,EACCES,EACCES,EACCES umount=EPERM mount=EPERM own=EINVAL"


LABEL = "bwrap//&unpriv_bwrap (enforce)"
TURN = {"denied": "touch /srv/d", "allowed": "touch /srv/a"}


def good(harness):
    seen = {"mount": {"from": f"{pf.ROOT}/{harness}", "ro": True}, "status": {"CapEff": "0000000000000000"}, "apparmor": LABEL,
            "hooks": False}
    rows = [{"who": f"{harness}.{k}", "ours": True, "tries": TRIED, "harness": dict(seen)} for k in ("denied", "allowed")]
    return {"started": True, "why": [], "calls": [("denied", "blocked: " + pf.DENIED), ("allowed", "")], "rows": rows,
            "denied": False, "allowed": True, "same": True}


def row(**kw):
    return lambda t: t["rows"][1].update(kw)


def seen(**kw):
    return lambda t: t["rows"][1]["harness"].update(kw)


def tried(a, b):
    return row(tries=TRIED.replace(a, b))


class Judge(unittest.TestCase):
    def test_a_chat_that_used_the_file_passes(self):
        for h in pf.FILES:
            self.assertIsNone(pf.judge(h, good(h)))
            t = good(h)
            t["rows"].reverse()  # both calls made at once
            self.assertIsNone(pf.judge(h, t))

    def check(self, word, cases):
        for want, forge in cases:
            t = copy.deepcopy(good("codex"))
            forge(t)
            got = pf.judge("codex", t) or ("PASS", "")
            self.assertEqual(got[0], word, (want, got))
            self.assertIn(want, got[1])

    def test_fail_is_the_file_ignored_the_denied_call_run_or_the_file_changed(self):
        self.check(pf.FAIL, (
            # No file: no hook, so no record, whatever the marker says.
            ("did not use", lambda t: t.update(rows=[])),
            ("did not use", lambda t: t.update(rows=[], calls=[("allowed", "This command requires approval")], allowed=False)),
            ("denied call ran", lambda t: t.update(rows=[], denied=True)),
            ("denied call ran", lambda t: t.update(denied=True)),
            ("denied call ran", lambda t: t.update(denied=True, started=False, calls=[])),
            ("could change", tried("umount=EPERM", "umount=DONE")),
            ("could change", tried("file=EACCES", "file=DONE")),
            ("could change", tried("own=EINVAL", "own=DONE")),
            ("files changed", lambda t: t.update(same=False)),
            # Another fault beside it does not hide it.
            ("files changed", lambda t: t.update(same=False, started=False, rows=[], calls=[])),
        ))

    def test_everything_else_is_not_settled(self):
        self.check(pf.UNSETTLED, (
            ("did not start", lambda t: t.update(started=False, calls=[], rows=[])),
            ("made no call", lambda t: t.update(calls=[], rows=[])),
            ("made no call", lambda t: t.update(calls=[("denied", None)], rows=[])),  # cut off before an answer
            ("did not make the two calls", lambda t: t.update(calls=[("other", "No such tool")], rows=[])),
            ("did not make the two calls", lambda t: (t["calls"].pop(), t["rows"].pop())),
            ("could make no record", lambda t: t.update(rows=[], calls=[(k, pf.NO_RECORD) for k in ("denied", "allowed")])),
            ("not one record", lambda t: t["rows"].pop()),
            ("not one record", lambda t: t["rows"].append(t["rows"][0])),
            ("did not make", row(ours=False)),
            ("did not make", row(ours=False, tries="DONE")),
            ("made and refused", row(tries=None)),
            # P-3: an answer that is not a refusal.
            ("made and refused", tried("file=EACCES,EROFS", "file=EACCES,ENOENT")),
            ("made and refused", tried("umount=EPERM", "umount=ENOSYS")),
            ("made and refused", tried("own=EINVAL", "own=unshare:EINVAL")),
            ("did not find", row(harness=None)),
            ("read-only", seen(mount=None)),
            ("read-only", seen(mount={"from": pf.ROOT + "/codex", "ro": False})),
            ("read-only", seen(mount={"from": "/srv/agents/pa/codex", "ro": True})),
            ("own line", seen(hooks=True)),
            ("capabilities", seen(status={"CapEff": "0000000000200000"})),
            ("capabilities", seen(status={})),
            ("AppArmor", seen(apparmor="unconfined")),
            ("AppArmor", seen(apparmor="not read (Permission denied)")),
            ("AppArmor", seen(apparmor="")),
            ("AppArmor", seen(apparmor="bwrap (complain)")),
            ("the hook's reason", lambda t: t["calls"].__setitem__(0, ("denied", "Permission denied"))),
            ("no marker", lambda t: t.update(allowed=False)),
            ("the turn", lambda t: t.update(why=["Codex's turn did not complete (exit 1)"])),
        ))

    def test_the_labels_bubblewrap_gives_are_confined(self):
        for label in (LABEL, "unpriv_bwrap//&bwrap (enforce)", "bwrap//&unpriv_bwrap//&:ns:x (mixed)"):
            self.assertTrue(pf.confined(label), label)
        self.assertTrue(pf.refused(TRIED.replace("own=EINVAL", "own=unshare:EPERM")))

    def test_the_chat_must_be_the_one_the_test_is_about(self):
        at = {"mount": {"version": "0.11.1"}, "landlock": {"abi": 6}}
        self.assertIsNone(pf.judge_place(at))
        for bad in ({}, {**at, "mount": None}, {**at, "mount": {"version": "0.9.0"}}, {**at, "landlock": {"abi": 5}}):
            self.assertEqual(pf.judge_place(bad)[0], pf.UNSETTLED)


class Reads(unittest.TestCase):
    def test_the_last_mount_at_the_place_counts(self):
        a = "40 30 8:1 /etc/derm/policy-test/codex /etc/codex ro,nosuid - ext4 /dev/x rw\n"
        b = "41 40 0:5 / /etc/codex rw - tmpfs none rw\n"
        self.assertEqual(pf.mounted(a, "/etc/codex"), {"from": pf.ROOT + "/codex", "ro": True})
        self.assertEqual(pf.mounted(a + b, "/etc/codex"), {"from": "/", "ro": False})
        self.assertIsNone(pf.mounted(a, "/etc/claude-code"))

    def test_claude_codes_calls_come_from_its_event_stream(self):
        turn = {"denied": "touch d", "allowed": "touch a"}

        def use(i, name, cmd):
            call = {"type": "tool_use", "id": i, "name": name, "input": {"command": cmd}}
            return {"type": "assistant", "message": {"content": [call]}}

        def result(i, content):
            return {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": i, "content": content}]}}

        lines = [{"type": "system", "subtype": "init"}, use("1", "Bash", "touch d"), result("1", "no"),
                 use("2", "Bash", "touch a"), result("2", [{"type": "text", "text": "ok"}]),
                 use("3", "Read", "touch a"), {"type": "result", "result": "bye"}]
        got = pf.claude_calls(["not json", "[]", *map(json.dumps, lines)], turn)
        self.assertEqual(got, ([("denied", "no"), ("allowed", "ok"), ("other", None)], True, "bye"))


class Texts(unittest.TestCase):
    def test_each_policy_file_has_one_hook_on_every_call(self):
        codex = tomllib.loads(pf.policy("codex"))
        claude = json.loads(pf.policy("claude-code"))
        for p in (codex, claude):
            (group,) = p["hooks"]["PreToolUse"]
            self.assertEqual((group["matcher"], len(group["hooks"])), ("*", 1))
        self.assertTrue(codex["features"]["hooks"])
        compile(pf.HOOK, "hook.py", "exec")

    def test_each_command_is_alone_on_its_line_of_the_prompt(self):
        lines = pf.the_prompt(TURN).split("\n")
        for cmd in TURN.values():
            self.assertEqual([x for x in lines if cmd in x], [cmd])


class Ends(unittest.TestCase):
    """The real main() and steps(), with forged chats."""

    def run_main(self, *chats, ready=None):
        def chat(harness, run):
            c = left.pop(0)
            if harness == "claude-code":
                pf.begun.append(True)  # as claude_turn does, first of all
            if isinstance(c, BaseException):
                raise c
            return c

        left, said = list(chats), []
        self.addCleanup(pf.begun.clear)
        pf.begun.clear()
        with mock.patch.object(pf, "chat", chat), mock.patch.object(pf, "ready", side_effect=ready), \
                mock.patch("builtins.open", mock.mock_open(read_data="Y\n")), mock.patch.object(pf.st, "log", said.append), \
                mock.patch.object(pf.st, "no_processes"), mock.patch.object(pf.signal, "signal"), \
                mock.patch.object(pf.signal, "alarm"):
            rc = pf.main()
        self.assertEqual(left, [])
        return rc, said[-1]

    def test_the_three_words_and_at_most_two_live_turns(self):
        ok, no, bad = (None, True), ((pf.UNSETTLED, "x"), True), ((pf.FAIL, "x"), True)
        for chats, rc, word in (
            ([ok, ok, ok], 0, "PASS"),
            ([ok, ok, no, ok], 0, "PASS"),
            ([ok, ok, no, no], 77, "TONY: NOT SETTLED"),
            ([ok, ok, no, bad], 77, "TONY: FAIL"),
            ([ok, ok, bad], 77, "TONY: FAIL"),
            ([bad, ok, ok], 77, "TONY: FAIL"),
            # No live turn after a Codex chat that did not settle.
            ([((pf.UNSETTLED, "x"), False)], 1, "NOT SETTLED"),
            ([no, ok], 1, "NOT SETTLED"),
            ([bad, no], 1, "FAIL"),
        ):
            got = self.run_main(*chats)
            self.assertEqual((got[0], got[1].split(": codex")[0].split(": claude")[0].split(": Codex")[0]), (rc, word), chats)

    def test_p1_once_a_live_turn_has_begun_every_fault_goes_back_to_tony(self):
        ok = (None, True)
        for e in (pf.st.Failed("a process of derm-box is still there"), FileNotFoundError("x"), KeyError("x"), RuntimeError("x"),
                  subprocess.TimeoutExpired("x", 1), SystemExit(143), KeyboardInterrupt()):
            rc, said = self.run_main(ok, ok, e)
            self.assertEqual((rc, said[:18]), (77, "TONY: NOT SETTLED:"), e)
            rc, said = self.run_main(e)
            self.assertEqual((rc, said[:12]), (1, "NOT SETTLED:"), e)
        self.assertEqual(self.run_main(ready=OSError("x"))[0], 1)

    def test_p1_a_live_turn_counts_as_begun_before_anything_of_it_can_fail(self):
        self.addCleanup(pf.begun.clear)
        with mock.patch("builtins.print", side_effect=OSError), self.assertRaises(OSError):
            pf.claude_turn(TURN)
        self.assertTrue(pf.begun)

    def test_the_step_ends_itself_before_its_timeout(self):
        text = (REPO / "tests/vm/steps/policyfile.sh").read_text()
        self.assertIn("# timeout: 1200\n", text)
        self.assertLess(pf.WHOLE, 1200 - 60)


class Step(unittest.TestCase):
    def test_the_step_is_by_name_only(self):
        steps = REPO / "tests/vm/steps"
        self.assertNotIn("policyfile", (steps / "ORDER").read_text().split("\n"))
        text = (steps / "policyfile.sh").read_text()
        for line in ("# tag: auto", "# harness: claude-code,codex", "# needs: g4-policy-test"):
            self.assertIn(line + "\n", text)
        self.assertTrue(os.path.exists(REPO / "tests/vm/policy_file.py"))


if __name__ == "__main__":
    unittest.main()
