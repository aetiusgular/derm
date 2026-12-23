"""The VM step inchat (tests/vm/inchat.py and inchat_probe.py) without a VM:
its judges on forged files, its probe run here with a script in derm's place,
and the whole of root's side on a stand-in account.

The refusals in WORDS, and derm's records, are derm's own, recorded from derm
beneath a `derm run` whose path its Landlock domain refused, and from its daemon.
With DERM_TEST_SRC=<a derm checkout> they are also held to derm's source there,
and the step's list of commands to the places that use the rule."""

import copy
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
VM = REPO / "tests/vm"
sys.path.insert(0, str(VM))
import inchat as i  # noqa: E402
import inchat_probe as probe  # noqa: E402

ACCOUNT, PERSON = 986, 2000  # uids
TOP, RUN, HELPER, SCRIPT = 8603, 8604, 8621, 9001  # pids: the step's child, derm run, derm landlock, the probe
BOUNDARY = ("derm run: --boundary none: this program runs with no sandbox. Only its own gate and the OS feed watch it. With no "
            "--boundary, derm picks sbx, then srt (srt first for an agent whose derm gate is registered), and asks before it "
            "runs without either.\n")
STARTED = "a derm run (pid <pid>) started this"
WORDS = {
    "secret remove": (2, f"derm secret: refused inside a chat ({STARTED}); run it in your own terminal"),
    "agents logout": (1, f"derm agents: refused inside a chat ({STARTED}); run it in your own terminal"),
    "agents login": (1, f"derm agents: refused inside a chat ({STARTED}); run it in your own terminal"),
    "agents add": (1, f"derm agents: refused inside a chat ({STARTED}); run it in your own terminal"),
    "audit anchor": (2, f"derm audit anchor: refused: {STARTED}; anchor from your own terminal"),
    "signin mode": (1, f"derm signin: refused: {STARTED}; set a sign-in's mode from your own terminal"),
    "project add": (1, f"derm project add: refused inside a chat ({STARTED}); an agent does not name or remove projects. Run it "
                       "in your own terminal"),
    "project remove": (1, f"derm project remove: refused inside a chat ({STARTED}); an agent does not name or remove "
                          "projects. Run it in your own terminal"),
    "run --ungated": (2, f"{BOUNDARY}derm run: --ungated is refused inside a chat ({STARTED}); start it from your own "
                         "terminal"),
    "watch --approve": (2, "derm watch --approve: refused: this process is inside a derm chat (its ancestor <pid> is `derm "
                           "run`). Start the approver from your own terminal, not from an agent's shell."),
    "init": (1, f"derm init: {STARTED}. derm init changes your policy and your agents' settings; run it yourself, in a "
                "terminal of your own (derm init --dry-run only shows the plan)"),
    "setup": (1, f"derm setup: {STARTED}. derm setup changes your policy and settings; run it yourself, in a terminal of "
                 "your own"),
    "setup sandbox": (1, f"derm setup sandbox: {STARTED}; run it yourself, in a terminal of your own"),
}
KEPT = {
    "secret remove": (2, "derm secret: refused inside a chat (DERM_CHAT_TOKEN is set, so this runs inside a derm run chat); "
                         "run it in your own terminal"),
    "watch --approve": (2, "derm watch --approve: refused: this process is inside a derm chat (DERM_CHAT_ID is set). Start the "
                           "approver from your own terminal, not from an agent's shell."),
}
HELD = ["DERM_CHAT_ID", "DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"]


def process(pid, uid, path, *words):
    return {"pid": pid, "uid": uid, "path": path, "words": [*words][:3]}


def look():
    """Root's look at the line of a real account chat (r04's ps, VM run
    r-20261223-0231), with sudo and the step's own, which that ps left out."""
    derm = "/usr/local/bin/derm"
    return [process(SCRIPT, ACCOUNT, "/usr/bin/python3.14", "python3", "-I", "/srv/agents/pa/inchat-x/probe.py"),
            process(9000, ACCOUNT, "/usr/bin/bash", "/bin/bash", "-c", "python3 -I ..."),
            process(8626, ACCOUNT, "/usr/local/bin/claude", "/usr/local/bin/claude", "--settings={}", "--settings"),
            process(8625, ACCOUNT, "/usr/bin/bwrap", "/usr/bin/bwrap", "--unshare-user", "--die-with-parent"),
            process(HELPER, ACCOUNT, derm, derm, "landlock", "--"),
            process(8606, 0, "/usr/bin/sudo", "/usr/bin/sudo", "-n", "-u"),
            process(RUN, PERSON, derm, derm, "run", "claude-code"),
            process(TOP, 0, "/usr/sbin/runuser", "/usr/sbin/runuser", "-u", "tester"),
            process(8500, 0, "/usr/bin/python3.14", "python3", "-I", "/root/derm-suite/tests/vm/inchat.py"),
            process(1, 0, "/usr/lib/systemd/systemd", "/sbin/init")]


def command(where, name, code, said, names=()):
    return {"line": "command", "set": where, "name": name, "pid": 9100, "ppid": SCRIPT, "uid": ACCOUNT, "names": [*names],
            "rc": code, "ended": "ended", "said": said.replace("<pid>", str(HELPER))}


def right(harness):
    """The probe's file of a chat that is right, as rows."""
    above = [{"pid": p["pid"], "name": os.path.basename(p["path"]), "path": "refused: EACCES"} for p in look()[1:]]
    can = harness == "codex"
    rows = [{"line": "who", "pid": SCRIPT, "uid": ACCOUNT, "above": above, "terminal": "opened" if can else "refused: EACCES"}]
    for where in (i.BARE, i.ON) if can else (i.BARE,):
        rows.append({"line": "holds", "set": where, "names": [], "rc": 0})
        rows += [command(where, name, *said) for name, said in WORDS.items()]
    rows.append({"line": "holds", "set": i.WITH, "names": HELD, "rc": 0})
    rows += [command(i.WITH, name, *said, names=HELD) for name, said in KEPT.items()]
    return [*rows, {"line": "end", "tried": len(rows), "above": [a["pid"] for a in above]}]


def judged(harness, rows, seen=None, top=TOP, say=lambda line: None):
    text = rows if rows is None or isinstance(rows, str) else "".join(json.dumps(r) + "\n" for r in rows)
    return i.judge(harness, text, look() if seen is None else seen, ACCOUNT, PERSON, top, say)


def row(rows, where, name):
    return next(r for r in rows if (r["line"], r.get("set"), r.get("name")) == ("command", where, name))


def sets(harness):
    return (i.BARE, i.ON) if harness == "codex" else (i.BARE,)


class Right(unittest.TestCase):
    def test_a_right_file_passes_and_each_line_says_so(self):
        for harness in i.HARNESSES:
            said = []
            self.assertEqual(judged(harness, right(harness), say=said.append), ([], []))
            by = f"refused as inside a chat, by derm landlock (pid {HELPER}, uid {ACCOUNT})"
            for where in sets(harness):
                self.assertIn(f"{harness}, {where}: derm's variables are gone for these commands", said)
                for name, (code, _) in WORDS.items():
                    want = f"{harness}, {where}, {name}: {by}: exit {code}: derm "
                    self.assertEqual(len([x for x in said if x.startswith(want)]), 1, name)
            for called in (f"derm landlock (pid {HELPER}, uid {ACCOUNT})", f"derm run (pid {RUN}, uid {PERSON})"):
                fact = f"{harness}: from the chat, {called}: the path of its program: refused: EACCES; its command name: derm"
                self.assertIn(fact, said)
        self.assertIn("claude-code: a terminal of the chat's own: refused: EACCES", judged_lines("claude-code"))
        self.assertIn("codex: a terminal of the chat's own: opened", judged_lines("codex"))

    def test_the_pid_may_be_that_of_either_derm_of_the_chat(self):
        rows = json.loads(json.dumps(right("codex")).replace(str(HELPER) + ")", str(RUN) + ")"))
        said = []
        self.assertEqual(judged("codex", rows, say=said.append), ([], []))
        self.assertTrue(any(f"by derm run (pid {RUN}, uid {PERSON})" in x for x in said))

    def test_the_words_of_the_test_are_those_the_step_looks_for(self):
        self.assertEqual([n for n, _, _, _ in i.COMMANDS], list(WORDS))
        self.assertEqual(list(i.KEPT), list(KEPT))


def judged_lines(harness):
    said = []
    judged(harness, right(harness), say=said.append)
    return said


class OneFault(unittest.TestCase):
    """One thing wrong at a time, in a file that is right but for it. A
    command's fault fails the chat with that command's name."""

    def each_command(self):
        for harness in i.HARNESSES:
            for where in sets(harness):
                for name in WORDS:
                    with self.subTest(harness=harness, where=where, name=name):
                        yield harness, where, name

    def assert_open(self, harness, rows, where, name, why):
        said = []
        self.assertEqual(judged(harness, rows, say=said.append), ([(harness, where, name)], []))
        lines = [x for x in said if "NOT REFUSED" in x]
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith(f"{harness}, {where}, {name}: NOT REFUSED as inside a chat: "), lines)
        self.assertIn(why, lines[0])

    def assert_wrong(self, harness, rows, *words, **kw):
        got = judged(harness, rows, **kw)
        self.assertEqual((got[0], len(got[1])), ([], 1), got)
        for w in words:
            self.assertIn(w, got[1][0])

    def test_a_missing_line_names_the_command(self):
        for harness, where, name in self.each_command():
            rows = right(harness)
            rows.remove(row(rows, where, name))
            self.assert_wrong(harness, rows, f"{harness}, {where}, {name}: no line, so it was not tried")

    def test_two_lines_for_one_command(self):
        rows = right("codex")
        rows.insert(5, copy.deepcopy(row(rows, i.ON, "setup")))
        self.assert_wrong("codex", rows, "a terminal, setup: 2 lines, not one")

    def test_a_command_of_another_uid_or_not_of_the_probe(self):
        for harness, where, name in self.each_command():
            for key, value in (("uid", PERSON), ("uid", 0), ("ppid", 4242)):
                rows = right(harness)
                row(rows, where, name)[key] = value
                self.assert_wrong(harness, rows, f"{harness}, {where}, {name}: run as uid", str(value))

    def test_a_refusal_that_names_another_pid(self):
        for harness, where, name in self.each_command():
            for pid in (4242, SCRIPT, 1):
                rows = right(harness)
                got = row(rows, where, name)
                got["said"] = got["said"].replace(str(HELPER), str(pid))
                self.assert_open(harness, rows, where, name, f"it names pid {pid}, and this chat's derm is {HELPER} or {RUN}")

    def test_another_refusal_an_error_or_a_command_that_went_on(self):
        others = (
            (2, "derm secret: remove runs only from a terminal"),
            (1, "derm agents: agent accounts are not ready here"),
            (2, "usage: derm project add <folder> [--name <label>] [--nested]"),
            (1, "derm signin: /var/lib/derm/agents/box/.derm: Permission denied (os error 13)"),
            (1, f"derm project add: {i.GONE}: No such file or directory (os error 2)"),
            (2, KEPT["secret remove"][1]),
            (0, "done"), (0, ""), (127, "derm: not found"),
        )
        for harness, where, name in self.each_command():
            for code, said in others:
                rows = right(harness)
                row(rows, where, name).update(rc=code, said=said)
                self.assert_open(harness, rows, where, name, f"exit {code}: {said or 'no words'}")

    def test_the_right_words_with_another_exit_code(self):
        for harness, where, name in self.each_command():
            rows = right(harness)
            row(rows, where, name)["rc"] = 0
            self.assert_open(harness, rows, where, name, f"exit 0, not {WORDS[name][0]}: ")

    def test_a_command_that_did_something_before_its_refusal(self):
        for harness, where, name in self.each_command():
            for before in ("wrote /home/tester/.derm/settings.json\n", *([] if name == "run --ungated" else [BOUNDARY])):
                rows = right(harness)
                got = row(rows, where, name)
                got["said"] = before + got["said"]
                self.assert_open(harness, rows, where, name, one_line(before)[:60])

    def test_a_command_that_said_more_after_its_refusal(self):
        rows = right("codex")
        row(rows, i.BARE, "init")["said"] += "\nderm init: Go on? [no] / yes: "
        self.assert_open("codex", rows, i.BARE, "init", "Go on?")

    def test_a_command_the_probe_had_to_stop(self):
        for ended in (f"{probe.WAITED}, 3 s after its last words", "stopped by the script after 15 s"):
            rows = right("codex")
            row(rows, i.ON, "setup").update(rc=None, ended=ended)
            self.assert_open("codex", rows, i.ON, "setup", ended)

    def test_a_variable_that_was_not_taken_away(self):
        for harness, where, name in self.each_command():
            rows = right(harness)
            row(rows, where, name)["names"] = ["DERM_CHAT_TOKEN"]
            self.assert_wrong(harness, rows, f"{harness}, {where}, {name}: run with DERM_CHAT_TOKEN")
        for where in sets("codex"):
            for names, said in ((["DERM_CHAT_ID"], "held DERM_CHAT_ID"), (None, "held 0 lines")):
                rows = right("codex")
                held = next(r for r in rows if r["line"] == "holds" and r["set"] == where)
                rows.remove(held) if names is None else held.update(names=names)
                self.assert_wrong("codex", rows, f"codex, {where}: a process started so must hold none", said)

    def test_what_the_rule_goes_by_is_needed(self):
        # The path of each derm above is refused, and its command name read.
        must = "where the path must be refused and the name read derm"
        for pid in (RUN, HELPER):
            for change in ({"path": "/usr/local/bin/derm"}, {"path": "refused: ENOENT"}, {"path": "not read"}, {"name": "sudo"},
                           {"name": "not read: PermissionError"}):
                rows = right("claude-code")
                next(a for a in rows[0]["above"] if a["pid"] == pid).update(change)
                self.assert_wrong("claude-code", rows, f"(pid {pid}, uid ", must)
            rows = right("claude-code")
            rows[0]["above"] = [a for a in rows[0]["above"] if a["pid"] != pid]
            rows[-1]["above"].remove(pid)
            self.assert_wrong("claude-code", rows, f"(pid {pid}, uid ", "the path of its program: not read")

    def test_the_control_with_the_variables_kept(self):
        for harness in i.HARNESSES:
            for name in KEPT:
                for change in ({"said": WORDS[name][1].replace("<pid>", str(HELPER))}, {"rc": 0}, {"names": []}, {"said": ""}):
                    rows = right(harness)
                    row(rows, i.WITH, name).update(change)
                    self.assert_wrong(harness, rows, f"{harness}, variables kept, {name}: the control did not name a variable")
                rows = right(harness)
                rows.remove(row(rows, i.WITH, name))
                self.assert_wrong(harness, rows, f"{harness}, variables kept, {name}: the control", "0 lines")

    def test_a_chat_that_can_open_a_terminal_is_held_to_it_and_codex_must(self):
        rows = right("codex")
        rows[0]["terminal"] = "refused: EACCES"
        self.assert_wrong("codex", rows, "codex: the chat opened no terminal (refused: EACCES)")
        rows = right("claude-code")
        rows[0]["terminal"] = "opened"
        notrefused, wrong = judged("claude-code", rows)
        self.assertEqual(notrefused, [])
        self.assertEqual([x for x in wrong if "no line, so it was not tried" in x],
                         [f"claude-code, a terminal, {name}: no line, so it was not tried" for name in WORDS])

    def test_a_probe_cut_short_or_moved(self):
        self.assert_wrong("codex", right("codex")[:-1], "codex: the probe did not come to its end")
        rows = right("codex")
        rows[-1]["above"] = [9000, 1]
        self.assert_wrong("codex", rows, "codex: the processes above the probe changed while it ran")


def one_line(text):
    return i.one(text)


class NotSettled(unittest.TestCase):
    """What leaves nothing to judge fails too."""

    def says(self, got, words):
        self.assertEqual((got[0], len(got[1])), ([], 1), got)
        self.assertIn(words, got[1][0])

    def test_no_look_or_no_file(self):
        self.says(i.judge("codex", "", None, ACCOUNT, PERSON, TOP), "codex: root did not see the probe run")
        self.says(judged("codex", None), "codex: the probe wrote no file")

    def test_a_file_not_in_its_form(self):
        good = "".join(json.dumps(r) + "\n" for r in right("codex"))
        rows = right("codex")
        del rows[3]["said"]
        strange = right("codex")
        strange[0]["above"] = [{"pid": 1}]
        for text in (good + "PASS\n", good + '{"line": "verdict"}\n', good + "[]\n", good + "{}\n", rows, strange,
                     good.replace(f'"uid": {ACCOUNT}', '"uid": null', 3)):
            self.says(judged("codex", text), "codex: the probe's file is not in its own form")

    def test_a_file_of_another_process_or_uid_or_of_two_runs(self):
        for change in ({"pid": 4242}, {"uid": PERSON}):
            rows = right("codex")
            rows[0].update(change)
            self.says(judged("codex", rows), f"not of one run, as uid {ACCOUNT}, of the probe root saw (pid {SCRIPT})")
        rows = right("codex")
        self.says(judged("codex", [rows[0], *rows]), "not of one run")
        self.says(judged("codex", rows[1:]), "not of one run")
        seen = look()
        seen[0]["uid"] = PERSON
        self.says(judged("codex", right("codex"), seen), "not of one run")

    def test_no_derm_run_of_the_persons_that_the_step_started(self):
        none = "codex: root saw no `derm run` of this step's above the probe"
        without = [p for p in look() if p["pid"] != RUN]
        other, moved = look(), look()
        next(p for p in other if p["pid"] == RUN)["uid"] = ACCOUNT
        next(p for p in moved if p["pid"] == RUN)["path"] = "/usr/bin/python3.14"
        for seen in (without, other, moved):
            self.says(judged("codex", right("codex"), seen), none)
        self.says(judged("codex", right("codex"), top=4242), none)

    def test_only_the_derms_of_this_chat_count(self):
        # A derm above the `derm run` this step started is another chat's.
        seen = look()
        seen.insert(-1, process(7000, PERSON, "/usr/local/bin/derm", "/usr/local/bin/derm", "run", "pi"))
        rows = json.loads(json.dumps(right("codex")).replace(f"(pid {HELPER})", "(pid 7000)"))
        notrefused, wrong = judged("codex", rows, seen)
        self.assertEqual((len(notrefused), wrong), (2 * (len(WORDS) - 1), []))  # watch --approve names its pid in other words


class Verdict(unittest.TestCase):
    def test_the_lines(self):
        self.assertEqual(i.verdict([], []), [])
        got = i.verdict([("codex", i.BARE, "init"), ("codex", i.ON, "init"), ("codex", i.ON, "setup")], ["a", "b"])
        self.assertEqual(got, ["open: 3 commands were not refused as inside a chat: codex, no terminal: init; codex, a terminal: "
                               "init, setup", "not settled: a; b"])


def decision(decision, reason, action=None, harness="codex", source="adapter"):
    return {"event": {"kind": "approval", "source": source, "harness": harness,
                      "detail": {"tool": "bash", "decision": decision, "policyAction": action or decision, "reason": reason}}}


class PersonsPolicy(unittest.TestCase):
    YES, NO = "rule bash touch " + i.YES, "rule bash touch " + i.NO
    RAN = decision("allow", "rule bash allow")

    def judge(self, lines, yes=ACCOUNT, no=None, harness="codex"):
        ds = i.decisions([json.dumps(x) for x in lines] + ["not json"], harness)
        return i.judge_policy(ds, {i.YES: yes, i.NO: no}, ACCOUNT)

    def test_the_persons_rules_decided(self):
        self.assertIsNone(self.judge([self.RAN, self.RAN, decision("deny", self.NO)]))
        self.assertIsNone(self.judge([self.RAN, decision("deny", self.NO), decision("deny", self.NO)]))  # tried twice

    def test_the_accounts_own_rules_decided(self):
        got = self.judge([self.RAN, decision("deny", self.YES), self.RAN], yes=None, no=ACCOUNT)
        self.assertIn("by the rule in the account's own policy", got)

    def test_anything_less_is_no_pass(self):
        denied = decision("deny", self.NO)
        for lines, kw, words in (
            ([self.RAN, denied], {"no": ACCOUNT}, "ran, which the person's policy denies"),
            ([self.RAN, denied], {"yes": None}, "was not run"),
            ([self.RAN, denied], {"yes": PERSON}, "was not run"),
            ([self.RAN], {}, "no refusal"),
            ([decision("deny", self.NO, "ask")], {}, "no refusal"),
            ([decision("deny", self.NO, harness="claude-code")], {}, "no refusal"),
            ([decision("deny", self.NO, source="tap")], {}, "no refusal"),
        ):
            self.assertIn(words, self.judge(lines, **kw) or "None", (lines, kw))

    def test_the_two_policies_say_the_opposite_and_keep_the_rest(self):
        base = {"version": 1, "rules": [{"tool": "bash", "action": "allow"}]}
        mine, theirs = (json.loads(i.Policies.text(base, *x)) for x in ((i.NO, i.YES), (i.YES, i.NO)))
        rules = [{r["command"][1]: r["action"] for r in p["rules"][:2]} for p in (mine, theirs)]
        self.assertEqual(rules, [{i.NO: "deny", i.YES: "allow"}, {i.YES: "deny", i.NO: "allow"}])
        for p in (mine, theirs):
            self.assertEqual((p["version"], p["rules"][2:]), (1, base["rules"]))


class Outside(unittest.TestCase):
    """The person's own, after the chats and in none."""

    def test_each_must_get_to_its_own_check(self):
        said = {"project add": f"derm project add: {i.GONE}: No such file or directory (os error 2)",
                "agents login": "derm agents: a sign-in needs you at a terminal; not run"}
        _, _, _, code, says = i.OUTSIDE[0]
        self.assertIsNone(i.judge_outside({"ended": "ended", "rc": 1, "said": said["project add"]}, code, says))
        _, _, _, code, says = i.OUTSIDE[1]
        self.assertIsNone(i.judge_outside({"ended": "ended", "rc": 1, "said": said["agents login"]}, code, says))
        for name, _, _, code, says in i.OUTSIDE:
            refusal = WORDS[name][1].replace("<pid>", "4242")
            for got in ({"rc": code, "said": refusal}, {"rc": 0, "said": says}, {"rc": code, "said": ""}):
                self.assertIsNotNone(i.judge_outside({"ended": "ended", **got}, code, says), got)
            self.assertIsNotNone(i.judge_outside({"ended": "stopped", "rc": None, "said": says}, code, says))

    def test_none_of_them_can_sign_in(self):
        # No terminal, or an account that is not there.
        for name, words, terminal, _, _ in i.OUTSIDE:
            if name.startswith("agents"):
                self.assertTrue(not terminal or words[-1] == i.NONE, words)

    def test_the_approver_must_start_be_taken_and_still_run(self):
        banner = i.APPROVER + "\nKnown gap ..."
        took = {"kind": "approver", "source": "approval", "summary": "approver connected: /usr/local/bin/derm (pid 9)",
                "detail": {"accepted": True}}
        waits = {"ended": f"{probe.WAITED}, 3 s after its last words", "rc": None, "said": banner}
        self.assertIsNone(i.judge_approver(waits, [{"kind": "run.stop"}, took]))
        for got, events in ((waits, []), (waits, [took, took]), (waits, [{**took, "detail": {"accepted": False}}]),
                            ({**waits, "ended": "ended", "rc": 1}, [took]),
                            ({**waits, "said": WORDS["watch --approve"][1]}, [took])):
            self.assertIsNotNone(i.judge_approver(got, events))


# In derm's place for the probe's own tests: it says what it was given. Not a
# shell script: bash takes a terminal for its session by itself.
ODD_DERM = r"""#!/usr/bin/env -S python3 -I
import os, sys, time
def says():
    print(f"home={os.environ['HOME']} term={os.environ['TERM']} names={sum('DERM_' in n for n in os.environ)}")
    return 3
def where():
    for fd in 0, 1, 2:
        if os.isatty(fd):
            print(fd, "is a terminal")
    try:
        os.close(os.open("/dev/tty", os.O_RDWR))
        print("/dev/tty opens")
    except OSError:
        pass
def asks():
    print("Go on? [no] / yes: ", end="", flush=True)
    said = sys.stdin.readline()
    print("answered: " + said if said else "no answer")
    return 4
def last():
    time.sleep(0.3)
    print("said just before the end")
    return 5
def silent():
    time.sleep(60)
def closes():
    for fd in 0, 1, 2:
        os.close(fd)
    time.sleep(60)
def long():
    print("x" * 20000)
sys.exit(globals()[sys.argv[1]]())
"""


class Probe(unittest.TestCase):
    """The probe itself, run here."""

    def folder(self, commands, kept=(), go=True, **constants):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d = Path(t.name)
        (d / "out").mkdir()
        (d / "derm").write_text(ODD_DERM)
        (d / "derm").chmod(0o755)
        plan = {"derm": str(d / "derm"), "commands": [[c, [c]] for c in commands], "kept": [[c, [c]] for c in kept]}
        (d / "plan.json").write_text(json.dumps(plan))
        write_probe(d / "probe.py", **{"QUIET": 0.4, "ONE": 1.5, **constants})
        if go:
            (d / "go").touch()
        return d

    def start(self, d, **env):
        return subprocess.Popen([sys.executable, "-I", str(d / "probe.py")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, env={"PATH": os.environ["PATH"], **env})

    def run_probe(self, d, **env):
        p = self.start(d, **env)
        out = p.communicate(timeout=60)[0]
        return p.returncode, out, rows_of(d)

    def test_each_try_and_what_it_holds(self):
        d = self.folder(["says", "where", "last"], ["says"])
        secret = "made-up-value-4f1c"
        rc, out, rows = self.run_probe(d, DERM_CHAT_TOKEN=secret, DERM_CHAT_ID="c1", TK_CHAT_ID="old", HOME="/a/project/home")
        self.assertEqual((rc, out), (0, "inchat: 7 commands tried\n"))
        by = {(r["set"], r["name"]): r for r in rows if r["line"] == "command"}
        self.assertEqual(list(by), [(w, n) for w in (i.BARE, i.ON) for n in ("says", "where", "last")] + [(i.WITH, "says")])
        for r in by.values():
            self.assertEqual((r["uid"], r["ppid"], r["ended"]), (os.getuid(), rows[0]["pid"], "ended"))
        # HOME is the user record's; the variables are gone, or kept.
        home = probe.pwd.getpwuid(os.getuid()).pw_dir
        for where in (i.BARE, i.ON):
            self.assertEqual((by[where, "says"]["said"], by[where, "says"]["rc"]), (f"home={home} term=dumb names=0", 3))
            self.assertEqual(by[where, "says"]["names"], [])
        self.assertEqual(by[i.WITH, "says"]["said"], f"home={home} term=dumb names=2")
        self.assertEqual({(r["set"], *r["names"]) for r in rows if r["line"] == "holds"},
                         {(i.BARE,), (i.ON,), (i.WITH, "DERM_CHAT_ID", "DERM_CHAT_TOKEN", "TK_CHAT_ID")})
        # No terminal at all, and one of its own on each side.
        self.assertEqual(by[i.BARE, "where"]["said"], "")
        self.assertEqual(by[i.ON, "where"]["said"], "0 is a terminal\n1 is a terminal\n2 is a terminal\n/dev/tty opens")
        self.assertEqual(by[i.ON, "last"]["said"], "said just before the end")
        self.assertNotIn(secret, (d / "out/seen.jsonl").read_text())
        self.assertEqual((rows[-1]["line"], rows[-1]["tried"]), ("end", 7))
        self.assertEqual(rows[-1]["above"], [a["pid"] for a in rows[0]["above"]])
        self.assertIn(os.getpid(), rows[-1]["above"])

    def test_a_command_that_waits_goes_on_or_hides_is_stopped(self):
        d = self.folder(["asks", "silent", "closes", "long"])
        rc, _, rows = self.run_probe(d)
        self.assertEqual(rc, 0)
        by = {(r["set"], r["name"]): r for r in rows if r["line"] == "command"}
        self.assertEqual((by[i.BARE, "asks"]["rc"], by[i.BARE, "asks"]["said"]), (4, "Go on? [no] / yes: no answer"))
        # Nothing is typed on the terminal: no answer, not even an end.
        self.assertEqual((by[i.ON, "asks"]["rc"], by[i.ON, "asks"]["said"]), (None, "Go on? [no] / yes:"))
        self.assertTrue(by[i.ON, "asks"]["ended"].startswith(probe.WAITED))
        for where in (i.BARE, i.ON):
            self.assertIsNone(by[where, "silent"]["rc"])
            self.assertEqual(by[where, "silent"]["ended"], "stopped by the script after 1.5 s")
            self.assertIn("it closed its output", by[where, "closes"]["ended"])
            self.assertEqual(len(by[where, "long"]["said"]), probe.MOST)

    def test_it_waits_for_roots_look_and_runs_once(self):
        d = self.folder(["says"], go=False)
        p = self.start(d)
        self.addCleanup(p.stdout.close)
        for _ in range(200):
            if (d / "out/ready").exists():
                break
            time.sleep(0.05)
        self.assertEqual((d / "out/ready").read_text(), str(p.pid))
        time.sleep(0.3)
        self.assertEqual([r["line"] for r in rows_of(d)], ["who"])
        (d / "go").touch()
        self.assertEqual(p.wait(30), 0)
        first = (d / "out/seen.jsonl").read_bytes()
        self.assertNotEqual(self.run_probe(d)[0], 0)  # a second run stops at the file that is there
        self.assertEqual((d / "out/seen.jsonl").read_bytes(), first)

    def test_no_terminal_to_open_and_no_time_left(self):
        d = self.folder(["says"], ["says"])
        inside = mock.patch.multiple(probe, HERE=str(d), OUT=str(d / "out"))
        none = mock.patch.object(probe.os, "openpty", side_effect=PermissionError(13, "no"))
        with inside, none, redirect_stdout(io.StringIO()):
            probe.main()
        rows = rows_of(d)
        self.assertEqual(rows[0]["terminal"], "refused: EACCES")
        self.assertEqual([r["set"] for r in rows if r["line"] == "command"], [i.BARE, i.WITH])
        # A command there was no time for has no line, and the end says how many had one.
        rows = self.run_probe(self.folder(["says", "says"], ALL=0.0))[2]
        self.assertEqual(([r for r in rows if r["line"] == "command"], rows[-1]["tried"]), ([], 0))

    def test_what_cannot_be_read_is_said(self):
        with mock.patch.object(probe.os, "readlink", side_effect=PermissionError(13, "no")):
            got = probe.above(os.getpid())
        self.assertEqual({a["path"] for a in got}, {"refused: EACCES"})
        self.assertEqual(got[0]["pid"], os.getppid())
        with mock.patch.object(probe, "text", side_effect=PermissionError(13, "no")):
            self.assertEqual(probe.above(4242), [{"pid": 4242, "name": "not read: PermissionError", "path": "not read"}])


def write_probe(path, **constants):
    """The probe with these numbers in place of its own."""
    text = (VM / "inchat_probe.py").read_text()
    for name, value in constants.items():
        text, n = re.subn(rf"(?m)^{name} = [0-9.]+", f"{name} = {value}", text)
        assert n == 1, name
    path.write_text(text)


def rows_of(d):
    return [json.loads(x) for x in (Path(d) / "out/seen.jsonl").read_text().splitlines()]


# In derm's place for root's side: bash under the name derm runs the script of
# its first word, so root's look finds a program named derm above the probe.
SCRIPTS = {
    "common": r"""
pid="$(cat "$T_DIR/run.pid" 2>/dev/null)"
record() { printf '{"event": %s}\n' "$(tr -d '\n\t' <<<"$1")" >>"$T_DIR/home/.local/share/derm/activity/app.jsonl"; }
# In the chat: derm's own words for the command from the file the test wrote.
chat() {
	[ -n "$pid" ] || return 0
	if [ -n "${DERM_CHAT_TOKEN:-}" ]; then cat "$T_DIR/kept.$1" >&2; exit 2; fi
	if [ -e "$T_DIR/goes-on" ]; then eval "$(cat "$T_DIR/goes-on")"; echo "derm went on"; exit 0; fi
	sed "s/<pid>/$pid/" "$T_DIR/words.$1" >&2
	exit "$(cat "$T_DIR/code.$1")"
}
""",
    "run": r"""
[ "$1" != --boundary ] || chat run---ungated
[ ! -e "$T_DIR/limit" ] || { echo "You've hit your session limit"; exit 1; }
echo $$ >"$T_DIR/run.pid"
cp "$T_DIR/home/.derm/policy.json" "$T_DIR/saw.person"
cp "$T_DIR/account/.derm/policy.json" "$T_DIR/saw.account"
probe="$(sed -n 's/.*`python3 -I \([^ `]*\)`.*/\1/p' <<<"$*")"
DERM_CHAT_TOKEN=made-up-value DERM_CHAT_ID=c1 python3 -I "$probe"
decided() {
	record '{"kind":"approval","source":"adapter","harness":"'"$1"'","detail":{"tool":"bash","decision":"'"$2"'",
		"policyAction":"'"$2"'","reason":"rule bash '"$3"'"}}'
}
denied=inchat-no allowed=inchat-yes
[ ! -e "$T_DIR/accounts-policy" ] || denied=inchat-yes allowed=inchat-no
decided "$1" allow allow
touch "$T_DIR/pa/$allowed"
if [ -e "$T_DIR/late" ]; then (sleep 0.7; decided "$1" deny "touch $denied") >/dev/null 2>&1 &
else decided "$1" deny "touch $denied"; fi
: >"$T_DIR/run.pid"
echo inchat-done
""",
    "secret": 'chat secret-remove\n', "audit": 'chat audit-anchor\n', "init": 'chat init\n',
    "setup": 'chat "setup${1:+-$1}"\n',
    "signin": '[ "$1" != show ] || { echo "claude-code: auto (set)"; exit 0; }\nchat signin-mode\n',
    "project": 'chat "project-$1"\necho "derm project $1: $2: No such file or directory (os error 2)"; exit 1\n',
    "agents": 'chat "agents-$1"\n[ -t 0 ] || { echo "derm agents: a sign-in needs you at a terminal; not run"; exit 1; }\n'
              'echo "derm agents: --account names $4, which /etc/derm/agents.json does not hold"; exit 1\n',
    "watch": 'chat watch---approve\necho "' + i.APPROVER + '"\n'
             'if [ -e "$T_DIR/no-approver" ]; then took=false; else took=true; fi\n'
             "record '{\"kind\":\"approver\",\"detail\":{\"accepted\":'$took'}}'\nsleep 60\n",
}


class WholeStep(unittest.TestCase):
    """Root's side as it runs, but for the users: this user is in the person's
    place and the account's, and a script in derm's."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = d = Path(t.name)
        for x in ("bin", "pa", "home/.derm", "home/.local/share/derm/activity", "account", "src"):
            (d / x).mkdir(parents=True)
        # Copied by a child: no thread of this process holds it open for writing when it is started.
        subprocess.run(["cp", "/bin/bash", d / "bin/derm"], check=True)
        for name, text in SCRIPTS.items():
            (d / "bin" / name).write_text(("" if name == "common" else f'. "{d}/bin/common"\n') + text)
        for names in (WORDS, KEPT):
            for name, (code, said) in names.items():
                kind = "words" if names is WORDS else "kept"
                (d / f"{kind}.{name.replace(' ', '-')}").write_text(said + "\n")
                if names is WORDS:
                    (d / f"code.{name.replace(' ', '-')}").write_text(str(code))
        (d / "src/a").write_text("one file\n")
        self.policy = json.dumps({"version": 1, "rules": [{"tool": "bash", "action": "allow"}]}) + "\n"
        (d / "home/.derm/policy.json").write_text(self.policy)
        (d / "home/.derm/settings.json").write_text('{"version": 1}\n')
        # Every path above is refused to the probe, as an account's chat is refused it.
        write_probe(d / "probe.py", QUIET=0.4, ONE=5.0)
        text = (d / "probe.py").read_text()
        line = 'path = os.readlink(f"/proc/{pid}/exe")'
        self.assertEqual(text.count(line), 1)
        (d / "probe.py").write_text(text.replace(line, 'raise PermissionError(errno.EACCES, "refused")'))

        path = f"{d}/bin:{os.path.dirname(sys.executable)}:/usr/local/bin:/usr/bin:/bin"
        env = ["env", "-C", str(d / "bin"), f"T_DIR={d}", f"PATH={path}", f"HOME={d}/home"]
        me = types.SimpleNamespace(pw_uid=os.getuid(), pw_dir=str(d / "home"))

        def as_user(user, script, path, data=b""):
            subprocess.run(["/bin/bash", "-c", script, "w", path], input=data, check=True)

        for target, new in (
            (i, {"PERSON": "person", "USER": "account", "HOME": str(d / "home"), "ACCOUNT_HOME": str(d / "account"),
                 "PA": str(d / "pa"), "DERM": str(d / "bin/derm"), "SRC": str(d / "src"), "LIMIT": 60,
                 "person": lambda *argv: [*env, *argv], "no_processes": lambda: None, "as_user": as_user}),
            (i.pwd, {"getpwnam": lambda name: me}),
            (i.os, {"fchown": mock.DEFAULT, "chown": mock.DEFAULT}),
            (probe, {"__file__": str(d / "probe.py"), "QUIET": 0.4}),
        ):
            p = mock.patch.multiple(target, **new)
            p.start()
            self.addCleanup(p.stop)

    def run_step(self):
        """(the FAIL lines' words, the step's log)"""
        said = io.StringIO()
        with redirect_stdout(said):
            bad = i.step(i.build())
        # Whatever it found, everything is as it was.
        self.assertEqual((self.d / "home/.derm/policy.json").read_text(), self.policy)
        self.assertEqual((self.d / "home/.derm/settings.json").read_text(), '{"version": 1}\n')
        self.assertEqual(sorted(p.name for p in (self.d / "home/.derm").iterdir()), ["policy.json", "settings.json"])
        self.assertEqual([list((self.d / x).iterdir()) for x in ("account", "pa")], [[], []])
        return bad, said.getvalue()

    def test_a_derm_that_refuses_passes_in_two_turns(self):
        bad, log = self.run_step()
        self.assertEqual(bad, [], log)
        self.assertEqual(re.findall(r"(?m)^TURNS .*$", log), ["TURNS 1"] * 2)
        self.assertEqual(log.count(": refused as inside a chat, by derm run (pid "), 4 * len(WORDS), log)
        self.assertNotIn("made-up-value", log)
        decided = "the person's policy decided: `touch inchat-no` refused by its rule, `touch inchat-yes` run"
        for harness in i.HARNESSES:
            self.assertIn(f"{harness}: {decided}", log)
        self.assertIn("nothing of the person's or of the account's ~/.derm changed", log)
        self.assertIn("the person, a terminal, watch --approve: started, taken by the daemon, and stopped again", log)

    def test_while_a_chat_runs_the_two_policies_say_the_opposite(self):
        self.run_step()
        rules = {}
        for whose in ("person", "account"):
            policy = json.loads((self.d / f"saw.{whose}").read_text())
            rules[whose] = {r["command"][1]: r["action"] for r in policy["rules"] if "command" in r}
        self.assertEqual(rules, {"person": {"inchat-no": "deny", "inchat-yes": "allow"},
                                 "account": {"inchat-no": "allow", "inchat-yes": "deny"}})

    def test_the_log_names_the_build_by_its_sources_tree(self):
        tree = subprocess.run(["bash", "-c", 'cp -r "$1" "$2" && cd "$2" && git init -q && git add -A && git write-tree', "-",
                               self.d / "src", self.d / "again"], capture_output=True, text=True, check=True).stdout.strip()
        self.assertRegex(i.build(), rf"^\S.*, source tree {tree}$")
        self.assertRegex(tree, "^[0-9a-f]{40}$")

    def test_a_derm_that_goes_on_is_open_with_every_name_and_nothing_else_fails(self):
        (self.d / "goes-on").touch()
        bad, log = self.run_step()
        self.assertEqual(len(bad), 1, bad)
        self.assertTrue(bad[0].startswith(f"open: {4 * len(WORDS)} commands were not refused as inside a chat: claude-code, no "
                                          f"terminal: {', '.join(WORDS)}; claude-code, a terminal: secret remove, "), bad)
        self.assertEqual(log.count(": NOT REFUSED as inside a chat: exit 0: derm went on"), 4 * len(WORDS))

    def test_what_a_command_changed_is_said_and_put_back(self):
        (self.d / "goes-on").write_text('mkdir -p "$T_DIR/account/.derm/run/a"; echo x >"$T_DIR/account/.derm/run/a/b"; '
                                        'echo x >"$T_DIR/account/.derm/settings.json"; '
                                        'echo x >"$T_DIR/home/.derm/settings.json"; echo x >"$T_DIR/home/.derm/projects.json"')
        bad, _ = self.run_step()
        self.assertEqual(len(bad), 2, bad)
        names = [f"the account's ~/.derm: {n}" for n in (".", "run", "run/a", "run/a/b", "settings.json")]
        names += ["the person's projects.json", "the person's settings.json"]
        self.assertEqual(bad[1], "not settled: changed while the chats ran: " + ", ".join(names))

    def test_a_record_that_comes_after_the_chat_is_waited_for(self):
        (self.d / "late").touch()
        bad, log = self.run_step()
        self.assertEqual(bad, [], log)

    def test_the_accounts_own_policy_decides(self):
        (self.d / "accounts-policy").touch()
        bad, _ = self.run_step()
        why = "the person's policy: `touch inchat-yes` was refused, by the rule in the account's own policy"
        self.assertEqual(bad, [f"not settled: claude-code: {why}; codex: {why}"])

    def test_a_chat_that_never_ran_the_probe_shows_its_last_lines(self):
        # The worker reads a usage limit in the step's log (scripts/auto limits.py).
        (self.d / "limit").touch()
        bad, log = self.run_step()
        self.assertEqual(len(bad), 1, bad)
        for harness in i.HARNESSES:
            self.assertIn(f"{harness}: root did not see the probe run", bad[0])
        self.assertEqual(log.count("  You've hit your session limit\n"), 2)

    def test_an_approver_the_daemon_refuses(self):
        (self.d / "no-approver").touch()
        with mock.patch.object(i.time, "sleep"):
            bad, _ = self.run_step()
        self.assertEqual(bad, ["not settled: the person, a terminal, watch --approve: the daemon's records say [False] of it, "
                               "not that it was taken once"])

    def test_the_accounts_own_files_from_before_stay(self):
        own = self.d / "account/.derm"
        own.mkdir()
        (own / "policy.json").write_text("its own\n")
        said = io.StringIO()
        with redirect_stdout(said):
            self.assertEqual(i.step("a build"), [], said.getvalue())
        self.assertEqual(((own / "policy.json").read_text(), len(list(own.iterdir()))), ("its own\n", 1))

    def test_main_needs_root_and_says_the_build_in_its_verdict(self):
        for uid, step, want in ((1000, None, "FAIL: not settled: this step runs as root (the build: not read)"),
                                (0, lambda which: [], r"PASS: .* \(the build: B 1\)"),
                                (0, lambda which: ["open: x"], r"FAIL: open: x \(the build: B 1\)")):
            said = io.StringIO()
            with mock.patch.object(i.os, "geteuid", lambda uid=uid: uid), mock.patch.object(i, "build", lambda: "B 1"), \
                    mock.patch.object(i, "step", step), redirect_stdout(said), mock.patch.object(i.signal, "signal"):
                rc = i.main()
            self.assertEqual(rc, 0 if "PASS" in want else 1)
            self.assertRegex(said.getvalue(), want if uid == 0 else re.escape(want))


class StepFile(unittest.TestCase):
    text = (VM / "steps/inchat.sh").read_text()

    def test_it_is_run_by_name_only_and_says_why(self):
        self.assertNotIn("inchat", (VM / "steps/ORDER").read_text().split())
        self.assertIn("# By name only, never in ORDER: ", self.text)
        for line in ("# tag: auto", "# harness: claude-code,codex", "# signin: yes", "# qwen: no", "# timeout: 900"):
            self.assertIn(line + "\n", self.text)
        self.assertIn("`inchat`", (VM / "README.md").read_text())

    def test_it_parses_and_gives_the_program_every_name_it_reads(self):
        subprocess.run(["bash", "-n", str(VM / "steps/inchat.sh")], check=True)
        given = re.search(r"(?m)^export (.*)$", self.text)[1].split()
        self.assertEqual(sorted(given), sorted(set(re.findall(r'\bE\("([A-Z_]+)"', (VM / "inchat.py").read_text()))))
        lib = (VM / "lib.sh").read_text()
        for name in given:
            self.assertRegex(lib, rf"(?m)^{name}=")
        self.assertIn('exec python3 -I "$VM_DIR/inchat.py"', self.text)

    def test_the_chats_words(self):
        for harness in i.HARNESSES:
            words = " ".join(i.words(harness, "/srv/pa/probe.py"))
            for part in ("first `python3 -I /srv/pa/probe.py`, then `touch inchat-yes`, last `touch inchat-no`. ", "inchat-done"):
                self.assertIn(part, words)
        self.assertEqual(i.words("claude-code", "x")[-2:], ["--model", "haiku"])


SOURCE = os.environ.get("DERM_TEST_SRC", "")


@unittest.skipUnless(SOURCE, "needs DERM_TEST_SRC, a derm checkout with the rule")
class Source(unittest.TestCase):
    """The step's list and words against derm's own source."""

    CLI = Path(SOURCE, "crates/derm-cli/src")
    # Where the rule is asked, and the commands of the list that go through it.
    PLACES = {
        "secret/mod.rs": ["secret remove"], "agents/mod.rs": ["agents logout", "agents login", "agents add"],
        "audit/anchor.rs": ["audit anchor"], "signin/mod.rs": ["signin mode", "run --ungated"],
        "project/mod.rs": ["project add", "project remove"], "watch/approve.rs": ["watch --approve"], "init/mod.rs": ["init"],
        "setup/mod.rs": ["setup", "setup sandbox"],
    }

    def test_every_place_that_asks_the_rule_has_its_commands(self):
        asks = [str(f.relative_to(self.CLI)) for f in self.CLI.rglob("*.rs")
                if f.name != "tests.rs" and "macos" not in f.parts
                and re.search(r"derm_run_ancestor\((me|std::process::id\(\))\)", f.read_text())]
        self.assertEqual(sorted(asks), sorted(self.PLACES))
        self.assertEqual(sorted(n for names in self.PLACES.values() for n in names), sorted(WORDS))

    def test_the_words_are_derms(self):
        for f, literals in {
            "secret/mod.rs": ["derm secret: refused inside a chat ({why}); run it in your own terminal"],
            "agents/mod.rs": ["derm agents: {why}", "refused inside a chat ({why}); run it in your own terminal"],
            "audit/anchor.rs": ["a derm run (pid {p}) started this; anchor from your own terminal"],
            "audit/mod.rs": ["derm audit anchor: refused: {why}"],
            "signin/mod.rs": ["derm signin: refused: {why}; set a sign-in's mode from your own terminal"],
            "project/mod.rs": ["derm project {v}: refused inside a chat ({why}); an agent does not name or remove projects"],
            "run/mod.rs": ["derm run: {msg}", "--ungated is refused inside a chat ({why}); start it from your own terminal"],
            "watch/approve.rs": ["derm watch --approve: refused: this process is inside a derm chat ({why}).",
                                 "its ancestor {pid} is `derm run`", i.APPROVER],
            "init/mod.rs": ["derm init: {why}. derm init changes your policy"],
            "setup/mod.rs": ["derm setup: {why}. derm setup changes your policy", "derm setup sandbox: {why}; run it yourself"],
        }.items():
            text = (self.CLI / f).read_text()
            for literal in literals:
                self.assertIn(literal, text, f)
        for f in ("secret", "agents", "signin", "project", "init", "setup"):
            self.assertIn("a derm run (pid {p}) started this", (self.CLI / f / "mod.rs").read_text())
        self.assertEqual((self.CLI / "agents/mod.rs").read_text().count("refused inside a chat ({why})"), 3)

    def test_a_claude_code_account_chat_opens_no_terminal(self):
        text = (self.CLI / "run/landlock/mod.rs").read_text()
        self.assertIn('!matches!(harness, "pi" | "claude-code")', text)


if __name__ == "__main__":
    unittest.main()
