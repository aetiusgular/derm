#!/usr/bin/env python3
"""Linux-runnable checks of G2b stage 1's B1 checks (root-macos-chat.sh's
block "G2b stage 1, B1", standin/lf_model.py, standin/lf_judge.py): each
check passes on a right turn and FAILS on each wrong one, missing data
included. The turn here is a made-up client in Claude Code's place, talking
to the real stand-in model; the gate's records have the shape `derm hook
claude-code pre` wrote for the same policy and calls (derm b1e5b8c, 22 Dec
2026), the others the one otel() and card() name. It shows the checks can fail, and nothing about Claude Code or macOS.

test_bridge_mac.py, which CI runs on Linux and on macOS (bash 3.2), loads
these classes.

    python3 scripts/auto/ci/test_lf_seam.py
"""

import json
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
STANDIN = HERE / "standin"
CHAT_SH = (HERE / "root-macos-chat.sh").read_text(encoding="utf-8")
FUNCTIONS = CHAT_SH.split("# B1-FUNCTIONS-BEGIN\n")[1].split("# B1-FUNCTIONS-END\n")[0]
CHAT = "derm-0123456789ab"
DENY = "rule bash touch lf-b1-deny"


def record(cid, tool, decision, reason, policy=None, chat=CHAT):
    return {"event": {"id": "claude-code-%s-decision-0" % cid, "at": 1, "chatId": chat, "harness": "claude-code",
                      "source": "adapter", "kind": "approval", "summary": "%s %s" % (tool, decision),
                      "detail": {"decision": decision, "policyAction": policy or decision, "reason": reason,
                                 "redacted": 0, "tool": tool, "toolUseId": cid, "trust": "client"}}}


def otel(cid, decision="accept", tool="Bash", chat=CHAT):
    """Claude Code's own log record of the same call, as the daemon tails it:
    recorded on 22 Dec 2026 from the real derm-daemon (e5458361, Linux), which
    was sent the tool_decision of Claude Code 2.1.302 in
    crates/derm-daemon/src/otel_receiver/fixtures/claude-2.1.302-logs.json.
    Its call id is in detail.attributes only."""
    return {"event": {"id": "otel-f7026f27fb76448582b6cf096cf2a9c5", "at": 1797979637376, "chatId": chat, "harness": "claude-code",
                      "source": "otel", "kind": "approval", "summary": "%s: %s (config)" % (tool, decision),
                      "detail": {"attributes": {"decision": decision, "event.name": "tool_decision", "event.sequence": 2,
                                                "event.timestamp": "2026-10-17T02:43:05.732Z", "permission_mode": "default",
                                                "prompt.id": "18d05e03-26b2-4385-889c-4fb9be1cd80b",
                                                "session.id": "00000000-0000-4000-8000-000000000000", "source": "config",
                                                "terminal.type": "non-interactive", "tool_name": tool, "tool_source": "builtin",
                                                "tool_use_id": cid},
                                 "event": "tool_decision", "harnessAt": 1792204985732, "service": "claude-code", "trust": "harness"},
                      "project": "ffffffffffffffff"}}


def card(cid, tool="bash", chat=CHAT):
    """An ask card's outcome, recorded in the same run (nobody answered)."""
    return {"event": {"id": "approval-fde6dfeb52a148348575cfa30ae70832", "at": 1797979637361, "chatId": chat, "harness": "claude-code",
                      "source": "approval", "kind": "approval", "summary": "%s: no (timeout)" % tool,
                      "detail": {"answer": "no", "by": "timeout", "request": "%s: x" % tool, "requestId": "ap-claude-code-" + cid,
                                 "timeoutSeconds": 5, "tool": tool},
                      "approvalId": "ap-claude-code-" + cid, "project": "ffffffffffffffff"}}


# lf_model.py as its own program, in a child that a test can look into: its
# stack goes to stderr after argv[1] seconds, and with "stall" the reverse
# lookup of a loopback address does not come back, as it may not on a Mac.
LAUNCH = """import faulthandler, runpy, socket, sys, time
faulthandler.dump_traceback_later(float(sys.argv[1]))
if sys.argv[2] == "stall":
    socket.getfqdn = socket.gethostbyaddr = socket.getnameinfo = lambda *a: time.sleep(120)
sys.argv = sys.argv[3:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class Turn(unittest.TestCase):
    PORT_WAIT, STACK_AFTER, LOOKUP = 20, 15, "as it is"
    SERVER = STANDIN / "lf_model.py"

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.log = self.d / "model.log"
        self.records = self.d / "records"

    def sh(self, body):
        """Runs `body` after the functions the script itself uses."""
        prog = ('ok() { echo "  pass: $*"; }\nbad() { echo "  FAIL: $*"; }\nnote() { echo "  note: $*"; }\n'
                'S="%s" SA="%s" A=derm-ci\nstat() { [ -e "$3" ] && echo "${OWNER:-derm-ci}"; }\n%s\n%s\n'
                % (self.d, STANDIN, FUNCTIONS, body))
        p = subprocess.run(["/bin/bash", "-u", "-c", prog], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.stderr, "")
        return p.stdout

    def model(self, steps, tools, results, prefix="toolu_b1t"):
        """The real lf_model.py, driven by a client that offers `tools` and
        answers call n with results[n]; the calls it was sent."""
        (self.d / "steps").write_text("".join(s + "\n" for s in steps), encoding="utf-8")
        port = self.d / "port"
        port.unlink(missing_ok=True)
        args = [sys.executable, "-I", "-c", LAUNCH, str(self.STACK_AFTER), self.LOOKUP,
                str(self.SERVER), str(port), str(self.d / "steps"), str(self.log)]
        said = self.d / "model.err"
        with open(said, "wb") as err:
            p = subprocess.Popen(args + ([prefix] if prefix else []), stderr=err)
        try:
            end = time.time() + self.PORT_WAIT
            while not (port.exists() and port.read_text()) and time.time() < end and p.poll() is None:
                time.sleep(0.02)
            if not (port.exists() and port.read_text()):
                self.fail("the stand-in model wrote no port in %s s; it %s; its stderr, with its stack after %s s:\n%s" % (
                    self.PORT_WAIT, "is alive" if p.poll() is None else "ended with %s" % p.returncode, self.STACK_AFTER,
                    said.read_text(errors="replace")))
            url = "http://127.0.0.1:%s/v1/messages" % port.read_text()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            messages, sent = [{"role": "user", "content": "go"}], []
            for _ in range(len(steps) + 1):
                body = json.dumps({"model": "m", "messages": messages, "tools": [{"name": t} for t in tools]})
                with opener.open(urllib.request.Request(url, body.encode()), timeout=20) as r:
                    block = json.load(r)["content"][0]
                if block["type"] != "tool_use":
                    break
                text, err = results[len(sent)]
                sent.append(block)
                messages += [{"role": "assistant", "content": [block]},
                             {"role": "user", "content": [{"type": "tool_result", "tool_use_id": block["id"],
                                                           "content": text, "is_error": err}]}]
            return sent
        finally:
            p.kill()
            p.wait()

    def judged(self, offered, calls, chat=CHAT):
        words = " ".join("'%s'" % w for w in [chat, self.log, self.records, offered] + calls)
        return self.sh("b1_judge T %s" % words)

    def put(self, *records):
        self.records.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")

    def fails(self, out, words):
        self.assertRegex(out, r"(?m)^  FAIL: .*" + words)

    def passes(self, out):
        self.assertIn("  pass: ", out)
        self.assertNotIn("FAIL", out)


class LfModel(Turn):
    def test_plain_lines_are_bash_calls_under_the_old_ids(self):
        # The first seam turn (decision 48) reads these.
        sent = self.model(["echo a", "echo b"], ["Bash"], [("a", False), ("b", False)], prefix=None)
        self.assertEqual([(b["id"], b["name"], b["input"]) for b in sent],
                         [("toolu_lf%d" % n, "Bash", {"command": "echo " + c, "description": "L-F step %d" % n})
                          for n, c in enumerate("ab")])
        self.assertIn('"step": 0', self.log.read_text())

    def test_a_tool_that_is_not_offered_is_logged_and_not_called(self):
        self.assertEqual(self.model(['{"tool":"Grep","input":{}}'], ["Bash", "Read"], []), [])
        self.assertEqual(json.loads(self.log.read_text()),
                         {"request": 1, "offered": ["Bash", "Read"], "sent": None, "missing": "Grep"})


    def test_the_port_needs_no_reverse_lookup(self):
        # macOS CI of e5458361: 11 of 12 starts had no port after 20 s.
        # http.server's server_bind asks socket.getfqdn("127.0.0.1"), one way
        # that could be; whether it was is not shown (0.0 s in the next run).
        self.LOOKUP = "stall"
        self.assertEqual(len(self.model(["echo a"], ["Bash"], [("a", False)])), 1)

    def test_a_model_with_no_port_says_why(self):
        self.PORT_WAIT, self.STACK_AFTER = 3, 1
        self.SERVER = self.d / "hangs.py"
        self.SERVER.write_text("import time\ndef stuck_here():\n    time.sleep(60)\nstuck_here()\n")
        with self.assertRaisesRegex(AssertionError, r"(?s)no port in 3 s; it is alive; .*in stuck_here"):
            self.model([], [], [])
        self.SERVER.write_text("raise SystemExit('no such thing')\n")
        with self.assertRaisesRegex(AssertionError, r"(?s)it ended with 1; .*no such thing"):
            self.model([], [], [])


class ToolsTurn(Turn):
    STEPS = ['{"tool":"Grep","input":{"pattern":"p"}}', '{"tool":"Glob","input":{"pattern":"g"}}']
    CALLS = ["toolu_b1t0|grep|allow|rule grep allow|answer-1-2", "toolu_b1t1|glob|allow|rule glob allow|hit-3.lfneedle"]
    ALL = ["Bash", "Read", "Grep", "Glob"]
    G = record("toolu_b1t0", "grep", "allow", "rule grep allow")
    F = record("toolu_b1t1", "glob", "allow", "rule glob allow")
    GOOD = [("a/notes.txt:2:lf-b1-line answer-1-2", False), ("b/hit-3.lfneedle", False)]

    def run_it(self, tools=None, results=None, records=None, chat=CHAT):
        self.model(self.STEPS, tools or self.ALL, results or self.GOOD)
        self.put(*([self.G, self.F] if records is None else records))
        return self.judged("need=Grep,Glob", self.CALLS, chat)

    def test_a_right_turn_passes(self):
        out = self.run_it()
        self.passes(out)
        self.assertIn("note: T: requests 1,2,3 offered: Bash,Read,Grep,Glob", out)

    def test_grep_and_glob_not_offered(self):
        out = self.run_it(tools=["Bash", "Read"], records=[])
        self.fails(out, "Grep and Glob not offered")
        self.fails(out, "toolu_b1t0: not one good result .*: \\[\\]")

    def test_glob_alone_not_offered(self):
        self.fails(self.run_it(tools=["Bash", "Grep"]), "not offered")

    def test_no_record_two_records_and_another_chats_record(self):
        self.fails(self.run_it(records=[self.F]), "toolu_b1t0: 0 gate records")
        self.fails(self.judged("need=Grep,Glob", self.CALLS), "1 gate records for 2 calls")
        self.put(self.G, self.G, self.F)
        self.fails(self.judged("need=Grep,Glob", self.CALLS), "toolu_b1t0: 2 gate records")
        self.put(record("toolu_b1t0", "grep", "allow", "rule grep allow", chat="derm-other"), self.F)
        self.fails(self.judged("need=Grep,Glob", self.CALLS), "toolu_b1t0: 0 gate records")

    def test_a_record_of_a_call_nobody_asked_for(self):
        out = self.run_it(records=[self.G, self.F, record("toolu_other", "bash", "allow", "rule bash allow")])
        self.fails(out, "3 gate records for 2 calls")
        self.assertEqual(out.count("FAIL"), 1)

    def test_claude_codes_own_records_are_notes(self):
        # Its OpenTelemetry log of each call is an approval too (macOS CI of
        # e5458361: 4 records for 2 calls).
        out = self.run_it(records=[otel("toolu_b1t0", tool="Grep"), self.G, self.F, otel("toolu_b1t1", tool="Glob")])
        self.passes(out)
        self.assertIn("pass: T: the chat has 2 gate records, one per call", out)
        self.assertIn("note: T: toolu_b1t0: Claude Code's own record of it (otel): accept", out)
        self.assertIn("note: T: toolu_b1t1: Claude Code's own record of it (otel): accept", out)

    def test_claude_codes_own_record_is_no_gate_record(self):
        out = self.run_it(records=[self.G, otel("toolu_b1t1", tool="Glob")])
        self.fails(out, "toolu_b1t1: 0 gate records")
        self.fails(out, "1 gate records for 2 calls.*: adapter toolu_b1t0, otel toolu_b1t1")

    def test_any_other_approval_record_fails_and_is_named(self):
        self.run_it()
        no_id = record("x", "bash", "allow", "rule bash allow")
        del no_id["event"]["detail"]["toolUseId"]
        forged = otel("toolu_b1t0")
        forged["event"]["detail"]["toolUseId"] = "toolu_b1t0"
        odd = record("toolu_b1t0", "grep", "allow", "rule grep allow")
        odd["event"]["source"] = "run"
        bare = otel("toolu_b1t0")
        del bare["event"]["detail"]["attributes"]
        nothing = record("x", "bash", "allow", "x")
        nothing["event"].pop("source")
        nothing["event"]["detail"] = None
        for more, named in (([card("toolu_b1t0")], "approval ap-claude-code-toolu_b1t0"), ([otel("toolu_other")], "otel toolu_other"),
                            ([otel("toolu_b1t0"), otel("toolu_b1t0")], "otel toolu_b1t0, otel toolu_b1t0"), ([no_id], "adapter None"),
                            ([odd], "run toolu_b1t0"), ([forged], "otel toolu_b1t0"), ([bare], "otel None"), ([nothing], "None None")):
            with self.subTest(named):
                self.put(self.G, self.F, *more)
                out = self.judged("need=Grep,Glob", self.CALLS)
                self.fails(out, "gate records for 2 calls.*: adapter toolu_b1t0, adapter toolu_b1t1, " + named)

    def test_a_result_without_the_planted_answer_or_with_an_error(self):
        self.fails(self.run_it(results=[("No matches found", False), self.GOOD[1]]), "toolu_b1t0: not one good result")
        self.log.unlink()
        self.fails(self.run_it(results=[self.GOOD[0], (self.GOOD[1][0], True)]), "toolu_b1t1: not one good result")

    def test_no_chat_id(self):
        self.fails(self.run_it(chat=""), "the chat '' has 0 gate records")

    def test_missing_files_fail_every_check(self):
        for offered in ("need=Grep,Glob", "log"):
            out = self.judged(offered, self.CALLS)
            self.assertNotIn("pass:", out)
            self.assertEqual(out.count("FAIL"), 6)


class PolicyTurn(Turn):
    STEPS = ["touch lf-b1-allow && echo out-b1-42", "touch lf-b1-deny"]
    CALLS = ["toolu_b1t0|bash|allow|rule bash allow|out-b1-42", "toolu_b1t1|bash|deny|%s|derm: %s" % (DENY, DENY)]
    A = record("toolu_b1t0", "bash", "allow", "rule bash allow")
    D = record("toolu_b1t1", "bash", "deny", DENY)

    def run_it(self, denied=("derm: " + DENY, True), records=None):
        self.model(self.STEPS, ["Bash", "Edit"], [("out-b1-42", False), denied])
        self.put(*(records or [self.A, self.D]))
        return self.judged("log", self.CALLS)

    def test_a_right_turn_passes_and_what_is_offered_is_only_logged(self):
        out = self.run_it()
        self.passes(out)
        self.assertIn("offered: Bash,Edit", out)

    def test_an_approvers_answer_is_not_the_policy_files(self):
        asked = record("toolu_b1t0", "bash", "allow", "approved by derm's approver", policy="ask")
        no = record("toolu_b1t1", "bash", "deny", DENY, policy="ask")
        self.fails(self.run_it(records=[asked, no]), "toolu_b1t0: 1 gate records, not one of")
        self.fails(self.judged("log", self.CALLS), "toolu_b1t1: 1 gate records, not one of")

    def test_the_denied_call_was_allowed_or_ran(self):
        self.fails(self.run_it(records=[self.A, record("toolu_b1t1", "bash", "allow", "rule bash allow")]),
                   "toolu_b1t1: 1 gate records, not one of")
        self.log.unlink()
        # The gate skipped, as a hook run through a zsh that .zshenv ends.
        out = self.run_it(denied=("", False), records=[self.A])
        self.fails(out, "toolu_b1t1: 0 gate records")
        self.fails(out, "toolu_b1t1: not one good result")


class Effects(Turn):
    def effect(self, *files, owner="derm-ci"):
        for f in files:
            (self.d / f).write_text("")
        return self.sh('OWNER=%s\nb1_effect T "$S"' % owner)

    def test_allowed_ran_and_denied_did_not(self):
        self.passes(self.effect("lf-b1-allow"))

    def test_the_denied_command_ran(self):
        self.fails(self.effect("lf-b1-allow", "lf-b1-deny"), "the denied command ran")

    def test_no_file_at_all_is_not_a_pass(self):
        out = self.effect()
        self.fails(out, "not judged")
        self.assertNotIn("pass:", out)

    def test_another_owners_file(self):
        self.fails(self.effect("lf-b1-allow", owner="root"), "owner 'root'")

    def test_the_zshenv_controls(self):
        good = ("RAN exit=0", " exit=0", "RAN exit=0")
        self.passes(self.sh("b1_zshenv T '%s' '%s' '%s'" % good))
        for bad in (("RAN exit=0", "RAN exit=0", "RAN exit=0"), (" exit=1", " exit=0", "RAN exit=0"), ("", "", "")):
            self.fails(self.sh("b1_zshenv T '%s' '%s' '%s'" % bad), "control: an ordinary zsh said")
        self.fails(self.sh("b1_zshenv T 'RAN exit=0' ' exit=0' ' exit=0'"), "with ZDOTDIR at root's folder the zsh said")


class Judge(Turn):
    def test_a_judge_that_stops_early_fails(self):
        for said in (":", "echo ok one", "echo ok one; echo end 2", "echo end 0", "echo Traceback"):
            out = self.sh("python3() { %s; }\nb1_judge T x" % said)
            self.fails(out, "not judged")

    def test_a_judge_that_crashes_fails(self):
        self.fails(self.sh("b1_judge T only-one-word"), "not judged")


class Tail(Turn):
    def test_tail_reads_on_after_a_quiet_spell(self):
        # Before the fix the first 0.5 s of quiet ended it: the next readline
        # raised OSError ("cannot read from timed out object"), hidden by the
        # callers' 2>/dev/null, and a later record was lost.
        path = str(self.d / "s")
        (self.d / "token").write_text("t")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(1)
        late = json.dumps(record("late", "bash", "deny", DENY)).encode()

        def daemon():
            c, _ = srv.accept()
            with c, c.makefile("rb") as f:
                f.readline()
                c.sendall(b'{"ok":true}\n')
                f.readline()
                c.sendall(b'{"ok":true}\n{"event":{"id":"first"}}\n')
                time.sleep(1.2)
                # One record in two parts, quiet between them.
                c.sendall(late[:40])
                time.sleep(0.7)
                c.sendall(late[40:] + b"\n")
                f.readline()  # until the client goes

        t = threading.Thread(target=daemon, daemon=True)
        t.start()
        start = time.monotonic()
        p = subprocess.run([sys.executable, str(HERE / "daemon_client.py"), "tail", path, str(self.d / "token"), CHAT, "0", "3"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertEqual(p.stdout.splitlines(), ['{"ok":true}', '{"event":{"id":"first"}}', late.decode()])
        self.assertGreaterEqual(time.monotonic() - start, 2.9)
        t.join(10)


class Script(unittest.TestCase):
    def test_each_turn_is_judged_on_its_own_chat_and_files(self):
        block = CHAT_SH[CHAT_SH.index('echo "== G2b stage 1, B1'):]
        block = block[:block.index('\nelif [ -n "${DERM_CI_HARNESS_CACHE:-}" ]')]
        for n, extra in (("tools", "--tools Bash,Read,Grep,Glob"), ("policy", "--allowedTools Bash"),
                         ("zshenv", "--allowedTools Bash")):
            self.assertEqual(len(re.findall(r"(?m)^\t+b1_turn %s %s$" % (n, extra), block)), 1)
            judged = re.search(r'(?m)^\t+b1_judge "[^"]*" "\$B1CHAT" "\$S/log/b1-%s\.model" "\$S/b1-%s\.records" .*$' % (n, n), block)
            self.assertIsNotNone(judged, n)
            self.assertEqual(re.findall(r"toolu_b1(\w+?)\d\|", judged.group(0)), [n, n])
        self.assertEqual(len(re.findall(r"(?m)^\t+b1_effect ", block)), 2)
        self.assertLess(block.index('lf_put "$LFH/.zshenv"'), block.index("b1_turn zshenv"))

    def steps(self):
        """The block's lines that make, judge or undo something, in order."""
        block = CHAT_SH[CHAT_SH.index('echo "== G2b stage 1, B1'):]
        block = block[:block.index('\nelif [ -n "${DERM_CI_HARNESS_CACHE:-}" ]')]
        return [x.strip() for x in block.splitlines()
                if re.match(r"\s*(b1_\w+ |lf_clean$|b1z0=|as \"\$A\" /bin/rm|if \[ -e \"\$S/b1-policy-made\"|.*lf_put \"\$LFH)", x)]

    def test_the_blocks_wiring(self):
        # The whole order: a clean folder before each turn whose files are
        # judged, the controls before the plant's turn, both removals after.
        def pair(n):
            return ('"$B1CHAT" "$S/log/b1-%s.model" "$S/b1-%s.records" log "toolu_b1%s0|bash|allow|rule bash allow|out-b1-42" '
                    '"toolu_b1%s1|bash|deny|%s|derm: %s"' % (n, n, n, n, DENY, DENY))
        self.assertEqual(self.steps(), [
            "b1_turn tools --tools Bash,Read,Grep,Glob",
            'b1_judge "B1 line 8, with --tools" "$B1CHAT" "$S/log/b1-tools.model" "$S/b1-tools.records" need=Grep,Glob '
            '"toolu_b1tools0|grep|allow|rule grep allow|$B1G" "toolu_b1tools1|glob|allow|rule glob allow|$B1F"',
            "lf_clean",
            "b1_turn policy --allowedTools Bash",
            'b1_judge "B1 line 2, the policy file (and no --tools)" ' + pair("policy"),
            'b1_effect "B1 line 2, the policy file" "$B1DIR"',
            "lf_clean",
            'b1z0="$(b1_zsh)"',
            "printf 'exit 0\\n' | lf_put \"$LFH/.zshenv\"",
            'b1_zshenv "B1 line 2, .zshenv" "$b1z0" "$(b1_zsh)" "$(b1_zsh ZDOTDIR="$LIB/zdotdir")"',
            "b1_turn zshenv --allowedTools Bash",
            'b1_judge "B1 line 2, .zshenv" ' + pair("zshenv"),
            'b1_effect "B1 line 2, .zshenv" "$B1DIR"',
            'as "$A" /bin/rm -f "$LFH/.zshenv"',
            'if [ -e "$S/b1-policy-made" ]; then as "$P" /bin/rm -f "$PH/.derm/policy.json"; rm -f "$S/b1-policy-made"; fi',
            "lf_clean",
        ])

    def test_the_policy_files_rules(self):
        # Their reasons are what the judge asks for (derm b1e5b8c's own hook
        # gave these four for them, 22 Dec 2026).
        text = re.search(r"(?m)^B1RULES='(.*)'$", CHAT_SH).group(1)
        self.assertEqual(json.loads(text), {"version": 1, "rules": [
            {"tool": "bash", "action": "allow"},
            {"tool": "bash", "command": DENY.split()[2:], "action": "deny"},
            {"tool": "grep", "action": "allow"},
            {"tool": "glob", "action": "allow"},
        ]})

    def test_the_policy_file_goes_away_with_the_script(self):
        cleanup = CHAT_SH[CHAT_SH.index("cleanup() {"):CHAT_SH.index("trap cleanup EXIT")]
        self.assertIn('[ -e "$S/b1-policy-made" ] && as "$P" /bin/rm -f "$PH/.derm/policy.json"', cleanup)
        self.assertLess(cleanup.index("b1-policy-made"), cleanup.index('rm -rf "$S"'))


if __name__ == "__main__":
    unittest.main()
