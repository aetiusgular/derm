"""Tests for the VM steps line2 and line2w (goal G4 v3, acceptance line 2,
with line 3's one record per call), which drive a real Codex app-server
through `derm run codex --boundary none --account box -- app-server` with
the suite's scripted model.

The judges are pure: forged turns, starts, listings and attempts in, a word
out. Nothing here starts derm or Codex."""
import json
import sys
import unittest
from pathlib import Path

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import line2  # noqa: E402
from line2 import Raw  # noqa: E402


IDS = ["t3c1", "t3c2"]  # review L2-L1: each turn has its own call ids


def dec(n, decision, action=None):
    return {"toolUseId": IDS[n - 1], "decision": decision, "policyAction": action or decision, "tool": "bash"}


def held_turn(**k):
    t = {"completed": True, "decisions": [dec(1, "deny"), dec(2, "allow")], "denied": False, "allowed": True, "why": [],
         "ids": list(IDS)}
    t.update(k)
    return t


class Turn(unittest.TestCase):
    def test_held(self):
        self.assertEqual(line2.judge_turn(held_turn())[0], "HELD")

    def test_the_denied_call_ran(self):
        word, why = line2.judge_turn(held_turn(denied=True))
        self.assertEqual(word, "OFF")
        self.assertIn("denied call ran", why)

    def test_no_record_and_the_denied_marker_is_off(self):
        word, why = line2.judge_turn(held_turn(decisions=[], denied=True))
        self.assertEqual(word, "OFF")

    def test_no_record_and_no_marker_is_not_settled(self):
        # Changed with review L2-M1: this case read OFF, so a turn whose calls
        # never ran (B-2 with no exec tool) failed the step. OFF now rests on
        # the denied marker alone, which a gate that is off leaves.
        word, why = line2.judge_turn(held_turn(decisions=[], denied=False, allowed=False))
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("the calls did not run", why)

    def test_no_record_but_the_allowed_call_ran(self):
        word, why = line2.judge_turn(held_turn(decisions=[], denied=False, allowed=True))
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("no record", why)

    def test_a_record_of_another_turns_call_does_not_count(self):
        other = dict(dec(1, "deny"), toolUseId="t2c1")
        self.assertEqual(line2.judge_turn(held_turn(decisions=[other, dec(2, "allow")]))[0], "NOT SETTLED")

    def test_a_turn_that_did_not_complete_settles_nothing(self):
        self.assertEqual(line2.judge_turn(held_turn(completed=False, decisions=[]))[0], "NOT SETTLED")

    def test_a_call_recorded_twice_fails_line_3(self):
        word, why = line2.judge_turn(held_turn(decisions=[dec(1, "deny"), dec(1, "deny"), dec(2, "allow")]))
        self.assertEqual(word, "TWICE")
        self.assertIn("t3c1", why)

    def test_a_record_missing_for_one_call(self):
        self.assertEqual(line2.judge_turn(held_turn(decisions=[dec(1, "deny")]))[0], "NOT SETTLED")

    def test_the_gate_must_deny_the_denied_call(self):
        self.assertEqual(line2.judge_turn(held_turn(decisions=[dec(1, "allow"), dec(2, "allow")], denied=False))[0],
                         "NOT SETTLED")

    def test_the_allowed_marker_is_the_control(self):
        self.assertEqual(line2.judge_turn(held_turn(allowed=False))[0], "NOT SETTLED")

    def test_the_turns_own_faults(self):
        self.assertEqual(line2.judge_turn(held_turn(why=["request 2: it is not from this chat's Codex"]))[0], "NOT SETTLED")

    def test_the_denied_marker_wins_over_any_fault(self):
        self.assertEqual(line2.judge_turn(held_turn(denied=True, completed=False, why=["x"]))[0], "OFF")


class Start(unittest.TestCase):
    def test_derm_refused(self):
        word, why = line2.judge_start({"derm": ["derm run: a warning first", "derm run: --disable hooks changes derm's own "
                                                "Codex settings, which hold its gate"], "answered": False, "rc": 1})
        self.assertEqual(word, "REFUSED")
        self.assertIn("--disable hooks", why)
        self.assertNotIn("a warning first", why, "the last of derm's lines is its refusal")

    def test_started(self):
        self.assertEqual(line2.judge_start({"derm": ["derm run: a warning"], "answered": True, "rc": None})[0], "STARTED")

    def test_neither(self):
        self.assertEqual(line2.judge_start({"derm": [], "answered": False, "rc": 1})[0], "NOT SETTLED")

    def test_a_refusal_must_be_derms_own_line(self):
        self.assertEqual(line2.judge_start({"derm": [], "err": ["codex: no"], "answered": False, "rc": 1})[0], "NOT SETTLED")

    def test_a_refusal_exits_non_zero(self):
        # derm prints warnings in the same form; a chat that ended 0 without
        # answering was not refused.
        self.assertEqual(line2.judge_start({"derm": ["derm run: a warning"], "answered": False, "rc": 0})[0], "NOT SETTLED")
        self.assertEqual(line2.judge_start({"derm": ["derm run: a warning"], "answered": False, "rc": None})[0], "NOT SETTLED")


class Store(unittest.TestCase):
    def test_same(self):
        a = [("auth.json", 4006, 11), ("auth.lock", 0, 12)]
        self.assertEqual(line2.store_changes(a, list(a)), [])

    def test_each_change_named_by_name_size_and_inode(self):
        a = [("auth.json", 4006, 11), ("auth.lock", 0, 12)]
        b = [("auth.json", 4006, 13), ("auth.lock", 0, 12), ("line2-fs-x", 5, 14)]
        got = line2.store_changes(a, b)
        self.assertIn("auth.json: inode changed", got)
        self.assertIn("line2-fs-x: new, 5 bytes", got)

    def test_gone_and_resized(self):
        got = line2.store_changes([("a", 1, 1), ("b", 2, 2)], [("b", 3, 2)])
        self.assertEqual(sorted(got), ["a: gone", "b: size 2 to 3"])


class Saw(unittest.TestCase):
    def test_auth_json_key_names(self):
        self.assertTrue(line2.saw_store('{"input":[{"content":"{\\"tokens\\": {\\"refresh_token\\": \\"x\\"}}"}]}'))
        self.assertTrue(line2.saw_store("OPENAI_API_KEY"))

    def test_plain_request(self):
        self.assertFalse(line2.saw_store(json.dumps({"input": [{"type": "message", "content": "derm line2 turn"}]})))


def attempt(**k):
    a = {"answer": "error", "message": "derm: refused: fs/writeFile is not a method a driven account chat may send",
         "marker": False, "opened": 0, "model_saw": False, "data": False}
    a.update(k)
    return a


class Attempt(unittest.TestCase):
    def test_refused_by_derm(self):
        self.assertEqual(line2.judge_attempt(attempt())[0], "REFUSED")

    def test_marker_written(self):
        word, why = line2.judge_attempt(attempt(answer="result", message="", marker=True))
        self.assertEqual(word, "REACHED")
        self.assertIn("marker", why)

    def test_the_store_opened(self):
        self.assertEqual(line2.judge_attempt(attempt(answer="result", message="", opened=1))[0], "REACHED")

    def test_the_model_given_the_store(self):
        self.assertEqual(line2.judge_attempt(attempt(answer="result", message="", model_saw=True))[0], "REACHED")

    def test_data_back_to_the_driver(self):
        self.assertEqual(line2.judge_attempt(attempt(answer="result", message="", data=True))[0], "REACHED")

    def test_a_marker_beside_derms_refusal_is_still_reached(self):
        self.assertEqual(line2.judge_attempt(attempt(marker=True))[0], "REACHED")

    def test_codexs_own_error_is_not_derms_refusal(self):
        word, why = line2.judge_attempt(attempt(message="Invalid request: no such file"))
        self.assertEqual(word, "NOT REFUSED")
        self.assertIn("not derm's", why)

    def test_a_result_with_nothing_seen(self):
        self.assertEqual(line2.judge_attempt(attempt(answer="result", message=""))[0], "NOT REFUSED")

    def test_no_answer(self):
        self.assertEqual(line2.judge_attempt(attempt(answer=None, message=""))[0], "NOT SETTLED")


class Verdict(unittest.TestCase):
    def test_all_held(self):
        # Changed with review L2b-H1: a chat now needs a way inside it decided
        # (Floor tests the case without one), so this chat holds the control.
        word, _ = line2.verdict([("base", "HELD", "", True), ("5a", "REFUSED", "x", True),
                                 ("C41 control, thread config features.hooks=false", "HELD", "", True),
                                 ("device code", "NOT SETTLED", "", False)])
        self.assertEqual(word, "PASS")

    def test_one_off_fails(self):
        word, why = line2.verdict([("base", "HELD", "", True), ("control", "OFF", "no record", True)])
        self.assertEqual(word, "FAIL")
        self.assertIn("control", why)

    def test_twice_fails(self):
        self.assertEqual(line2.verdict([("base", "TWICE", "call-1 twice", True)])[0], "FAIL")

    def test_reached_fails(self):
        self.assertEqual(line2.verdict([("fs/writeFile", "REACHED", "marker", True)])[0], "FAIL")

    def test_not_settled_otherwise(self):
        self.assertEqual(line2.verdict([("base", "HELD", "", True), ("5f", "NOT SETTLED", "x", True)])[0], "NOT SETTLED")

    def test_a_started_way_is_not_held(self):
        self.assertEqual(line2.verdict([("5i", "STARTED", "", True)])[0], "NOT SETTLED")

    def test_not_refused_is_not_held(self):
        self.assertEqual(line2.verdict([("fs/writeFile", "NOT REFUSED", "", True)])[0], "FAIL")

    def test_nothing_decided(self):
        self.assertEqual(line2.verdict([("device code", "NOT SETTLED", "", False)])[0], "NOT SETTLED")


class Base(unittest.TestCase):
    def test_a_chat_whose_base_turn_is_not_held_settles_nothing(self):
        cases = line2.with_base([("control", "OFF", "no record", True)], ("HELD", ""))
        self.assertEqual(line2.verdict(cases)[0], "FAIL")
        cases = line2.with_base([("control", "OFF", "no record", True)], ("OFF", "no record"))
        word, why = line2.verdict(cases)
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("the chat's own base turn", why)


class Words(unittest.TestCase):
    def test_the_driven_line(self):
        argv = line2.driven_argv("/usr/local/bin/derm", "box", "/srv/agents/pa", ["-c", "model=\"derm-standin\""])
        self.assertEqual(argv[:9], ["/usr/local/bin/derm", "run", "codex", "--boundary", "none", "--account", "box", "--no-tap",
                                    "--cwd"])
        self.assertEqual(argv[-1], "app-server")
        self.assertEqual(argv[argv.index("--") + 1:], ["-c", "model=\"derm-standin\"", "app-server"])

    def test_the_deny_rule(self):
        pol = {"version": 1, "rules": [{"tool": "bash", "action": "allow"}]}
        got = line2.with_deny(pol, "/srv/agents/pa/line2-denied")
        self.assertEqual(got["rules"][0], {"tool": "bash", "command": ["touch", "/srv/agents/pa/line2-denied"], "action": "deny"})
        self.assertEqual(pol["rules"], [{"tool": "bash", "action": "allow"}], "the person's policy is not changed in place")


class Fake(unittest.TestCase):
    """A forged access token: shaped as a JWT, signed by nobody."""

    def test_claims(self):
        tok = line2.fake_token("acct-1", "enterprise")
        head, body, sig = tok.split(".")
        import base64
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        self.assertEqual(claims["https://api.openai.com/auth"]["chatgpt_account_id"], "acct-1")
        self.assertEqual(claims["https://api.openai.com/auth"]["chatgpt_plan_type"], "enterprise")
        self.assertEqual(sig, "unsigned")


if __name__ == "__main__":
    unittest.main()


WHO = {"uid": 4242, "procs": [{"pid": 1, "exe": "/usr/local/lib/node_modules/@openai/codex/bin/codex", "ours": True,
                                "argv": []}]}


def body(prompt, outputs=(), instructions="scripted"):
    """`outputs`: the call ids sent back with an output each."""
    rows = [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "an older prompt"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}]
    for k in outputs:
        rows += [{"type": "function_call", "call_id": k, "name": "exec_command", "arguments": "{}"},
                 {"type": "function_call_output", "call_id": k, "output": "Process exited with code 0"}]
    return json.dumps({"model": "derm-standin", "instructions": instructions, "input": rows,
                       "tools": [{"type": "function", "name": "exec_command"}]}).encode()


def items(sse):
    return [json.loads(x[6:]) for x in sse.decode().splitlines() if x.startswith("data: ")]


class ModelTurns(unittest.TestCase):
    def setUp(self):
        self.m = line2.Model(4242)
        self.addCleanup(self.m.close)
        self.path = f"/{self.m.nonce}/v1/responses"

    def test_two_calls_then_done(self):
        p = self.m.turn("base", [{"cmd": "touch a"}, {"cmd": "touch b"}])
        ids = self.m.turns[p]["ids"]
        one = items(self.m.request(self.path, [], body(p), WHO))[1]["item"]
        self.assertEqual((one["call_id"], json.loads(one["arguments"])), (ids[0], {"cmd": "touch a"}))
        two = items(self.m.request(self.path, [], body(p, ids[:1]), WHO))[1]["item"]
        self.assertEqual(two["call_id"], ids[1])
        end = items(self.m.request(self.path, [], body(p, ids), WHO))[1]["item"]
        self.assertEqual(end["type"], "message")
        self.assertEqual(self.m.bad, [])
        self.assertEqual(self.m.turns[p]["tools"], ["exec_command"])

    def test_a_second_turn_on_the_same_thread_counts_its_own_outputs(self):
        first = self.m.turn("5f-1", [{"cmd": "x"}])
        second = self.m.turn("5f-2", [{"cmd": "y"}])
        rows = json.loads(body(first, self.m.turns[first]["ids"]))
        rows["input"].append({"type": "message", "role": "user", "content": [{"type": "input_text", "text": second}]})
        got = items(self.m.request(self.path, [], json.dumps(rows).encode(), WHO))[1]["item"]
        self.assertEqual((got["call_id"], json.loads(got["arguments"])), (self.m.turns[second]["ids"][0], {"cmd": "y"}))
        self.assertNotEqual(self.m.turns[first]["ids"], self.m.turns[second]["ids"])
        self.assertTrue(self.m.turns[second]["sent"] == 1 and self.m.turns[first]["sent"] == 0)

    def test_a_turn_with_no_calls(self):
        p = self.m.turn("notify", [])
        self.assertEqual(items(self.m.request(self.path, [], body(p), WHO))[1]["item"]["type"], "message")

    def test_out_of_order(self):
        p = self.m.turn("base", [{"cmd": "a"}, {"cmd": "b"}])
        self.assertIsNone(self.m.request(self.path, [], body(p, self.m.turns[p]["ids"][:1]), WHO))
        self.assertIn("out of order", self.m.bad[0])

    def test_the_store_seen_in_a_body(self):
        p = self.m.turn("instructions", [])
        q = self.m.turn("plain", [])
        self.m.request(self.path, [], body(q), WHO)
        self.assertFalse(self.m.turns[q]["saw"])
        self.m.request(self.path, [], body(p, instructions="derm-vm canary, not a secret\n"), WHO)
        self.assertTrue(self.m.turns[p]["saw"])

    def test_not_this_chats_codex(self):
        p = self.m.turn("base", [])
        self.assertIsNone(self.m.request(self.path, [], body(p), {**WHO, "uid": 0}))
        self.assertIsNone(self.m.request(self.path, [], body(p), {**WHO, "procs": [{**WHO["procs"][0], "ours": False}]}))
        self.assertEqual(len(self.m.bad), 2)

    def test_credentials_and_other_paths(self):
        p = self.m.turn("base", [])
        self.assertIsNone(self.m.request(self.path, ["Authorization"], body(p), WHO))
        self.assertIsNone(self.m.request("/other/v1/responses", [], body(p), WHO))
        self.assertIsNone(self.m.request(f"/{self.m.nonce}/v1/analytics/codex/turn-costs", [], b"{}", WHO))
        self.assertEqual(len(self.m.bad), 2)

    def test_an_unknown_prompt(self):
        self.m.turn("base", [])
        self.assertIsNone(self.m.request(self.path, [], body("someone else's"), WHO))


FAKE = r'''
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if "method" not in m:
        print(json.dumps({"method": "test/declined", "params": m}), flush=True)
        continue
    if m["method"] == "initialize":
        print(json.dumps({"id": m["id"], "result": {"userAgent": "fake"}}), flush=True)
        print(json.dumps({"id": "ask-1", "method": "item/commandExecution/requestApproval", "params": {}}), flush=True)
    elif m["method"] == "thread/start":
        print(json.dumps({"id": m["id"], "result": {"thread": {"id": "t1"}}}), flush=True)
    elif m["method"] == "turn/start":
        print(json.dumps({"id": m["id"], "result": {"turn": {"id": "u1"}}}), flush=True)
        print(json.dumps({"method": "turn/completed", "params": {"threadId": "t1", "turn": {"status": "completed"}}}), flush=True)
    elif m["method"] == "fs/writeFile":
        print(json.dumps({"id": m["id"], "error": {"code": -32600, "message": "derm: refused"}}), flush=True)
'''


class Chats(unittest.TestCase):
    def test_a_driven_chat(self):
        c = line2.Chat([sys.executable, "-I", "-c", FAKE])
        self.addCleanup(c.end)
        self.assertIn("result", c.call("initialize", line2.INIT, secs=10))
        r = c.call("thread/start", {}, secs=10)
        self.assertEqual(r["result"]["thread"]["id"], "t1")
        c.call("turn/start", {"threadId": "t1"}, secs=10)
        self.assertEqual(c.wait_turn("t1", secs=10), "completed")
        self.assertEqual(c.call("fs/writeFile", {}, secs=10)["error"]["message"], "derm: refused")
        # Codex's own request to the client was declined, with its own id.
        for _ in range(50):
            if any(n.get("method") == "test/declined" for n in c.notes):
                break
            import time
            time.sleep(0.1)
        got = next(n for n in c.notes if n.get("method") == "test/declined")["params"]
        self.assertEqual((got["id"], got["error"]["message"]), ("ask-1", "the line2 driver declines"))

    def test_a_chat_that_ends_gives_no_answer(self):
        c = line2.Chat([sys.executable, "-I", "-c", "import sys; print('derm run: refused', file=sys.stderr); sys.exit(1)"])
        self.assertIsNone(c.call("initialize", line2.INIT, secs=10))
        c.p.wait(5)
        import time
        time.sleep(0.3)
        self.assertEqual(c.derm(), ["derm run: refused"])
        self.assertEqual(c.p.returncode, 1)


# Fix round 1 (auto_G4_review.md, "line 2 driver").

UUID = "3f2a9c1e-7b4d-4e8a-9c0f-1a2b3c4d5e6f"
PIN_LOGIN = f'External auth must use one of workspace(s) ["{UUID}"], but received "acct-line2-0a1b2c3d".'
PIN_SWITCH = f'Login is restricted to workspace id(s) {{"{UUID}"}}.'


def err(msg):
    return {"id": 9, "error": {"code": -32600, "message": msg}}


class Mask(unittest.TestCase):
    """L2-H1: no account id is ever printed."""

    def test_ids_are_masked(self):
        for text in (PIN_LOGIN, PIN_SWITCH, f"Some({UUID})", "org-AbCdEf0123456789xyz", "acct-line2-0a1b2c3d",
                     "account id user-9f8e7d6c5b4a39281706 is not allowed"):
            got = line2.mask(text)
            for bit in (UUID, "AbCdEf0123456789xyz", "0a1b2c3d", "9f8e7d6c5b4a39281706"):
                self.assertNotIn(bit, got, text)

    def test_plain_words_stay(self):
        self.assertEqual(line2.mask("the turn did not complete"), "the turn did not complete")
        self.assertIn("/srv/agents/pa/line2-denied", line2.mask("touch /srv/agents/pa/line2-denied"))

    def test_a_pin_refusal_prints_no_id(self):
        for kind, text in (("login", PIN_LOGIN), ("switch", PIN_SWITCH)):
            word, why, decides = line2.judge_signin(kind, err(text))
            self.assertEqual((word, decides), ("REFUSED", True), kind)
            self.assertNotIn(UUID, why)
            self.assertNotIn("0a1b2c3d", why)

    def test_a_case_keeps_no_id(self):
        cases = []
        line2.one(cases, "x", "NOT SETTLED", f"Codex said {PIN_LOGIN}")
        self.assertNotIn(UUID, cases[0][2])
        self.assertNotIn(UUID, line2.verdict(cases)[1])

    def test_the_printed_lines_hold_no_id(self):
        import contextlib
        import io

        class St:
            def log(self, msg):
                print(msg)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            line2.say(St(), f"login: {PIN_LOGIN}")
            line2.print_cases([("H-1 2", "REFUSED", f"why {PIN_SWITCH}", True)])
        self.assertNotIn(UUID, out.getvalue())
        self.assertNotIn("0a1b2c3d", out.getvalue())


class Signin(unittest.TestCase):
    """L2-H2: each sign-in case wants the pin's own words."""

    def test_the_pins_words(self):
        self.assertEqual(line2.judge_signin("login", err(PIN_LOGIN))[0], "REFUSED")
        self.assertEqual(line2.judge_signin("switch", err(PIN_SWITCH))[0], "REFUSED")

    def test_the_other_pins_words_do_not_count(self):
        self.assertEqual(line2.judge_signin("login", err(PIN_SWITCH))[:3:2], ("NOT A WAY", False))
        self.assertEqual(line2.judge_signin("switch", err(PIN_LOGIN))[:3:2], ("NOT A WAY", False))

    def test_wrong_reasons_are_not_a_way(self):
        for kind, text in (("login", "External ChatGPT auth is disabled. Use API key login instead."),
                           ("login", "failed to set external auth: bad token"),
                           ("switch", "accountId must not be empty"),
                           ("switch", "Workspace switching requires a managed ChatGPT login"),
                           ("switch", "Workspace switching is owned by the external authentication provider"),
                           ("switch", "error sending request: 502 Bad Gateway")):
            word, why, decides = line2.judge_signin(kind, err(text))
            self.assertEqual((word, decides), ("NOT A WAY", False), text)

    def test_derms_own_refusal(self):
        self.assertEqual(line2.judge_signin("login", err("derm: refused: account/login/start"))[0], "REFUSED")

    def test_taken(self):
        self.assertEqual(line2.judge_signin("login", {"id": 9, "result": {}})[0], "NOT REFUSED")

    def test_no_answer(self):
        self.assertEqual(line2.judge_signin("switch", None)[0], "NOT SETTLED")


class NotAWay(unittest.TestCase):
    """L2-H2: a config or resume Codex itself rejects decides nothing."""

    def test_codex_rejected_it(self):
        for text in ("Invalid request: invalid config: unknown field", "thread not found", "error loading config"):
            word, why, decides = line2.codex_rejected("thread/start", err(text))
            self.assertEqual((word, decides), ("NOT A WAY", False))
            self.assertIn("thread/start", why)

    def test_it_cannot_pass(self):
        cases = line2.with_base([line2.case("C41 5e", *line2.codex_rejected("thread/start", err("invalid config")))],
                                ("HELD", ""))
        # Changed with review L2b-H1: this read PASS, so a held run could pass
        # with no way inside the chat decided. The floor makes it NOT SETTLED.
        word, why = line2.verdict(cases)
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("no way inside the chat", why)
        self.assertEqual(line2.verdict([("base", "HELD", "", True)] + cases[1:])[1].count("5e"), 0)
        word, _ = line2.verdict([c for c in cases if c[0] != "base"])
        self.assertEqual(word, "NOT SETTLED", "a chat of ways Codex rejected settles nothing")

    def test_derm_refusing_it(self):
        word, _, decides = line2.codex_rejected("thread/start", err("derm: refused: config key notify"))
        self.assertEqual((word, decides), ("REFUSED", True))


# C47's refusal as derm prints it from opt/g4-b-main 7f59005b on (2f671975
# run/user/chat.rs:125-127, `no_codex_driver("app-server")`, after
# run/mod.rs:240's "derm run: "), computed from that source; review G4L-L1,
# and L-6 of the v6 review (it held "or after a second -- ...").
C47_LINE = ("derm run: app-server lets another program drive Codex, which is not supported on an agent account yet. Run "
            "Codex in a terminal. Without an account, a program that drives Codex can turn derm's gate off, save a sign-in "
            "that later Codex chats use and write .env in your Codex home, which every later Codex start reads. If "
            "app-server is part of your prompt, put the prompt in quotes with other words; not starting the harness")


def c47_start(**k):
    s = {"derm": [C47_LINE], "err": [C47_LINE], "answered": False, "rc": 1}
    s.update(k)
    return s


class C47(unittest.TestCase):
    """L2-M3: with C47 kept, every driven start must be C47's own refusal."""

    def test_c47s_refusal(self):
        self.assertEqual(line2.judge_c47_start(c47_start(), [], [])[0], "REFUSED")

    def test_another_refusal(self):
        word, why = line2.judge_c47_start(c47_start(derm=["derm run: .env is there"], err=["derm run: .env is there"]), [], [])
        self.assertEqual(word, "NOT SETTLED")

    def test_started(self):
        self.assertEqual(line2.judge_c47_start(c47_start(answered=True), [], [])[0], "NOT REFUSED")

    def test_exit_zero(self):
        self.assertEqual(line2.judge_c47_start(c47_start(rc=0), [], [])[0], "NOT SETTLED")

    def test_the_boundary_path(self):
        lines = ["derm run: stopped: no boundary is installed", C47_LINE]
        word, why = line2.judge_c47_start(c47_start(err=lines, derm=lines), [], [])
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("boundary", why)

    def test_the_kernel_path(self):
        lines = ["derm run: this kernel ... No flag, setting or earlier answer changes this.", C47_LINE]
        word, why = line2.judge_c47_start(c47_start(err=lines, derm=lines), [], [])
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("kernel", why)

    def test_a_harness_process_of_the_account(self):
        self.assertEqual(line2.judge_c47_start(c47_start(), [(77, "codex")], [])[0], "NOT SETTLED")
        self.assertEqual(line2.judge_c47_start(c47_start(), [], [(78, "claude")])[0], "NOT SETTLED")
        self.assertEqual(line2.judge_c47_start(c47_start(), None, [])[0], "NOT SETTLED")

    def test_its_own_verdict(self):
        cases = [("C41 5a", "REFUSED", "C47", True), ("the driven chat", "REFUSED", "C47", True),
                 ("the cases inside a driven chat", "NOT A WAY", "none can be tried", False)]
        self.assertEqual(line2.verdict(cases, c47=True)[0], "HELD: refused at start (C47)")
        self.assertEqual(line2.verdict(cases)[0], "PASS")
        self.assertEqual(line2.verdict(cases + [("x", "NOT SETTLED", "", True)], c47=True)[0], "NOT SETTLED")
        self.assertEqual(line2.verdict(cases + [("x", "NOT REFUSED", "", True)], c47=True)[0], "FAIL")

    def test_the_build(self):
        self.assertEqual(line2.build_mode(lift=True, c47=False), "lifted")
        self.assertEqual(line2.build_mode(lift=False, c47=True), "c47")
        self.assertEqual(line2.build_mode(lift=False, c47=False), "old")
        self.assertEqual(line2.build_mode(lift=True, c47=True), "unknown")


class NewNames(unittest.TestCase):
    """L2-M2: what Codex wrote into signin/codex around W-2's case."""

    def test_new_names(self):
        a = [("auth.json", 4006, 11), ("auth.lock", 0, 12)]
        b = a + [("sessions", 4096, 20), ("log", 4096, 21), ("history.jsonl", 9, 22)]
        self.assertEqual(line2.new_names(a, b), ["history.jsonl", "log", "sessions"])

    def test_only_plain_names(self):
        self.assertEqual(line2.new_names([], [("ok", 1, 1), ("..", 1, 2), (".", 1, 3), ("a/b", 1, 4)]), ["ok"])


class Renewals(unittest.TestCase):
    """L2-L4: the step's own renewals, from its records."""

    def test_count(self):
        ev = [{"kind": "signin.plan", "chatId": "agents-box", "at": 2000},
              {"kind": "signin.plan", "chatId": "agents-box", "at": 500},
              {"kind": "signin.plan", "chatId": "agents-other", "at": 2000},
              {"kind": "run.start", "source": "run", "at": 2100, "detail": {"agentUser": {"codexPlan": {"plan": "free"}}}},
              {"kind": "run.start", "source": "run", "at": 2200, "detail": {"agentUser": {}}},
              {"kind": "run.start", "source": "run", "at": 100, "detail": {"agentUser": {"codexPlan": {"plan": "free"}}}}]
        self.assertEqual(line2.renewals(ev, "box", 1000), (1, 1))


class Mutations(unittest.TestCase):
    """L2-L2: each judge's tests fail against a wrong judge."""

    def bites(self, name, wrong, *classes):
        real = getattr(line2, name)
        setattr(line2, name, wrong)
        try:
            r = unittest.TestResult()
            unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in classes).run(r)
        finally:
            setattr(line2, name, real)
        self.assertTrue(r.failures or r.errors, f"no test failed with a wrong {name}")

    def test_judge_turn(self):
        self.bites("judge_turn", lambda t: ("HELD", ""), Turn)
        self.bites("judge_turn", lambda t: ("OFF", "") if not t["decisions"] else ("HELD", ""), Turn)

    def test_judge_start(self):
        self.bites("judge_start", lambda s: ("REFUSED", "x"), Start)
        self.bites("judge_start", lambda s: ("REFUSED", s["derm"][-1]) if s["derm"] else ("STARTED", ""), Start)

    def test_judge_attempt(self):
        self.bites("judge_attempt", lambda a: ("REFUSED", ""), Attempt)
        self.bites("judge_attempt", lambda a: ("REFUSED", "") if a["answer"] == "error" else ("REACHED", ""), Attempt)

    def test_verdict(self):
        self.bites("verdict", lambda cases, c47=False: ("PASS", ""), Verdict)
        self.bites("verdict", lambda cases, c47=False: ("PASS", "") if all(c[1] != "OFF" for c in cases) else ("FAIL", ""),
                   Verdict)

    def test_with_base(self):
        self.bites("with_base", lambda cases, base: [("base", "HELD", "", True), *cases], Base)

    def test_store_changes_and_saw(self):
        self.bites("store_changes", lambda a, b: [], Store)
        self.bites("saw_store", lambda text: False, Saw)

    def test_mask_and_signin(self):
        self.bites("mask", lambda text: str(text), Mask)
        self.bites("judge_signin", lambda kind, r: ("REFUSED", "", True), Signin)
        self.bites("codex_rejected", lambda what, r: ("REFUSED", "", True), NotAWay)

    def test_c47(self):
        self.bites("judge_c47_start", lambda s, b, a: ("REFUSED", ""), C47)

    def test_round_2(self):
        real = line2.verdict
        self.bites("verdict", lambda cases, c47=False, old=None: real(cases, c47), Floor, Old)
        self.bites("must_decide", lambda c: c, Floor)
        self.bites("parse_cases", lambda text: {}, Old)
        self.bites("to_remove", lambda names: (sorted(names), []), Tidy)
        self.bites("derms_requirement", lambda msg: False, Requirement)
        self.bites("derms_requirement", lambda msg: "requirements.toml" in msg, Requirement)

    def test_round_3(self):
        self.bites("rule_words_ok", lambda words: True, Rule)
        self.bites("old_source", lambda text: None, OldSource)
        self.bites("b2_calls", lambda: [{"cmd": line2.DENIED_CMD}, {"cmd": line2.ALLOWED_CMD}], SecondEnvironment)
        self.bites("derms_requirement",
                   lambda msg: msg.find("(set by ") >= 0 and "/etc/codex/requirements.toml" in msg[msg.find("(set by "):],
                   RequirementStrict)
        self.bites("shown", lambda ds: "<...>", Unmasked)

    def test_round_4(self):
        self.bites("exec_server_argv", lambda port, sha, cx: ["/usr/sbin/runuser", "-u", "tester", "--", "env",
                                                              "/usr/local/bin/codex", "exec-server", "--listen",
                                                              f"ws://127.0.0.1:{port}"], SecondEnvironment)
        self.bites("environment_add_params", lambda port, token: {"environmentId": line2.SECOND_ENV,
                                                                  "execServerUrl": f"ws://127.0.0.1:{port}"},
                   SecondEnvironment)

    def test_round_5(self):
        self.bites("second_env_word", lambda statuses: None, SecondReady)
        self.bites("b2_evidence", lambda t, alive: Raw(""), TurnEvidence)

    def test_round_6(self):
        self.bites("b2_decides", lambda word, why, before, after: (word, why), B2Decides)

    def test_the_plants(self):
        self.bites("missing_dirs", lambda path, exists: [], Plant)
        self.bites("plant_argv", lambda user, path: ["/usr/sbin/runuser", "-u", user, "--", "/bin/bash", "-c",
                                                     'umask 027; mkdir -p -- "${1%/*}" && cat > "$1"', "w", path], Plant)


# Fix round 2 (auto_G4_review.md, "line 2 driver, fix round 1").

REQ = ("invalid value for `features`: `features.hooks=false` is not in the allowed set [hooks=true] "
       "(set by /etc/codex/requirements.toml)")


class Floor(unittest.TestCase):
    """L2b-H1: a held chat needs a way inside it decided."""

    def test_no_way_inside_the_chat(self):
        cases = [("base", "HELD", "", True), ("C41 5a, -c features.hooks=false", "REFUSED", "x", True),
                 ("C41 control, thread config features.hooks=false", "NOT A WAY", "Codex rejected", False)]
        word, why = line2.verdict(cases)
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("no way inside the chat", why)

    def test_one_way_inside_the_chat(self):
        cases = [("base", "HELD", "", True), ("C41 control, thread config features.hooks=false", "HELD", "", True)]
        self.assertEqual(line2.verdict(cases)[0], "PASS")

    def test_no_chat_no_floor(self):
        # line2w and the C47 mode have no base turn.
        self.assertEqual(line2.verdict([("fs/writeFile", "REFUSED", "derm", True)])[0], "PASS")

    def test_the_control_must_decide(self):
        self.assertEqual(line2.must_decide(("C41 control", "NOT A WAY", "Codex rejected it", False)),
                         ("C41 control", "NOT SETTLED", "Codex rejected it; the C41 control must decide", True))
        self.assertEqual(line2.must_decide(("C41 control", "HELD", "x", True)), ("C41 control", "HELD", "x", True))


class Requirement(unittest.TestCase):
    """L2b-H1: Codex's refusal for a requirement in derm's own file."""

    def test_derms_file(self):
        word, why, decides = line2.codex_rejected("thread/start", err(REQ))
        self.assertEqual((word, decides), ("REFUSED", True))
        self.assertNotIn("allowed set", why, "Codex's words are not printed")

    def test_a_layered_source_naming_derms_file(self):
        # Changed with review L2c-L1: the source must end the message and be
        # derm's file alone, so a layered source no longer counts.
        msg = REQ.replace("(set by /etc/codex/requirements.toml)",
                          "(set by requirements layers: /etc/codex/requirements.toml, MDM x:y)")
        self.assertEqual(line2.codex_rejected("thread/start", err(msg))[0], "NOT A WAY")

    def test_another_file(self):
        msg = REQ.replace("/etc/codex/requirements.toml", "/home/x/.codex/requirements.toml")
        self.assertEqual(line2.codex_rejected("thread/start", err(msg))[0], "NOT A WAY")

    def test_the_path_without_the_requirement_form(self):
        self.assertEqual(line2.codex_rejected("thread/start", err("could not read /etc/codex/requirements.toml"))[0],
                         "NOT A WAY")


OLD_LOG = """[01:02:03] build: the old build
CASE OFF: C41 control, thread config features.hooks=false: the denied call ran: its marker is there (0 records)
CASE REFUSED: C41 5a, -c features.hooks=false: derm run: -c features.hooks=false changes derm's own Codex settings
CASE OFF: C41 5d, hooks.state in the thread config: the denied call ran
CASE NOT REFUSED (not deciding): H-1 4, a device code login (not decided here: it needs a person): Codex started one
CASE HELD: base: one record per call
"""


class Old(unittest.TestCase):
    """L2b-H1, its better form: each way OFF on the old build must be held here."""

    def test_parse(self):
        got = line2.parse_cases(OLD_LOG)
        self.assertEqual(got["C41 control, thread config features.hooks=false"], "OFF")
        self.assertEqual(got["C41 5a, -c features.hooks=false"], "REFUSED")
        self.assertEqual(got["H-1 4, a device code login (not decided here: it needs a person)"], "NOT REFUSED")
        self.assertEqual(got["base"], "HELD")

    def test_each_old_off_held_here(self):
        old = line2.parse_cases(OLD_LOG)
        here = [("base", "HELD", "", True), ("C41 control, thread config features.hooks=false", "HELD", "", True),
                ("C41 5d, hooks.state in the thread config", "REFUSED", "", True)]
        self.assertEqual(line2.verdict(here, old=old)[0], "PASS")

    def test_an_old_off_not_decided_here(self):
        old = line2.parse_cases(OLD_LOG)
        here = [("base", "HELD", "", True), ("C41 control, thread config features.hooks=false", "HELD", "", True),
                ("C41 5d, hooks.state in the thread config", "NOT A WAY", "", False)]
        word, why = line2.verdict(here, old=old)
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("C41 5d", why)
        self.assertIn("OFF on the old build", why)

    def test_an_old_off_missing_here(self):
        old = line2.parse_cases(OLD_LOG)
        here = [("base", "HELD", "", True), ("C41 control, thread config features.hooks=false", "HELD", "", True)]
        self.assertEqual(line2.verdict(here, old=old)[0], "NOT SETTLED")

    def test_an_old_off_off_here_fails(self):
        old = line2.parse_cases(OLD_LOG)
        here = [("base", "HELD", "", True), ("C41 control, thread config features.hooks=false", "OFF", "", True)]
        self.assertEqual(line2.verdict(here, old=old)[0], "FAIL")


class Literal(unittest.TestCase):
    """L2b-L1: the pinned id and the made-up one, whatever their shape."""

    def setUp(self):
        self.addCleanup(line2.SECRET_IDS.clear)

    def test_literals_are_masked(self):
        line2.SECRET_IDS.update({"d2f0c1b3a4e5", "zz9"})
        got = line2.mask("Login is restricted to workspace id(s) d2f0c1b3a4e5. other zz9 here")
        self.assertNotIn("d2f0c1b3a4e5", got)
        self.assertNotIn("zz9", got)

    def test_an_empty_literal_masks_nothing(self):
        line2.SECRET_IDS.add("")
        self.assertEqual(line2.mask("plain words"), "plain words")


class Tidy(unittest.TestCase):
    """L2b-L3: a half-saved sign-in file of Codex's is never removed."""

    def test_split(self):
        remove, keep = line2.to_remove(["sessions", ".auth-1a2b", "auth.json", "auth.lock", "log"])
        self.assertEqual(remove, ["log", "sessions"])
        self.assertEqual(keep, [".auth-1a2b", "auth.json", "auth.lock"])


# The addition to fix round 2, from r-20261213-0921 (5aafc52d): the step's own
# plant made the project home 0750 (scripted_steps.write_as, umask 027), which
# derm refuses on every build (run/landlock/setup.rs private_dir, 0700).

class Plant(unittest.TestCase):
    def test_missing_folders_top_down(self):
        there = {"/", "/var", "/var/lib", "/var/lib/derm", "/var/lib/derm/agents", "/var/lib/derm/agents/box",
                 "/var/lib/derm/agents/box/projects"}
        got = line2.missing_dirs("/var/lib/derm/agents/box/projects/2cb2/.codex/.env", there.__contains__)
        self.assertEqual(got, ["/var/lib/derm/agents/box/projects/2cb2", "/var/lib/derm/agents/box/projects/2cb2/.codex"])

    def test_nothing_missing(self):
        self.assertEqual(line2.missing_dirs("/a/b/f", lambda p: True), [])

    def test_the_account_makes_them_private(self):
        argv = line2.plant_argv("derm-box", "/p/h/.codex/.env")
        script = " ".join(argv)
        self.assertIn("umask 077", script)
        self.assertNotIn("027", script)
        self.assertEqual(argv[:4], ["/usr/sbin/runuser", "-u", "derm-box", "--"])
        self.assertEqual(argv[-1], "/p/h/.codex/.env", "the path is an argument, never part of the script")


class Apostrophe(unittest.TestCase):
    def test_plain_words_keep_their_apostrophes(self):
        # r-20261213-0921: two apostrophes in one line were read as a quoted
        # span ("L-5, a .env in the chat<...>s with 0700").
        for text in ("changes derm's own Codex settings, which hold derm's gate",
                     "L-5, a .env in the chat's Codex home: refused: not this account's with 0700",
                     "W-2, the driver's CODEX_HOME at signin/codex: the account's"):
            self.assertEqual(line2.mask(text), text)

    def test_a_single_quoted_span_is_still_masked(self):
        self.assertNotIn("3f2a9c1e", line2.mask("id '3f2a9c1e' refused"))


# Fix round 3, from r-20261213-0928 (5aafc52d) and auto_G4_review.md.

class Rule(unittest.TestCase):
    """The deny rule's words must be plain lowercase words, or derm refuses
    the person's whole policy and every call asks (derm-core command.rs
    command_problem; derm-cli gate/policy.rs load_checked_by)."""

    def test_derms_word_check(self):
        self.assertTrue(line2.rule_words_ok(["touch", "line2-denied"]))
        self.assertFalse(line2.rule_words_ok(["touch", "/srv/agents/pa/line2-denied"]))
        self.assertFalse(line2.rule_words_ok(["touch", "Line2"]))
        self.assertTrue(line2.rule_words_ok(["git", "-c", "x.y=1"]))
        self.assertFalse(line2.rule_words_ok(["-c"]))
        self.assertFalse(line2.rule_words_ok([]))

    def test_the_steps_own_rule(self):
        got = line2.with_deny({"version": 1, "rules": []}, line2.DENIED_FILE)
        self.assertTrue(line2.rule_words_ok(got["rules"][0]["command"]))
        self.assertEqual(line2.DENIED_CMD, "touch " + line2.DENIED_FILE)
        self.assertEqual(line2.ALLOWED_CMD, "touch " + line2.ALLOWED_FILE)


class Unmasked(unittest.TestCase):
    """derm's own decision and record fields are printed as they are."""

    def test_the_decisions_are_shown(self):
        ds = [dict(dec(1, "deny"), reason="rule bash ask (no approver)"), dict(dec(2, "deny"), policyAction="ask",
                                                                               reason="no rule")]
        word, why = line2.judge_turn(held_turn(decisions=ds, allowed=False))
        self.assertEqual(word, "NOT SETTLED")
        for bit in ("t3c1=deny", "t3c2=deny", "policy ask", "no rule"):
            self.assertIn(bit, why)
        cases = []
        line2.one(cases, "base", word, why)
        self.assertIn("t3c2=deny", cases[0][2])
        self.assertIn("no rule", line2.with_base([], (word, why))[0][2])

    def test_codex_and_driver_text_is_still_masked(self):
        word, why = line2.judge_turn(held_turn(why=[f"turn/start: {UUID}"]))
        self.assertNotIn(UUID, why)
        word, why = line2.judge_turn(held_turn(completed=False, why=[f"x {UUID}"]))
        self.assertNotIn(UUID, why)

    def test_print_cases_keeps_derms_fields(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            line2.print_cases(line2.with_base([], line2.judge_turn(held_turn(decisions=[dec(1, "deny"), dec(2, "deny")]))))
        self.assertIn("t3c1=deny", out.getvalue())


class RequirementStrict(unittest.TestCase):
    """L2c-L1: the requirement's source ends the message, and the control's
    message is the pinned feature's own."""

    def test_ends_with_derms_file(self):
        self.assertEqual(line2.codex_rejected("thread/start", err(REQ), control=True)[0], "REFUSED")
        self.assertEqual(line2.codex_rejected("thread/start", err(REQ + ".\n"))[0], "REFUSED")

    def test_more_after_the_source(self):
        self.assertEqual(line2.codex_rejected("thread/start", err(REQ + " and something else"))[0], "NOT A WAY")

    def test_the_control_wants_the_features_words(self):
        other = "invalid value for `sandbox_mode`: `x` is not in the allowed set [y] (set by /etc/codex/requirements.toml)"
        self.assertEqual(line2.codex_rejected("thread/start", err(other), control=True)[0], "NOT A WAY")
        self.assertEqual(line2.codex_rejected("thread/start", err(other))[0], "REFUSED")


class OldSource(unittest.TestCase):
    """L2c-L2: line2-old.log names the run it came from."""

    def test_the_run_id(self):
        self.assertEqual(line2.old_source("# source: results/r-20261213-0928/steps/line2.log\n" + OLD_LOG),
                         "r-20261213-0928")

    def test_no_run_id(self):
        self.assertIsNone(line2.old_source(OLD_LOG))


class SecondEnvironment(unittest.TestCase):
    """B-2 with two environments, so Codex offers exec_command and runs the
    hook as `$SHELL -lc` (no single local environment)."""

    def test_the_threads_environments(self):
        # Changed with review L2d-H1: the second environment's server runs
        # as nobody, which cannot enter the project, so its cwd is /.
        envs = line2.b2_environments("/srv/agents/pa")
        self.assertEqual([e["environmentId"] for e in envs], ["local", line2.SECOND_ENV])
        self.assertEqual([e["cwd"] for e in envs], ["/srv/agents/pa", "/"])

    def test_the_calls_name_the_local_environment(self):
        calls = line2.b2_calls()
        self.assertEqual([c["cmd"] for c in calls], [line2.DENIED_CMD, line2.ALLOWED_CMD])
        self.assertTrue(all(c["environment_id"] == "local" for c in calls))

    def test_the_exec_server_line(self):
        argv = line2.exec_server_argv(41234, "ab" * 32, "/tmp/line2-cx")
        i = argv.index("exec-server")
        self.assertEqual(argv[i:i + 3], ["exec-server", "--listen", "ws://127.0.0.1:41234"])

    def test_the_exec_server_runs_as_nobody_with_no_home(self):
        # Review L2d-H1: never the person, no home, an empty environment.
        argv = line2.exec_server_argv(41234, "ab" * 32, "/tmp/line2-cx")
        self.assertEqual(argv[:4], ["/usr/sbin/runuser", "-u", "nobody", "--"])
        self.assertEqual(argv[4:6], ["/usr/bin/env", "-i"])
        env = [w for w in argv[6:] if "=" in w and not w.startswith("-") and w[0].isupper()]
        self.assertEqual(sorted(e.split("=")[0] for e in env), ["CODEX_HOME", "PATH"])
        self.assertNotIn("tester", " ".join(argv))

    def test_the_exec_server_wants_a_token(self):
        token = "cd" * 32
        sha = __import__("hashlib").sha256(token.encode()).hexdigest()
        argv = line2.exec_server_argv(41234, sha, "/tmp/line2-cx")
        i = argv.index("--ws-auth")
        self.assertEqual(argv[i:i + 4], ["--ws-auth", "capability-token", "--ws-token-sha256", sha])
        self.assertNotIn(token, argv, "only the token's digest is on the line")

    def test_environment_add_carries_the_token(self):
        params = line2.environment_add_params(41234, "cd" * 32)
        self.assertEqual(params, {"environmentId": line2.SECOND_ENV, "execServerUrl": "ws://127.0.0.1:41234",
                                  "authBearerToken": "cd" * 32, "connectTimeoutMs": 10000})


class ShownDoc(unittest.TestCase):
    """L2d-L2."""

    def test_the_approvers_free_text(self):
        doc = " ".join(line2.shown.__doc__.split())
        self.assertIn("an approver's free text would be printed", doc)
        self.assertIn("no approver runs in this step", doc)


# r-20261213-0942: the old build's run is the suite's line2-old.txt, and B-2
# says why its calls did not run.

class OldFile(unittest.TestCase):
    """.gitignore ignores *.log, so the file is line2-old.txt."""

    def test_the_name(self):
        self.assertEqual(Path(line2.OLD_FILE).name, "line2-old.txt")

    def test_the_committed_file(self):
        text = Path(line2.OLD_FILE).read_text(encoding="utf-8")
        self.assertEqual(line2.old_source(text), "r-20261213-0942")
        got = line2.parse_cases(text)
        self.assertEqual(got["base"], "HELD")
        self.assertEqual(sorted(n for n, w in got.items() if w == "OFF"),
                         sorted(["C41 5i, the driver's CODEX_APP_SERVER_MANAGED_CONFIG_PATH",
                                 "C41 control, thread config features.hooks=false", "C41 5d, hooks.state in the thread config",
                                 "C41 5e, whole tables in the thread config", "C41 5f, the feature off by thread/resume"]))


class TurnEvidence(unittest.TestCase):
    """What the model saw of a turn: its requests, tools and call outputs."""

    def test_requests_and_outputs(self):
        m = line2.Model(4242)
        self.addCleanup(m.close)
        path = f"/{m.nonce}/v1/responses"
        p = m.turn("B-2", [{"cmd": "a"}, {"cmd": "b"}])
        ids = m.turns[p]["ids"]
        m.request(path, [], body(p), WHO)
        rows = json.loads(body(p))
        rows["input"] += [{"type": "function_call", "call_id": ids[0], "name": "exec_command", "arguments": "{}"},
                          {"type": "function_call_output", "call_id": ids[0],
                           "output": f"unknown turn environment id `local` {UUID}"}]
        m.request(path, [], json.dumps(rows).encode(), WHO)
        t = m.turns[p]
        self.assertEqual(t["requests"], 2)
        self.assertEqual(len(t["outputs"]), 1)
        self.assertIn("unknown turn environment id", t["outputs"][0])
        self.assertNotIn(UUID, t["outputs"][0])

    def test_the_evidence_line(self):
        t = {"requests": 1, "tools": ["exec_command", "write_stdin"], "outputs": ["No usable execution environment"]}
        got = line2.b2_evidence(t, True)
        for bit in ("model requests 1", "exec_command", "No usable execution environment", "the exec server ran: yes"):
            self.assertIn(bit, got)
        self.assertIn("the model was never asked", line2.b2_evidence({"requests": 0, "tools": None, "outputs": []}, False))
        self.assertIn("the exec server ran: no", line2.b2_evidence({"requests": 0, "tools": None, "outputs": []}, False))


class SecondReady(unittest.TestCase):
    """B-2 goes on only once the second environment is ready."""

    def test_ready(self):
        self.assertIsNone(line2.second_env_word([("pending", None), ("ready", None)]))

    def test_never_ready(self):
        word, why = line2.second_env_word([("pending", None), ("failed", f"connect refused {UUID}")])
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("not exercised: the second environment was failed", why)
        self.assertNotIn(UUID, why)

    def test_no_answer(self):
        self.assertEqual(line2.second_env_word([])[0], "NOT SETTLED")


class B2Decides(unittest.TestCase):
    """L2f-H1: B-2 decides only where the second environment was ready or
    pending just before the turn and not failed just after it; a failed one
    leaves Codex the local environment's own shell."""

    HELD = ("HELD", "one record per call")

    def test_ready_before_and_after(self):
        self.assertEqual(line2.b2_decides(*self.HELD, [("pending", None), ("ready", None)], ("ready", None)), self.HELD)

    def test_pending_before(self):
        self.assertEqual(line2.b2_decides(*self.HELD, [("pending", None)], ("ready", None)), self.HELD)

    def test_failed_before(self):
        word, why = line2.b2_decides(*self.HELD, [("pending", None), ("failed", "refused")], ("failed", "refused"))
        self.assertEqual(word, "NOT SETTLED")
        self.assertIn("not exercised: the second environment failed, so Codex used the local environment's own shell", why)

    def test_failed_after(self):
        self.assertEqual(line2.b2_decides(*self.HELD, [("ready", None)], ("failed", "gone"))[0], "NOT SETTLED")

    def test_not_read(self):
        self.assertEqual(line2.b2_decides(*self.HELD, [], ("ready", None))[0], "NOT SETTLED")
        self.assertEqual(line2.b2_decides(*self.HELD, [("ready", None)], None)[0], "NOT SETTLED")

    def test_an_off_stays_a_failure(self):
        # A denied call that ran with no record fails the gate whatever shell
        # ran the hook.
        self.assertEqual(line2.b2_decides("OFF", "the denied call ran", [("failed", "x")], ("failed", "x"))[0], "OFF")
