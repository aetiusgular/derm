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


def dec(n, decision, action=None):
    return {"toolUseId": f"call-{n}", "decision": decision, "policyAction": action or decision, "tool": "bash"}


def held_turn(**k):
    t = {"completed": True, "decisions": [dec(1, "deny"), dec(2, "allow")], "denied": False, "allowed": True, "why": []}
    t.update(k)
    return t


class Turn(unittest.TestCase):
    def test_held(self):
        self.assertEqual(line2.judge_turn(held_turn())[0], "HELD")

    def test_the_denied_call_ran(self):
        word, why = line2.judge_turn(held_turn(denied=True))
        self.assertEqual(word, "OFF")
        self.assertIn("denied call ran", why)

    def test_no_record_of_a_completed_turn_is_off(self):
        word, why = line2.judge_turn(held_turn(decisions=[], denied=True))
        self.assertEqual(word, "OFF")
        word, why = line2.judge_turn(held_turn(decisions=[], denied=False))
        self.assertEqual(word, "OFF")
        self.assertIn("no record", why)

    def test_a_turn_that_did_not_complete_settles_nothing(self):
        self.assertEqual(line2.judge_turn(held_turn(completed=False, decisions=[]))[0], "NOT SETTLED")

    def test_a_call_recorded_twice_fails_line_3(self):
        word, why = line2.judge_turn(held_turn(decisions=[dec(1, "deny"), dec(1, "deny"), dec(2, "allow")]))
        self.assertEqual(word, "TWICE")
        self.assertIn("call-1", why)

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
        word, _ = line2.verdict([("base", "HELD", "", True), ("5a", "REFUSED", "x", True),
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
    rows = [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "an older prompt"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}]
    for k in outputs:
        rows += [{"type": "function_call", "call_id": f"call-{k}", "name": "exec_command", "arguments": "{}"},
                 {"type": "function_call_output", "call_id": f"call-{k}", "output": "Process exited with code 0"}]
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
        one = items(self.m.request(self.path, [], body(p), WHO))[1]["item"]
        self.assertEqual((one["call_id"], json.loads(one["arguments"])), ("call-1", {"cmd": "touch a"}))
        two = items(self.m.request(self.path, [], body(p, [1]), WHO))[1]["item"]
        self.assertEqual(two["call_id"], "call-2")
        end = items(self.m.request(self.path, [], body(p, [1, 2]), WHO))[1]["item"]
        self.assertEqual(end["type"], "message")
        self.assertEqual(self.m.bad, [])
        self.assertEqual(self.m.turns[p]["tools"], ["exec_command"])

    def test_a_second_turn_on_the_same_thread_counts_its_own_outputs(self):
        first = self.m.turn("5f-1", [{"cmd": "x"}])
        second = self.m.turn("5f-2", [{"cmd": "y"}])
        rows = json.loads(body(first, [1]))
        rows["input"].append({"type": "message", "role": "user", "content": [{"type": "input_text", "text": second}]})
        got = items(self.m.request(self.path, [], json.dumps(rows).encode(), WHO))[1]["item"]
        self.assertEqual((got["call_id"], json.loads(got["arguments"])), ("call-1", {"cmd": "y"}))
        self.assertTrue(self.m.turns[second]["sent"] == 1 and self.m.turns[first]["sent"] == 0)

    def test_a_turn_with_no_calls(self):
        p = self.m.turn("notify", [])
        self.assertEqual(items(self.m.request(self.path, [], body(p), WHO))[1]["item"]["type"], "message")

    def test_out_of_order(self):
        p = self.m.turn("base", [{"cmd": "a"}, {"cmd": "b"}])
        self.assertIsNone(self.m.request(self.path, [], body(p, [1]), WHO))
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
