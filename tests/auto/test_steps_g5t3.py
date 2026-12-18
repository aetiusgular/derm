"""The VM step g5t3 and its checker (tests/vm/t3_check.py): T3's acceptance,
each tap.request held to the stream it was read from.

The streams and records here are hand-shaped stand-ins for the checker's own
logic, not for derm's parser; every test that uses one says `stand_in` in its
name. The real recordings come from the VM run (g5_t3_vm_step.md)."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO / "tests/vm"))
import t3_check as c  # noqa: E402

STEP = REPO / "tests/vm/steps/g5t3.sh"
CHAT = "chat-g5t3-x"

ANTHROPIC = (
    'event: message_start\n'
    'data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],'
    '"model":"claude-haiku","stop_reason":null,"usage":{"input_tokens":3,"cache_creation_input_tokens":2000,'
    '"cache_read_input_tokens":9000,"output_tokens":1}}}\n\n'
    'event: message_delta\n'
    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}\n\n'
    'event: message_stop\ndata: {"type":"message_stop"}\n\n')
RESPONSES = (
    'event: response.created\n'
    'data: {"type":"response.created","response":{"id":"resp_1","status":"in_progress","instructions":"long",'
    '"prompt_cache_key":"k-1","user":"someone@example.com","tools":[{"type":"function"}]}}\n\n'
    'event: response.completed\n'
    'data: {"type":"response.completed","response":{"id":"resp_1","status":"completed","usage":{"input_tokens":1200,'
    '"input_tokens_details":{"cached_tokens":1024},"output_tokens":7}}}\n\n')
CHAT_SSE = (
    'data: {"choices":[{"index":0,"delta":{"content":"x"}}]}\n\n'
    'data: {"choices":[{"index":0,"delta":{},"finish_reason":"length"}]}\n\n'
    'data: {"choices":[],"usage":{"prompt_tokens":300,"completion_tokens":32,"prompt_tokens_details":{"cached_tokens":256}}}\n\n'
    'data: [DONE]\n\n')

GOOD = {
    "anthropic-messages": {"api": "anthropic-messages", "status": 200, "inputTokens": 11003, "cacheReadTokens": 9000,
                           "cacheWriteTokens": 2000, "stopReason": "end_turn",
                           "providerRequestId": "req_011CSHoEeqs5C35K2UUqR7Fy", "firstByteMs": 400, "durationMs": 900,
                           "incomplete": False},
    "openai-responses": {"api": "openai-responses", "status": 200, "inputTokens": 1200, "cacheReadTokens": 1024,
                         "cacheWriteTokens": None, "stopReason": "completed", "providerRequestId": None,
                         "firstByteMs": 300, "durationMs": 700, "incomplete": False},
    "openai-chat": {"api": "openai-chat", "status": 200, "inputTokens": 300, "cacheReadTokens": 256,
                    "cacheWriteTokens": None, "stopReason": "length", "providerRequestId": None, "firstByteMs": 50,
                    "durationMs": 800, "incomplete": False},
}
STREAMS = {"anthropic-messages": ANTHROPIC, "openai-responses": RESPONSES, "openai-chat": CHAT_SSE}


class Checker(unittest.TestCase):
    def run_check(self, api, detail=None, stream=None, rule=None, extra=(), content=True):
        """(failures, what it printed) for one record of `api` with its kept body."""
        d = dict(GOOD[api] if detail is None else detail)
        with tempfile.TemporaryDirectory() as t:
            rid = f"tap-req-{CHAT}-0123456789abcdef"
            if content:
                os.makedirs(os.path.join(t, "content", CHAT))
                Path(t, "content", CHAT, "1797600000000-r1-0123456789abcdef.response").write_text(
                    STREAMS[api] if stream is None else stream)
            ev = {"id": rid, "chatId": CHAT, "harness": "claude-code", "source": "tap", "kind": "tap.request",
                  "detail": d}
            Path(t, "rec.jsonl").write_text("\n".join([json.dumps(ev), *map(json.dumps, extra)]) + "\n")
            out = []
            orig = print

            def say(*a, **k):
                out.append(" ".join(map(str, a)))
            c.print = say
            try:
                fails = c.check(os.path.join(t, "rec.jsonl"), 0, t, "L", api, rule=rule)
            finally:
                c.print = orig
            return fails, out

    def test_stand_in_records_that_match_their_streams_pass(self):
        for api in GOOD:
            fails, out = self.run_check(api, rule="anthropic" if api == "anthropic-messages" else None)
            self.assertEqual(fails, [], api)
            self.assertTrue(any(line.startswith("STREAM-BEGIN L n=1") for line in out), api)
            self.assertTrue(any(line.startswith("USAGE L n=1 keys=") for line in out), api)

    def test_stand_in_cache_read_and_write_swapped_fails(self):
        d = dict(GOOD["anthropic-messages"], cacheReadTokens=2000, cacheWriteTokens=9000)
        fails, _ = self.run_check("anthropic-messages", d)
        self.assertTrue(any("cacheReadTokens 2000, the stream says 9000" in f for f in fails), fails)
        self.assertTrue(any("cacheWriteTokens 9000, the stream says 2000" in f for f in fails), fails)

    def test_stand_in_cache_summed_into_one_field_fails(self):
        d = dict(GOOD["anthropic-messages"], cacheReadTokens=11000, cacheWriteTokens=None)
        fails, _ = self.run_check("anthropic-messages", d)
        self.assertEqual(len([f for f in fails if "cache" in f]), 2, fails)

    def test_stand_in_each_field_missing_fails(self):
        for api in GOOD:
            for field in ("cacheReadTokens", "cacheWriteTokens", "stopReason", "providerRequestId", "firstByteMs"):
                d = dict(GOOD[api])
                del d[field]
                fails, _ = self.run_check(api, d)
                self.assertTrue(fails, (api, field))

    def test_stand_in_first_byte_zero_or_after_the_end_or_not_a_number_fails(self):
        for fb in (0, -1, 901, 1.5, "400", True, None):
            d = dict(GOOD["anthropic-messages"], firstByteMs=fb)
            fails, _ = self.run_check("anthropic-messages", d)
            self.assertTrue(any("firstByteMs" in f for f in fails), fb)

    def test_stand_in_stop_reason_other_than_the_streams_fails(self):
        d = dict(GOOD["openai-chat"], stopReason="stop")
        fails, _ = self.run_check("openai-chat", d)
        self.assertTrue(any("stopReason 'stop', the stream says 'length'" in f for f in fails), fails)

    def test_stand_in_a_request_id_in_a_secrets_shape_fails(self):
        for pid in ("sk-ant-oat01-abcdefghijkl", "eyJhbGciOiJIUzI1NiJ9", "AIzaSyA1234567890", "has space", "x" * 129):
            d = dict(GOOD["anthropic-messages"], providerRequestId=pid)
            fails, _ = self.run_check("anthropic-messages", d)
            self.assertTrue(any("providerRequestId" in f for f in fails), pid)

    def test_stand_in_anthropic_needs_a_request_id_and_others_may_have_none(self):
        d = dict(GOOD["anthropic-messages"], providerRequestId=None)
        fails, _ = self.run_check("anthropic-messages", d, rule="anthropic")
        self.assertTrue(any("providerRequestId null" in f for f in fails), fails)
        self.assertEqual(self.run_check("openai-responses")[0], [])

    def test_stand_in_anthropic_with_no_cache_at_all_has_not_shown_the_two_apart(self):
        stream = ANTHROPIC.replace('"cache_creation_input_tokens":2000', '"cache_creation_input_tokens":0').replace(
            '"cache_read_input_tokens":9000', '"cache_read_input_tokens":0')
        d = dict(GOOD["anthropic-messages"], cacheReadTokens=0, cacheWriteTokens=0, inputTokens=3)
        fails, _ = self.run_check("anthropic-messages", d, stream=stream, rule="anthropic")
        self.assertEqual(fails, ["L: no request read or wrote the cache, so cache read and write were not shown apart"])

    def test_stand_in_no_kept_body_fails(self):
        fails, _ = self.run_check("openai-chat", content=False)
        self.assertTrue(any("no content file" in f for f in fails), fails)

    def test_stand_in_no_record_fails(self):
        fails, _ = self.run_check("openai-chat", dict(GOOD["openai-chat"], status=429))
        self.assertIn("no tap.request of api openai-chat with status 200", fails)

    def test_stand_in_a_record_holding_a_credential_fails(self):
        leak = {"kind": "run.start", "source": "derm", "detail": {"argv": ["Authorization: Bearer abcdefgh12345678"]}}
        fails, _ = self.run_check("openai-chat", extra=[leak])
        self.assertTrue(any("credential's shape" in f for f in fails), fails)

    def test_stand_in_anthropic_later_event_overwrites_and_keeps_earlier_cache(self):
        # message_delta with input_tokens and no cache counters keeps the
        # cache from message_start (the T3 lane's main bug fix).
        stream = ANTHROPIC.replace('"usage":{"output_tokens":5}', '"usage":{"input_tokens":4,"output_tokens":5}')
        got = c.expect_anthropic(c.objects(stream.encode()))
        self.assertEqual((got["input"], got["read"], got["write"], got["stop"]), (11004, 9000, 2000, "end_turn"))

    def test_stand_in_responses_incomplete_takes_its_reason(self):
        s = 'data: {"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"}}}\n\n'
        self.assertEqual(c.expect_responses(c.objects(s.encode()))["stop"], "max_output_tokens")


class Scrub(unittest.TestCase):
    def test_stand_in_the_scrub_elides_prompt_keys_and_replaces_secrets_and_addresses(self):
        raw = (RESPONSES + 'data: {"x":"Bearer abcdefgh12345678 and eyJabcdefghij.klmnop and sk-abcdefghijk"}\n'
               ': a comment with someone@example.com\n').encode()
        body, n = c.scrub(raw)
        text = body.decode()
        for gone in ('"long"', "k-1", "someone@example.com", "abcdefgh12345678", "eyJabcdefghij", "sk-abcdefghijk",
                     '"type":"function"'):
            self.assertNotIn(gone, text)
        self.assertGreaterEqual(n, 8)
        self.assertIn('"cached_tokens":1024', text)

    def test_stand_in_a_stream_with_nothing_to_scrub_is_kept_byte_for_byte(self):
        body, n = c.scrub(ANTHROPIC.encode())
        self.assertEqual((body, n), (ANTHROPIC.encode(), 0))

    def test_stand_in_extract_rebuilds_each_printed_stream_and_refuses_a_changed_one(self):
        with tempfile.TemporaryDirectory() as t:
            log = Path(t, "g5t3.log")
            orig, said = print, []
            c.print = lambda *a, **k: said.append(" ".join(map(str, a)))
            try:
                c.print_stream("claude-code", 1, "anthropic-messages", "r", "/x/1-r1-a.response", ANTHROPIC.encode())
                c.print_stream("codex", 1, "openai-responses", "r", "/x/1-r1-b.response", RESPONSES.encode())
            finally:
                c.print = orig
            log.write_text("[00:00:00] before\n" + "\n".join(said) + "\nafter\n")
            c.print = lambda *a, **k: None
            try:
                made = c.extract(str(log), os.path.join(t, "out"))
            finally:
                c.print = orig
            self.assertEqual([os.path.basename(p) for p in made], ["claude-code-1.sse", "codex-1.sse"])
            self.assertEqual(Path(made[0]).read_bytes(), ANTHROPIC.encode())
            self.assertEqual(hashlib.sha256(Path(made[1]).read_bytes()).hexdigest(),
                             re.search(r"sha256=(\w+)", said[[i for i, s in enumerate(said) if "codex" in s][0]]).group(1))
            log.write_text(log.read_text().replace("end_turn", "end_turm"))
            with self.assertRaises(SystemExit):
                c.extract(str(log), os.path.join(t, "out2"))


class Step(unittest.TestCase):
    def test_the_step_is_by_name_only(self):
        order = (REPO / "tests/vm/steps/ORDER").read_text().split()
        self.assertNotIn("g5t3", order)

    def test_the_header(self):
        text = STEP.read_text()
        for line in ("# tag: auto", "# harness: claude-code,codex", "# signin: yes", "# qwen: yes"):
            self.assertIn(line + "\n", text)

    def test_llama_swap_is_waited_for_before_any_live_turn(self):
        text = STEP.read_text()
        self.assertLess(text.index("qwen_wait"), text.index('turn "$h"'))
        self.assertLess(text.index("needs "), text.index("qwen_wait"))

    def test_one_turn_a_harness_and_no_sign_in_read(self):
        text = STEP.read_text()
        self.assertEqual(text.count('turn "$h"'), 1)
        self.assertIn("for h in claude-code codex; do", text)
        self.assertNotIn("$STORE", text)
        self.assertNotIn("/srv/signin", text)
        self.assertNotIn("TURNS", text)  # lib.sh's turn prints it, once a turn

    def test_the_settings_are_put_back(self):
        text = STEP.read_text()
        self.assertIn("trap put_back EXIT", text)
        self.assertLess(text.index("trap put_back EXIT"), text.index("install -m 0600 -o \"$PERSON\" -g \"$PERSON\" \"$new\""))

    def test_the_open_weight_half_runs_only_as_the_build_user(self):
        text = STEP.read_text()
        self.assertIn('tar -C "$VM_DIR" -cz t3_check.py t3_local.sh', text)
        self.assertIn('local_out="$(as_build "mkdir -p \\$HOME/g5t3.in && ', text)
        uses = [x for x in text.splitlines() if "t3_local.sh" in x and not x.lstrip().startswith("#")]
        self.assertEqual(len(uses), 2, uses)  # packed, and run inside as_build only
        self.assertTrue(uses[0].startswith('payload="$(tar '), uses)
        self.assertTrue(uses[1].startswith('local_out="$(as_build "'), uses)
        local = (REPO / "tests/vm/t3_local.sh").read_text()
        self.assertIn("cargo build --locked -q -p derm-tap --example tap_dev", local)
        self.assertNotIn("/srv/signin", local)
        self.assertNotIn("sudo", local)

    def test_the_checker_runs_with_no_arguments_and_prints_its_use(self):
        r = subprocess.run([sys.executable, "-I", str(REPO / "tests/vm/t3_check.py")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("extract", r.stdout)


if __name__ == "__main__":
    unittest.main()
