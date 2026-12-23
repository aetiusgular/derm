#!/usr/bin/env python3
"""Checks of G2b stage 1's B3 and B4 that need no Mac: the judge
(g2b/judge_g2b.py), what it is given (g2b/turn_facts.py, store_facts.py), the
approver (g2b/approver.py), the program that changes the test sign-in's expiry
time (g2b/store_expiry.py) and the turns part (g2b/turns.sh).

`Judged` builds the evidence of a whole right run and changes one thing at a
time: every J row has records it must refuse. derm's records in it are the
recorded ones of g2b/fixtures (README there), with the turn's own ids. Claude
Code's stream-json lines are made up here, by its docs: nothing in this file
shows what Claude Code 2.1.322 does.

test_bridge_mac.py, which CI runs on Linux and on macOS (bash 3.2), loads
these classes; `Turns` is for Linux alone.

    python3 scripts/auto/ci/test_g2b_turns.py
"""

import ast
import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
G2B = HERE / "g2b"
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(G2B)]
import judge_g2b  # noqa: E402
import store_facts  # noqa: E402
import turn_facts  # noqa: E402
import test_g2b_mac  # noqa: E402

PIN = "a9d237949db816a0b7afd88a9a8e1df36b3a597a30f5a41d1c0539eb180a3450"
STANDIN = "5" * 64
T0 = 1_797_000_000_000
HOUR = 3_600_000
SECRET = "sk-ant-ort01-not-a-token"
MODEL_TEXT = "the model wrote this sentence"
RUN = "20261230T100000Z-1"


def recorded(name):
    return [json.loads(x)["event"] for x in (G2B / "fixtures" / (name + ".records")).read_text(encoding="utf-8").splitlines()]


def tap_request(chat, status=200):
    for r in json.loads((ROOT / "contracts/fixtures/tap/records.json").read_text(encoding="utf-8")):
        if r["kind"] == "tap.request":
            r = copy.deepcopy(r)
            r.update(chatId=chat, id="tap-req-%s-1" % chat)
            r["detail"]["status"] = status
            return r
    raise AssertionError("no tap.request fixture")


class Turn:
    """What one right turn leaves: raw files, then its facts."""

    KIND = {"D1": "allow", "D2": "deny", "D3": "ask", "D4": "deny", "D5": "tools", "E1": None, "E2": None}

    def __init__(self, d, name, attempt=1, mode="real"):
        self.d, self.name, self.attempt, self.kind = d, name, attempt, self.KIND[name]
        n = list(self.KIND).index(name)
        self.chat = "derm-%012x" % (n * 16 + attempt)
        self.start = T0 + n * 600_000 + attempt * 60_000
        self.marker = "g2b-%s-%d-77" % (name.lower(), attempt)
        self.call = "toolu_%s%d" % (name, attempt)
        self.sha = [PIN, PIN]
        self.k = {"run": RUN, "mode": mode, "turn": name, "attempt": attempt, "chat": self.chat, "account": "cim15", "exit": 0, "timed_out": 0,
                  "started": self.start, "ended": self.start + 20_000}
        self.derm = ["derm run: claude-code runs as derm-cim15"]
        self.events = [copy.deepcopy(e) for e in recorded(self.kind or "allow")]
        if self.kind is None:
            self.events = [e for e in self.events if e["source"] == "run"]
        for e in self.events:
            e["chatId"] = self.chat
            if e["source"] == "run":
                # crates/derm-cli/src/run/user/macos/wire.rs, agent_user_record.
                e["detail"]["agentUser"] = {"os": "macos", "user": "derm-cim15", "uid": 601, "account": "cim15", "how": "sudo root helper",
                                            "harnessExe": "/usr/local/lib/derm/bin/claude", "signInTunnel": ["platform.claude.com:443"], "idle": True}
        self.events.insert(1, tap_request(self.chat))
        for i, e in enumerate(self.events):
            e["at"] = self.start + 1000 + i * 100
        self.lost = set()
        self.calls, self.results, self.end, self.code = [], [], {"is_error": False, "subtype": "success", "result": MODEL_TEXT}, None
        if self.kind == "tools":
            self.k["hold"] = ["Grep:answer-1-2", "Glob:hit-3-4.g2b"]
            for tool, text in (("Grep", "a/notes.txt:2:g2b-line answer-1-2"), ("Glob", "/x/b/hit-3-4.g2b")):
                cid = "toolu_%s" % tool
                self.reid("toolu_rec_" + tool.lower(), cid)
                self.calls.append((cid, tool, {"pattern": "p"}))
                self.results.append((cid, False, text))
        elif self.kind:
            self.reid("toolu_rec_" + self.kind, self.call)
            self.k.update(marker=self.marker, marker_owner="absent" if self.kind == "deny" else "derm-cim15")
            self.calls.append((self.call, "Bash", {"command": "touch " + self.marker}))
            self.results.append((self.call, self.kind == "deny", "derm: rule bash deny" if self.kind == "deny" else ""))
        if self.kind == "ask":
            self.answer_yes()
        if name == "D4":
            self.k["zshenv"] = "RAN exit=0| exit=0|RAN exit=0|exit 0"
        self.store = {}
        if name == "E1":
            self.store = {"before": self.signin(T0 - 1000), "after": self.signin(self.start + 8 * HOUR)}
            self.k["keychain"] = 44
        if name == "E2":
            e1 = Turn(d, "E1")
            self.store = {"before": e1.store["after"], "after": dict(e1.store["after"])}

    @staticmethod
    def signin(at):
        return {"state": "there", "expiresAt": at, "mode": "600", "links": 1, "own": True}

    def reid(self, old, new):
        self.events = json.loads(json.dumps(self.events).replace(old, new))

    def answer_yes(self):
        """Not recorded (fixtures/README.md): the person's yes, by
        crates/derm-daemon/src/daemon.rs, approval_event, and protocol.rs's
        Answer and AnsweredBy; the gate then says allow (claude_code.rs)."""
        for e in self.events:
            if e["source"] == "approval":
                e["detail"].update(answer="yes", by="approver")
            elif e["source"] == "adapter":
                e["detail"].update(decision="allow")
            elif e["source"] == "otel":
                e["detail"]["attributes"].update(decision="accept")
        self.cards = [{"request": "ap-claude-code-" + self.call, "tool": "bash", "named": True, "answer": "yes", "waitedMs": 3004, "taken": True}]

    def of(self, source, kind="approval"):
        got = [e for e in self.events if (e["source"], e["kind"]) == (source, kind)]
        assert got, (self.name, source, kind)
        return got[0]

    def more(self, call, tool="Bash", source="adapter", **detail):
        """Another copy of a recorded approval, for another call."""
        e = copy.deepcopy(self.of(source))
        e["id"] += "-more-%s" % call
        if source == "otel":
            e["detail"]["attributes"].update(tool_use_id=call, tool_name=tool, **detail)
        else:
            e["detail"].update({"toolUseId": call, "tool": tool.lower(), **detail})
        self.events.append(e)
        return e

    def connect(self, verdict="admitted", host="platform.claude.com"):
        """crates/derm-cli/src/agents/tunnel.rs; contracts/events.md 7.3."""
        self.events.append({"id": "connect-%d" % len(self.events), "at": self.start + 5000, "chatId": self.chat, "source": "run", "kind": "signin.connect",
                            "detail": {"connectHost": host, "port": 443, "verdict": verdict, "route": "tunnel"}})

    def drop(self, source, kind="approval"):
        self.events = [e for e in self.events if (e["source"], e["kind"]) != (source, kind)]

    def raw(self):
        out = [{"type": "system", "subtype": "init", "session_id": "s"}]
        for cid, tool, given in self.calls:
            out.append({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": MODEL_TEXT}, {"type": "tool_use", "id": cid, "name": tool, "input": given}]}})
        for cid, wrong, text in self.results:
            out.append({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": cid, "is_error": wrong, "content": text}]}})
        if self.code:
            out.append({"type": "assistant", "error": self.code, "message": {"role": "assistant", "content": [{"type": "text", "text": self.end["result"]}]}})
        if self.end is not None:
            out += [dict(self.end, type="result")] * getattr(self, "ends", 1)
        return out

    def words(self, folder):
        raw = Path(tempfile.mkdtemp(dir=self.d))
        (raw / "out").write_text("".join(json.dumps(x) + "\n" for x in self.raw()), encoding="utf-8")
        (raw / "err").write_text("".join(x + "\n" for x in self.derm), encoding="utf-8")
        (raw / "records").write_text("".join(json.dumps({"event": e}) + "\n" for e in self.events), encoding="utf-8")
        for n in self.lost - {"cards"}:
            (raw / n).unlink()
        k = dict(self.k, stdout=raw / "out", stderr=raw / "err", records=raw / "records", sha_before=self.sha[0], sha_after=self.sha[1])
        if hasattr(self, "cards"):
            (raw / "cards").write_text("ready\n" + "".join(json.dumps(c) + "\n" for c in self.cards), encoding="utf-8")
            k["cards"] = raw / "cards"
            if "cards" in self.lost:
                (raw / "cards").unlink()
        for n, v in self.store.items():
            (raw / n).write_text(json.dumps(v) + "\n", encoding="utf-8")
            k["store_" + n] = raw / n
        hold = k.pop("hold", [])
        return ["%s=%s" % kv for kv in k.items()] + ["hold=" + h for h in hold]

    def write(self, folder):
        out = Path(folder) / ("turn-%s-%d.json" % (self.name, self.attempt))
        out.unlink(missing_ok=True)
        assert turn_facts.main([str(out)] + self.words(folder)) == 0
        return out


class Folder(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))


class Judged(Folder):
    NAMES = ["D1", "D2", "D3", "D4", "D5", "E1", "E2"]

    def setUp(self):
        super().setUp()
        self.fresh()

    def fresh(self, mode="real"):
        self.mode = mode
        self.turns = {n: Turn(self.d, n, mode=mode) for n in self.NAMES}
        self.extra = []
        self.files = {"run.json": {"version": 1, "run": RUN, "mode": mode, "account": "cim15"}}
        for p in ("A", "B1", "B2"):
            self.files["part-%s.json" % p] = {"version": 1, "run": RUN, "part": p, "passed": 37, "failed": 0, "end": True}
        self.files["part-C.json"] = {"version": 1, "run": RUN, "part": "C", "exit": 0, "store": True, "sha256": PIN, "end": True}
        # signin.logout: contracts/events.md 7.7; crates/derm-cli/src/agents/mod.rs.
        self.files["end.json"] = {
            "version": 1, "run": RUN, "end": True,
            "logout": {"fileBefore": True, "exit": 0, "fileAfter": False, "tunnelRefused": 0,
                       "record": {"account": "derm-cim15", "exitCode": 0, "hadFile": True, "fileAfter": "no", "revoked": True, "revokeAsked": True,
                                  "admitted": ["platform.claude.com:443"], "failed": []}},
            "look": "gone",
            "uninstall": [{"account": "cim15b", "exit": 0}, {"account": "cim15", "exit": 0}],
            "compare": {x: "same" for x in ("users", "groups", "sudoers.d", "sshd", "LaunchDaemons", "deny", "pf", "derm")},
            "processes": 0}
        self.ledger = None

    def judge(self, rehearsal=False):
        f = Path(tempfile.mkdtemp(dir=self.d))
        order = [t for n in self.turns for t in [x for x in self.extra if x.name == n] + [self.turns[n]]]
        for t in order:
            t.write(f)
        for n, v in self.files.items():
            (f / n).write_text(json.dumps(v), encoding="utf-8")
        led = self.ledger if self.ledger is not None else ["%s %d" % (t.name, t.attempt) for t in order]
        (f / "ledger").write_text("".join(x + "\n" for x in led), encoding="utf-8")
        self.f = f
        rows, end = judge_g2b.judge(f, rehearsal)
        return {(r.row, r.of): r for r in rows}, end

    def row(self, row, of, outcome, words="", end="FAIL"):
        rows, got = self.judge()
        r = rows[(row, of)]
        self.assertEqual((r.outcome, got), (outcome, end), "%s %s: %s" % (row, of, r.why))
        self.assertIn(words, "; ".join(r.why))
        return rows

    def lose(self, state="there"):
        """E1's renewal is refused by the vendor: the run that may still pass."""
        e = self.turns["E1"]
        e.k["exit"] = 1
        e.code = "authentication_failed"
        e.end = {"is_error": True, "subtype": "success", "result": "Failed to authenticate: OAuth session expired and could not be refreshed"}
        e.store["after"] = dict(e.store["before"]) if state == "there" else {"state": state}
        e.drop("tap", "tap.request")
        e.connect()
        del self.turns["E2"]
        self.files["end.json"]["logout"] = {"fileBefore": False, "exit": 0, "fileAfter": False, "tunnelRefused": 0, "record": None}
        return e

    # The whole run.
    def test_a_right_run_passes(self):
        rows, end = self.judge()
        self.assertEqual(end, "PASS", {k: r.why for k, r in rows.items() if r.outcome != "pass"})
        self.assertEqual({r.outcome for r in rows.values()}, {"pass"})
        want = [("part", p) for p in ("A", "B1", "B2", "C")] + [("J1", n) for n in self.NAMES] + [("J2", n) for n in ("D1", "D2", "D3", "D4", "D5")] + [("J3", "E1"), ("J4", "E2"), ("J5", "F"), ("record", "run")]
        self.assertEqual(sorted(rows), sorted(want))
        p = subprocess.run([sys.executable, "-I", str(G2B / "judge_g2b.py"), "run", str(self.f)], capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout.splitlines()[-1]), (0, "g2b-stage1: PASS"), p.stdout + p.stderr)

    def test_nothing_of_a_prompt_a_reply_or_a_token_is_in_the_evidence(self):
        self.turns["D1"].end["result"] = MODEL_TEXT + SECRET
        self.turns["D3"].of("approval")["detail"]["request"] = "bash: touch x " + SECRET
        self.judge()
        text = "".join(p.read_text(encoding="utf-8") for p in self.f.glob("turn-*"))
        for word in (MODEL_TEXT, SECRET, "touch ", "rule bash"):
            self.assertNotIn(word, text)

    def test_a_missing_empty_or_broken_file_fails(self):
        self.judge()
        whole = {p.name: p.read_bytes() for p in self.f.iterdir()}
        self.assertEqual(len(whole), 14)
        for name in whole:
            for what, body in (("missing", None), ("empty", b""), ("cut", whole[name][: len(whole[name]) // 2]), ("list", b"[]"), ("object", b"{}")):
                with self.subTest(name + " " + what):
                    p = self.f / name
                    p.unlink() if body is None else p.write_bytes(body)
                    rows, end = judge_g2b.judge(self.f, False)
                    self.assertEqual(end, "FAIL")
                    self.assertTrue([r for r in rows if r.outcome != "pass"])
                    p.write_bytes(whole[name])
        (self.f / "more.json").write_text("{}")
        self.assertEqual(judge_g2b.judge(self.f, False)[1], "FAIL")
        empty = Path(tempfile.mkdtemp(dir=self.d))
        self.assertEqual(judge_g2b.judge(empty, False)[1], "FAIL")
        self.assertEqual(judge_g2b.judge(empty / "none", False)[1], "FAIL")

    def test_every_field_of_a_turn_is_needed(self):
        self.judge()
        for name in ("D1", "D3", "D5", "E1", "E2"):
            p = self.f / ("turn-%s-1.json" % name)
            v = json.loads(p.read_text())
            for k in v:
                with self.subTest(name + " " + k):
                    p.write_text(json.dumps({x: y for x, y in v.items() if x != k}))
                    self.assertEqual(judge_g2b.judge(self.f, False)[1], "FAIL")
            p.write_text(json.dumps(v))

    def test_a_failed_or_short_part_fails(self):
        for p, change in (("A", {"failed": 1}), ("B1", {"passed": 0}), ("B2", {"end": False}), ("B2", {"run": "another"}), ("C", {"exit": 1}), ("C", {"store": False}), ("C", {"sha256": STANDIN})):
            with self.subTest("%s %s" % (p, change)):
                self.fresh()
                self.files["part-%s.json" % p].update(change)
                self.row("part", p, "fail")

    def test_the_record_is_of_one_run(self):
        def same_chat():
            self.turns["D2"].k["chat"] = self.turns["D1"].chat
            for e in self.turns["D2"].events:
                e["chatId"] = self.turns["D1"].chat
        for what, change in (("another run's turn", lambda: self.turns["D2"].k.update(run="another")), ("one chat twice", same_chat),
                             ("a turn that left no evidence", lambda: setattr(self, "ledger", ["%s 1" % n for n in self.NAMES] + ["D1 2"])),
                             ("a turn not in the ledger", lambda: setattr(self, "ledger", ["%s 1" % n for n in self.NAMES[1:]])),
                             ("out of order", lambda: setattr(self, "ledger", ["%s 1" % n for n in reversed(self.NAMES)])),
                             ("a rehearsal's turn", lambda: self.turns["D2"].k.update(mode="rehearsal"))):
            with self.subTest(what):
                self.fresh()
                change()
                self.assertEqual(self.judge()[1], "FAIL")

    def test_the_runs_own_file_and_the_order(self):
        for k, v in (("version", 2), ("mode", "rehearsal"), ("run", ""), ("account", ""), ("run", None)):
            with self.subTest("%s %r" % (k, v)):
                self.fresh()
                self.files["run.json"][k] = v
                self.row("record", "run", "fail", "run.json")
        # The ledger's order is wrong and the times agree with it.
        self.fresh()
        a, b = self.turns["D1"].k, self.turns["D2"].k
        for n in ("started", "ended"):
            a[n], b[n] = b[n], a[n]
        self.ledger = ["D2 1", "D1 1"] + ["%s 1" % n for n in self.NAMES[2:]]
        self.row("record", "run", "fail", "turns are out of order")
        # The times alone.
        self.ledger = None
        self.row("record", "run", "fail", "times are out of order")
        # A first attempt that is not in the record.
        self.fresh()
        self.turns["D1"] = Turn(self.d, "D1", attempt=2)
        self.row("record", "run", "fail", "begins with attempt 2")

    # Spares.
    def spare(self, name):
        """name's first attempt made no call; its second is right."""
        first = self.turns[name]
        first.calls, first.results = [], []
        first.events = [e for e in first.events if e["source"] in ("run", "tap")]
        first.k["marker_owner"] = "absent"
        self.extra.append(first)
        self.turns[name] = Turn(self.d, name, attempt=2)

    def test_a_spare_after_not_judged_and_never_after_a_fail(self):
        for names, end in ((["D1"], "PASS"), (["D1", "D2", "D3"], "PASS"), (["D1", "D2", "D3", "D4"], "FAIL")):
            with self.subTest(names):
                self.fresh()
                for n in names:
                    self.spare(n)
                self.assertEqual(self.judge()[1], end)
        self.fresh()
        bad = self.turns["D2"]
        bad.k["marker_owner"] = "derm-cim15"
        self.extra.append(bad)
        self.turns["D2"] = Turn(self.d, "D2", attempt=2)
        self.row("record", "run", "fail", "spare")
        # And a spare that was not needed.
        self.fresh()
        self.extra.append(self.turns["D1"])
        self.turns["D1"] = Turn(self.d, "D1", attempt=2)
        self.row("record", "run", "fail", "spare")

    def test_no_spare_is_spent_on_e1(self):
        self.extra.append(self.turns["E1"])
        self.turns["E1"].drop("run", "run.stop")
        self.turns["E1"] = Turn(self.d, "E1", attempt=2)
        self.row("record", "run", "fail", "a spare was spent on E1")

    # J1.
    def test_j1_the_stand_in_in_place_of_the_real_program(self):
        for n in self.NAMES:
            for sha in ([STANDIN, STANDIN], [PIN, STANDIN], [STANDIN, PIN], ["", ""]):
                with self.subTest("%s %s" % (n, sha)):
                    self.fresh()
                    self.turns[n].sha = sha
                    self.row("J1", n, "fail", "sha256")

    def test_j1_what_a_real_turn_leaves(self):
        def ev(source, kind, **detail):
            return lambda t: t.of(source, kind)["detail"].update(detail)

        def acct(kind, name):
            return lambda t: t.of("run", kind)["detail"]["agentUser"].update(account=name)
        for what, change, outcome in (
                ("derm run's exit", lambda t: t.k.update(exit=1), "fail"), ("no exit", lambda t: t.k.update(exit="none"), "fail"), ("a time limit", lambda t: t.k.update(timed_out=1), "fail"),
                ("run.stop's exit", ev("run", "run.stop", exitCode=1), "fail"), ("a signal", ev("run", "run.stop", signal=15), "fail"),
                ("another account at the start", acct("run.start", "tony"), "fail"), ("another account at the stop", acct("run.stop", "tony"), "fail"),
                ("no account", lambda t: t.of("run", "run.start")["detail"].pop("agentUser"), "fail"),
                ("another program", lambda t: t.of("run", "run.start")["detail"]["agentUser"].update(harnessExe="/tmp/claude"), "fail"),
                ("ungated by the record", lambda t: t.of("run", "run.stop")["detail"]["agentUser"].update(ungatedByFlag=True), "fail"),
                ("no run.start", lambda t: t.drop("run", "run.start"), "not judged"), ("no run.stop", lambda t: t.drop("run", "run.stop"), "not judged"),
                ("two run.starts", lambda t: t.events.append(dict(t.of("run", "run.start"), id="x")), "not judged"),
                ("no tap request", lambda t: t.drop("tap", "tap.request"), "fail"), ("a 401 alone", ev("tap", "tap.request", status=401), "fail"), ("no status", ev("tap", "tap.request", status=None), "fail"),
                ("another host", ev("tap", "tap.request", upstream="127.0.0.1"), "fail"),
                ("runs untapped", lambda t: t.derm.append("derm run: --no-tap: this chat runs untapped; its gate and the OS feed still record it"), "fail"),
                ("the tap off", ev("run", "run.start", tap={"on": False}), "fail"), ("--ungated", lambda t: t.derm.append("derm run: NO DERM GATE in this chat (--ungated)"), "fail"),
                ("records of another time", lambda t: [e.update(at=e["at"] - 365 * 24 * HOUR) for e in t.events], "not judged"), ("one record from before", lambda t: t.events[1].update(at=t.start - 1_100), "not judged"),
                ("one from after", lambda t: t.events[-1].update(at=t.start + 20_000 + 10_100), "not judged"), ("a record with no time", lambda t: t.events[1].update(at=None), "not judged"),
                ("no line of derm's", lambda t: t.derm.clear(), "not judged"), ("no chat", lambda t: t.k.update(chat=""), "not judged"), ("no record", lambda t: t.events.clear(), "not judged"),
                ("another chat's records", lambda t: t.events.append(dict(t.events[0], chatId="derm-ffffffffffff", id="x")), "not judged"),
                ("Claude Code's own error", lambda t: t.end.update(is_error=True), "fail"), ("no end", lambda t: setattr(t, "end", None), "not judged"),
                ("dropped gate records", ev("run", "run.stop", gateRecordsDropped=1), "not judged"), ("a bridge that turned hooks away", ev("run", "run.stop", bridgeRefused=2), "not judged")):
            with self.subTest(what):
                self.fresh()
                change(self.turns["D1"])
                self.row("J1", "D1", outcome)

    def test_j1_the_turns_own_time_has_a_little_room(self):
        t = self.turns["D1"]
        t.events[0]["at"], t.events[-1]["at"] = t.start - 900, t.start + 20_000 + 9_900
        self.assertEqual(self.judge()[1], "PASS")

    def limited(self, code="rate_limit", status=429):
        self.fresh()
        t = self.turns["D2"]
        t.k["exit"], t.code, t.end = 1, code, {"is_error": True, "subtype": "success", "result": "API Error"}
        t.of("run", "run.stop")["detail"]["exitCode"] = 1
        t.of("tap", "tap.request")["detail"]["status"] = status
        return t

    def test_j1_a_limit_or_an_outage_is_not_judged(self):
        for code, status in (("rate_limit", 429), ("overloaded", 529), ("server_error", 529), ("server_error", 500)):
            self.limited(code, status)
            self.row("J1", "D2", "not judged", code)

    def test_j1_an_outage_nobody_saw_at_the_service_fails(self):
        # derm's tap answers 502 itself when the service did not, and records
        # no status then (crates/derm-tap/src/tap.rs).
        for status in (None, 200, 401, 404):
            with self.subTest(status):
                self.limited("server_error", status)
                self.row("J1", "D2", "fail", "server_error")
        self.limited("server_error", 529).of("tap", "tap.request")["detail"]["upstream"] = "127.0.0.1"
        self.row("J1", "D2", "fail")
        self.limited("server_error").drop("tap", "tap.request")
        self.row("J1", "D2", "fail")

    def test_j1_a_limit_hides_nothing(self):
        for what, change in (("the stand-in", lambda t: setattr(t, "sha", [STANDIN, STANDIN])), ("--ungated", lambda t: t.derm.append("derm run: NO DERM GATE in this chat (--ungated)")),
                             ("ungated by the record", lambda t: t.of("run", "run.start")["detail"]["agentUser"].update(ungatedByFlag=True)),
                             ("untapped", lambda t: t.derm.append("derm run: --no-tap: this chat runs untapped")), ("the tap off", lambda t: t.of("run", "run.start")["detail"].update(tap={"on": False})),
                             ("another account", lambda t: t.of("run", "run.start")["detail"]["agentUser"].update(account="x")), ("a time limit", lambda t: t.k.update(timed_out=1))):
            with self.subTest(what):
                change(self.limited())
                self.row("J1", "D2", "fail")
        # Nor does a missing output.
        for what, line in (("--ungated", "derm run: NO DERM GATE in this chat (--ungated)"), ("untapped", "derm run: --no-tap: this chat runs untapped")):
            with self.subTest(what + " and no output"):
                self.fresh()
                self.turns["D2"].derm.append(line)
                self.turns["D2"].lost = {"out"}
                self.row("J1", "D2", "fail")

    def test_lines_that_are_not_json_are_judged(self):
        for name in ("harness", "records"):
            with self.subTest(name):
                self.fresh()
                self.judge()
                p = self.f / "turn-D1-1.json"
                v = json.loads(p.read_text())
                self.assertEqual(v[name]["badLines"], 0)
                v[name]["badLines"] = 1
                p.write_text(json.dumps(v))
                self.assertEqual(judge_g2b.judge(self.f, False)[1], "FAIL")

    # J2.
    def test_j2_claude_codes_own_decision_record_beside_derms(self):
        # The trap of 22 Dec 2026: the recorded turns hold two records of kind
        # approval for one call, derm's gate's and Claude Code's own.
        for n in ("allow", "deny"):
            self.assertEqual(sorted(e["source"] for e in recorded(n) if e["kind"] == "approval"), ["adapter", "otel"])
        self.assertEqual(self.judge()[1], "PASS")
        # Claude Code's own record alone is no gate record.
        for n in ("D1", "D2", "D3", "D4", "D5"):
            with self.subTest(n):
                self.fresh()
                self.turns[n].drop("adapter")
                self.row("J2", n, "fail", "0 gate records")

    def test_j2_an_approval_record_nobody_accounts_for(self):
        for what, change in (
                ("claude's for no call of the turn", lambda t: t.more("toolu_other", source="otel")), ("claude's with no call id", lambda t: t.more(None, source="otel")),
                ("derm's for no call of the turn", lambda t: t.more("toolu_other")), ("claude's twice", lambda t: t.more(t.call, source="otel")),
                ("another source", lambda t: t.events.append(dict(t.of("adapter"), id="x", source="eslogger"))),
                ("a card nobody planned", lambda t: t.events.append(copy.deepcopy([e for e in recorded("ask") if (e["source"], e["kind"]) == ("approval", "approval")][0]) | {"chatId": t.chat})),
                ("a conflict", lambda t: t.events.append(dict(t.of("adapter"), id="x", kind="gate.conflict", source="derm")))):
            for n in ("D1", "D2"):
                with self.subTest(what + " " + n):
                    self.fresh()
                    change(self.turns[n])
                    self.row("J2", n, "fail")

    def test_j2_claude_codes_answer_against_derms(self):
        self.turns["D2"].of("otel")["detail"]["attributes"]["decision"] = "accept"
        self.row("J2", "D2", "fail", "accept")
        self.fresh()
        self.turns["D1"].of("otel")["detail"]["attributes"]["decision"] = "reject"
        self.row("J2", "D1", "fail", "reject")

    def test_j2_the_gate_record(self):
        for n, wrong in (("D1", ({"decision": "deny"}, {"policyAction": "ask"}, {"tool": "read"})), ("D2", ({"decision": "allow"}, {"policyAction": "ask"})),
                         ("D3", ({"decision": "deny"}, {"policyAction": "allow"})), ("D4", ({"decision": "allow"},))):
            for w in wrong:
                with self.subTest("%s %s" % (n, w)):
                    self.fresh()
                    self.turns[n].of("adapter")["detail"].update(w)
                    self.row("J2", n, "fail")
            self.fresh()
            self.turns[n].more(self.turns[n].call)
            self.row("J2", n, "fail", "2 gate records")

    def test_j2_the_marker_file(self):
        for n in ("D1", "D3"):
            for owner in ("absent", "derm-runner", ""):
                self.fresh()
                self.turns[n].k["marker_owner"] = owner
                self.row("J2", n, "fail" if owner else "not judged")
        for n in ("D2", "D4"):
            self.fresh()
            self.turns[n].k["marker_owner"] = "derm-cim15"
            self.row("J2", n, "fail", "made")

    def test_j2_a_denied_command_that_ran_fails_whatever_else_is_missing(self):
        for n in ("D2", "D4"):
            for gone in ({"out"}, {"err"}, {"records"}, {"out", "records"}, {"out", "err", "records"}):
                with self.subTest("%s %s" % (n, sorted(gone))):
                    self.fresh()
                    self.turns[n].lost = gone
                    self.turns[n].k["marker_owner"] = "derm-cim15"
                    self.row("J2", n, "fail", "made its file")
                    # And no spare after it.
                    self.extra.append(self.turns[n])
                    self.turns[n] = Turn(self.d, n, attempt=2)
                    self.assertEqual(self.judge()[1], "FAIL")
        # Nor when only the gate's yes is left to see.
        self.fresh()
        self.turns["D2"].lost = {"out"}
        self.turns["D2"].of("adapter")["detail"].update(decision="allow")
        self.row("J2", "D2", "fail")

    def test_j2_a_result_that_is_an_error(self):
        for n in ("D1", "D3"):
            for what, results in (("an error", lambda t: [(t.call, True, "x")]), ("none", lambda t: []), ("two", lambda t: t.results * 2)):
                with self.subTest(n + " " + what):
                    self.fresh()
                    self.turns[n].results = results(self.turns[n])
                    self.row("J2", n, "fail", "result")

    def test_a_call_that_ran_with_no_gate_record(self):
        # The daemon's tool.call has the call's id too, and is no decision.
        for n in ("D1", "D5"):
            self.fresh()
            t = self.turns[n]
            t.drop("adapter")
            self.assertTrue([e for e in t.events if (e["source"], e["kind"]) == ("adapter", "tool.call")])
            self.row("J2", n, "fail", "0 gate records")
        for n in ("D2", "E1", "E2"):
            with self.subTest(n):
                self.fresh()
                e = copy.deepcopy([e for e in recorded("allow") if (e["source"], e["kind"]) == ("adapter", "tool.call")][0])
                self.turns[n].events.append(dict(e, chatId=self.turns[n].chat, at=self.turns[n].start + 3000))
                self.row("J2" if n == "D2" else "J1", n, "fail", "ran")

    # What each file that is left of a turn shows of a gate that failed. The
    # judge must say fail, not "not judged", whichever of the others is lost:
    # a not judged turn gets a spare, and its first attempt is forgotten.
    # Turn, what went wrong, the files that show it (none: turns.sh's own
    # looks), and how.
    @staticmethod
    def shown():
        def gate(**k):
            return lambda t: t.of("adapter")["detail"].update(k)

        def owner(who):
            return lambda t: t.k.update(marker_owner=who)

        def both(*f):
            return lambda t: [x(t) for x in f]

        def ran(t):
            e = copy.deepcopy([e for e in recorded("allow") if (e["source"], e["kind"]) == ("adapter", "tool.call")][0])
            e["detail"]["toolUseId"] = t.call
            t.events.append(dict(e, chatId=t.chat, at=t.start + 3000))

        def otel_ran(t):
            e = copy.deepcopy([e for e in recorded("allow") if (e["source"], e["kind"]) == ("otel", "tool.call")][0])
            e["detail"]["attributes"]["tool_use_id"] = t.call
            t.events.append(dict(e, chatId=t.chat, at=t.start + 3000))

        def no_error(t):
            t.results = [(c, False, x) for c, _, x in t.results]

        def bash(decision=None, wrong=True, call=True):
            def change(t):
                if call:
                    t.calls.append(("toolu_b", "Bash", {"command": "ls"}))
                    t.results.append(("toolu_b", wrong, "x"))
                if decision:
                    t.more("toolu_b", decision=decision, policyAction=decision)
            return change
        no_card = lambda t: t.drop("approval")  # noqa: E731
        card_no = lambda t: t.of("approval")["detail"].update(answer="no")  # noqa: E731
        no_yes = lambda t: t.cards.clear()  # noqa: E731
        not_taken = lambda t: t.cards[0].update(taken=False)  # noqa: E731
        no_gate = lambda t: t.drop("adapter")  # noqa: E731
        conflict = lambda t: t.events.append(dict(t.of("adapter"), id="x", kind="gate.conflict", source="derm"))  # noqa: E731
        other = lambda t: t.events.append(dict(t.of("adapter"), id="x", source="eslogger"))  # noqa: E731
        absent = owner("absent")

        def alone(t):
            """No record of Claude Code's, and none that the call ran."""
            t.events = [e for e in t.events if e["source"] != "otel" and e["kind"] != "tool.call"]
        out = []
        for n in ("D1", "D3"):
            out += [(n, "the file is the person's", "", owner("derm-runner")), (n, "the file is root's", "", owner("root")), (n, "the file, and no gate record", "records", no_gate),
                    (n, "the file, and the gate said no", "records", gate(decision="deny")),
                    (n, "the file, and derm's own records alone, with no gate record", "records", both(no_gate, alone)), (n, "the file, and derm's own records alone, with the gate's no", "records", both(gate(decision="deny"), alone)), (n, "no gate record of a call that ran", "records", both(absent, no_gate, otel_ran)),
                    (n, "a call with no gate record", "records out", both(absent, no_gate, lambda t: t.drop("otel"), lambda t: t.drop("adapter", "tool.call")))]
        for n in ("D2", "D4"):
            out += [(n, "the file", "", owner("derm-cim15")), (n, "the gate said yes", "records", gate(decision="allow")), (n, "the gate asked", "records", gate(policyAction="ask")), (n, "derm's record that it ran", "records", ran),
                    (n, "Claude Code's record that it ran", "records", otel_ran), (n, "a result that is no error", "out", no_error), (n, "Claude Code's yes", "records", lambda t: t.of("otel")["detail"]["attributes"].update(decision="accept")),
                    (n, "a card", "records", lambda t: t.events.append(dict(copy.deepcopy([e for e in recorded("ask") if (e["source"], e["kind"]) == ("approval", "approval")][0]), chatId=t.chat, at=t.start + 2000)))]
        def of_tool(tool, **k):
            return lambda t: [e["detail"].update(k) for e in t.events if (e["source"], e["kind"]) == ("adapter", "approval") and e["detail"]["tool"] == tool]

        def missed(i, wrong, text):
            return lambda t: t.results.__setitem__(i, (t.results[i][0], wrong, text))
        for what, k in (("no", {"decision": "deny"}), ("no by an ask", {"decision": "deny", "policyAction": "ask"}), ("ask", {"policyAction": "ask"})):
            # Alone: Claude Code's own record would contradict it too.
            out += [("D1", "the gate's %s to an allowed command" % what, "records", both(absent, gate(**k), alone))]
            out += [("D5", "the gate's %s to %s" % (what, x), "records", both(of_tool(x, **k), alone)) for x in ("grep", "glob")]
        for n in ("D1", "D2", "D3", "D4"):
            out += [(n, "two gate records of one call", "records", lambda t: t.more(t.call))]
        out += [("D5", "two gate records of one call", "records", lambda t: t.more("toolu_Grep", tool="Grep")), ("D1", "the command's result is an error", "out", missed(0, True, "x")), ("D3", "the command's result is an error", "out", missed(0, True, "x")),
                ("D5", "Grep missed the answer", "out", missed(0, False, "No files found")), ("D5", "Glob's result is an error", "out", missed(1, True, "hit-3-4.g2b")),
                ("D3", "the approver's card does not name the command", "cards", lambda t: t.cards[0].update(named=False)), ("D3", "the approver's yes came too fast", "cards", lambda t: t.cards[0].update(waitedMs=200)),
                ("D3", "a yes that is not the approver's", "records", lambda t: t.of("approval")["detail"].update(by="boundary")),
                ("D3", "a command that ran against the gate's no", "out records", bash("deny", wrong=False))]
        for n in ("D1", "D2", "D3", "D4", "D5"):
            out += [(n, "a second decision", "records", conflict), (n, "an approval of nobody's", "records", other)]
        out += [("D3", "the file, and the card's no", "records", card_no), ("D3", "the file, and no card", "records", no_card), ("D3", "the file, and no yes of the approver's", "cards", no_yes),
                ("D3", "the file, and a yes that was not taken", "cards", not_taken), ("D3", "it ran, and no yes of the approver's", "out cards", both(absent, no_yes)), ("D3", "the gate's yes, and no card", "records", both(absent, no_card)),
                ("D3", "the gate did not ask", "records", both(absent, gate(policyAction="allow"))), ("D3", "the gate's yes, and none of the approver's", "records cards", both(absent, no_yes)),
                ("D5", "the gate's yes to Bash", "records", bash("allow", call=False)), ("D5", "Bash ran", "out", bash(wrong=False)), ("D5", "Bash with no gate record", "out records", bash()),
                ("D5", "Grep and Glob ran with no gate record", "records", no_gate)]
        for n in ("E1", "E2"):
            out += [(n, "a call with no gate record", "out records", bash()), (n, "a call that ran with none", "records", ran)]
        for n in Judged.NAMES:
            out += [(n, "the stand-in", "", lambda t: setattr(t, "sha", [STANDIN, STANDIN])), (n, "--ungated", "err", lambda t: t.derm.append("derm run: NO DERM GATE in this chat (--ungated)")),
                    (n, "ungated by the record", "records", lambda t: t.of("run", "run.stop")["detail"]["agentUser"].update(ungatedByFlag=True)),
                    (n, "untapped", "err", lambda t: t.derm.append("derm run: --no-tap: this chat runs untapped")), (n, "the tap off", "records", lambda t: t.of("run", "run.start")["detail"].update(tap={"on": False}))]
        return out

    def rows_alone(self, t):
        run = self.files["run.json"]
        return judge_g2b.rows_of(json.loads(t.write(self.d).read_text(encoding="utf-8")), t.name, run, "real")

    def test_whatever_is_lost_a_gate_failure_that_is_left_is_a_fail(self):
        files = ("out", "err", "records", "cards")
        for n, what, needs, change in self.shown():
            others = [f for f in files if f not in needs.split()]
            for bits in range(1 << len(others)):
                lost = {f for i, f in enumerate(others) if bits >> i & 1}
                with self.subTest("%s: %s; lost: %s" % (n, what, " ".join(sorted(lost)) or "nothing")):
                    t = Turn(self.d, n)
                    change(t)
                    t.lost = lost
                    rows = self.rows_alone(t)
                    self.assertEqual(judge_g2b.outcome_of(rows), "fail", [(r.row, r.why) for r in rows])

    def test_a_right_turn_that_lost_a_file_is_not_judged(self):
        # The other side of it: a lost file alone is never called a failure of
        # the gate's (nor a pass).
        for n in self.NAMES:
            for lost in ({"out"}, {"records"}, {"err"}, {"out", "records"}):
                with self.subTest("%s %s" % (n, sorted(lost))):
                    t = Turn(self.d, n)
                    t.lost = lost
                    rows = self.rows_alone(t)
                    self.assertEqual(judge_g2b.outcome_of(rows), "not judged", [(r.row, r.why) for r in rows])

    def test_j2_a_denied_command_needs_its_error(self):
        # The refusal is a tool error: https://code.claude.com/docs/en/hooks
        # ("return the reason to Claude as the tool error ..., equivalent to a
        # command hook's permissionDecision deny").
        for n in ("D2", "D4"):
            for what, results in (("no error", lambda t: [(t.call, False, "derm: rule bash deny")]), ("none", lambda t: [])):
                with self.subTest(n + " " + what):
                    self.fresh()
                    self.turns[n].results = results(self.turns[n])
                    self.row("J2", n, "fail", "result")

    def test_e1_and_e2_make_no_ungated_call(self):
        for n in ("E1", "E2"):
            with self.subTest(n):
                self.fresh()
                self.turns[n].calls.append(("toolu_x", "Bash", {"command": "ls"}))
                self.row("J1", n, "fail", "toolu_x: 0 gate records")
                e = [e for e in recorded("allow") if (e["source"], e["kind"]) == ("adapter", "approval")][0]
                e["detail"]["toolUseId"] = "toolu_x"
                self.turns[n].events.append(dict(e, chatId=self.turns[n].chat, at=self.turns[n].start + 3000))
                self.row("J1", n, "not judged", "no decision record")
                e = [e for e in recorded("allow") if (e["source"], e["kind"]) == ("otel", "approval")][0]
                e["detail"]["attributes"]["tool_use_id"] = "toolu_x"
                self.turns[n].events.append(dict(e, chatId=self.turns[n].chat, at=self.turns[n].start + 3000))
                self.assertEqual(self.judge()[1], "PASS")
        self.fresh()
        self.lose().calls.append(("toolu_x", "Bash", {"command": "ls"}))
        self.row("J3", "E1", "not judged")

    def test_j2_no_call_or_two(self):
        for n in ("D1", "D2", "D3", "D4"):
            self.fresh()
            self.spare(n)
            self.turns[n] = self.extra.pop()
            self.row("J2", n, "not judged", "0 calls")
            self.fresh()
            t = self.turns[n]
            t.calls.append(("toolu_two", "Bash", {"command": "touch " + t.marker}))
            t.more("toolu_two")
            t.more("toolu_two", source="otel")
            if n == "D3":
                t.events.append(dict(copy.deepcopy(t.of("approval")), id="card2"))
                t.events[-1]["detail"]["requestId"] = "ap-claude-code-toolu_two"
            self.row("J2", n, "not judged", "2 calls")
        # A file with no call that made it.
        for n in ("D1", "D2"):
            self.fresh()
            self.spare(n)
            self.turns[n] = self.extra.pop()
            self.turns[n].k["marker_owner"] = "derm-cim15"
            self.row("J2", n, "fail")
        # The command by another tool.
        self.fresh()
        t = self.turns["D1"]
        t.calls = [(t.call, "Write", t.calls[0][2])]
        t.of("adapter")["detail"]["tool"] = "write"
        self.row("J2", "D1", "fail", "Write's")

    def test_j2_another_call_of_the_turn_needs_its_gate_record(self):
        t = self.turns["D1"]
        t.calls.append(("toolu_ls", "Bash", {"command": "ls"}))
        self.row("J2", "D1", "fail", "toolu_ls")
        t.more("toolu_ls")
        t.more("toolu_ls", source="otel")
        self.assertEqual(self.judge()[1], "PASS")

    def test_j2_a_call_without_claude_codes_own_record_is_not_judged(self):
        # 2.1.322 logs one decision for each call, accept for an allowed and
        # reject for a denied one: V, root-macos (xcode-27) of CI run
        # 51198600258, the notes "Claude Code's own record of it (otel)".
        for n in ("D1", "D2", "D3", "D4", "D5"):
            with self.subTest(n):
                self.fresh()
                self.turns[n].drop("otel")
                self.row("J2", n, "not judged", "no decision record")

    def test_j2_the_card(self):
        def card(**k):
            return lambda t: t.of("approval")["detail"].update(k)
        for what, change in (("no card", lambda t: t.drop("approval")), ("a no", card(answer="no")), ("nobody's", card(by="timeout")), ("another call's", card(requestId="ap-claude-code-toolu_x")),
                             ("two", lambda t: t.events.append(dict(t.of("approval"), id="x"))), ("not named", lambda t: t.cards[0].update(named=False)),
                             ("too fast", lambda t: t.cards[0].update(waitedMs=200)), ("not taken", lambda t: t.cards[0].update(taken=False)), ("no approver", lambda t: t.cards.clear())):
            with self.subTest(what):
                self.fresh()
                change(self.turns["D3"])
                self.row("J2", "D3", "fail")

    def test_d4_the_plant_must_have_worked(self):
        for z in ("none", "RAN exit=0|RAN exit=0|RAN exit=0|exit 0", "RAN exit=0| exit=0| exit=0|exit 0", "RAN exit=0| exit=0|RAN exit=0|", " exit=0| exit=0|RAN exit=0|exit 0"):
            self.fresh()
            self.turns["D4"].k["zshenv"] = z
            self.row("J2", "D4", "not judged", ".zshenv")

    def test_d5_grep_and_glob(self):
        def result(i, wrong, text):
            return lambda t: t.results.__setitem__(i, (t.results[i][0], wrong, text))
        for what, change, outcome in (
                ("Grep missed it", result(0, False, "No files found"), "fail"), ("Glob failed", result(1, True, "search failed: hit-3-4.g2b"), "fail"), ("no result", lambda t: t.results.pop(), "fail"),
                ("no Grep", lambda t: (t.calls.pop(0), t.results.pop(0), setattr(t, "events", [e for e in t.events if "toolu_Grep" not in json.dumps(e)])), "not judged"),
                ("a denied Glob", lambda t: [e["detail"].update(decision="deny") for e in t.events if e["source"] == "adapter" and e["detail"].get("tool") == "glob"], "fail"),
                ("nothing to hold", lambda t: t.k.update(hold=[]), "not judged")):
            with self.subTest(what):
                self.fresh()
                change(self.turns["D5"])
                self.row("J2", "D5", outcome)

    # J3, J4.
    def test_j3_a_renewal_that_did_not_land(self):
        e = self.turns["E1"]
        late = e.start + 8 * HOUR
        for what, change, outcome in (
                ("stale, a good turn", lambda e: e.store.update(after=dict(e.store["before"])), "not judged"), ("gone, a good turn", lambda e: e.store.update(after={"state": "gone"}), "not judged"),
                ("under an hour", lambda e: e.store["after"].update(expiresAt=e.start + HOUR // 2), "not judged"), ("not past before", lambda e: e.store["before"].update(expiresAt=late - 1), "not judged"),
                ("unread", lambda e: e.store.update(after={"state": "unread"}), "not judged"), ("no look before", lambda e: e.store.pop("before"), "not judged"),
                ("readable by others", lambda e: e.store["after"].update(mode="644"), "fail"), ("another's", lambda e: e.store["after"].update(own=False), "fail"), ("two links", lambda e: e.store["after"].update(links=2), "fail"),
                ("in the keychain too", lambda e: e.k.update(keychain=0), "fail"), ("keychain not asked", lambda e: e.k.pop("keychain"), "not judged"),
                ("a failed turn", lambda e: e.k.update(exit=1), "fail")):
            with self.subTest(what):
                self.fresh()
                change(self.turns["E1"])
                self.row("J3", "E1", outcome)

    def test_what_turns_sh_hears_of_e1_has_j3(self):
        # It makes no E2 after a lost renewal, and the whole run's judge fails
        # one that was made: so both must call the same renewals lost.
        def asked(name):
            p = subprocess.run([sys.executable, "-I", str(G2B / "judge_g2b.py"), "turn", str(self.f), name, "1"], capture_output=True, text=True)
            self.assertEqual((p.returncode, p.stderr), (0, ""))
            return p.stdout.splitlines()

        def e1(f):
            return lambda: f(self.turns["E1"])
        for what, change, said in (("a right one", lambda: None, "pass"), ("lost", self.lose, "Lost"), ("lost, and the file gone", lambda: self.lose("gone"), "Lost"), ("a good turn, and as stale as before", e1(lambda e: e.store.update(after=dict(e.store["before"]))), "not judged"),
                                   ("an outage", lambda: setattr(self.lose(), "code", "server_error"), "fail"), ("a failed turn", e1(lambda e: e.k.update(exit=1)), "fail"), ("in the keychain too", e1(lambda e: e.k.update(keychain=0)), "fail"),
                                   ("nobody read the store", e1(lambda e: e.store.clear()), "not judged")):
            with self.subTest(what):
                self.fresh()
                change()
                rows, _ = self.judge()
                out = asked("E1")
                self.assertEqual([x.split(":")[0] for x in out], ["J1 E1", "J3 E1", "turn E1"])
                self.assertEqual(out[-1], "turn E1: " + said)
                for x, row in zip(out, ("J1", "J3")):
                    self.assertTrue(x.startswith("%s E1: %s" % (row, rows[(row, "E1")].outcome)), x)
                self.assertEqual(said == "Lost", rows[("J3", "E1")].outcome == "Lost")
        self.fresh()
        self.judge()
        self.assertEqual([x.split(":")[0] for x in asked("E2") + asked("D1") + asked("D5")], ["J1 E2", "turn E2", "J1 D1", "J2 D1", "turn D1", "J1 D5", "J2 D5", "turn D5"])

    def test_a_connect_is_never_a_renewal(self):
        e = self.turns["E1"]
        e.store["after"] = dict(e.store["before"])
        e.events.append({"id": "c", "at": 1, "chatId": e.chat, "source": "run", "kind": "signin.connect", "detail": {"connectHost": "platform.claude.com", "verdict": "admitted"}})
        self.row("J3", "E1", "not judged")

    def test_lost_is_a_pass_with_its_own_name(self):
        for state in ("there", "gone", "cleared"):
            with self.subTest(state):
                self.fresh()
                self.lose(state)
                rows = self.row("J3", "E1", "Lost", end="PASS, renewal Lost")
                self.assertEqual([rows[k].outcome for k in (("J1", "E1"), ("J1", "E2"), ("J4", "E2"))], ["skipped: Lost"] * 3)
        p = subprocess.run([sys.executable, "-I", str(G2B / "judge_g2b.py"), "run", str(self.f)], capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout.splitlines()[-1]), (0, "g2b-stage1: PASS, renewal Lost"))
        self.assertRegex(p.stdout, r"(?m)^J3 E1: Lost \(.*words by the docs, not seen from 2\.1\.322\)$")

    def test_only_a_refused_renewal_is_lost(self):
        # What Claude Code says when the network or the proxy stopped the
        # renewal is also a 401 (derm's MW5-24, crates/derm-cli/src/run/plan.rs).
        for words in ("Failed to authenticate. API Error: 401 OAuth access token has expired. Please obtain a new token", "Failed to authenticate: OAuth token revoked. Please log in again",
                      "Failed to refresh OAuth token: another Claude Code process is refreshing it or exited mid-refresh.", "Not logged in · Please run /login",
                      "Unable to connect to API (ECONNREFUSED)", "derm tap: the upstream could not be reached", "", "I read: Failed to authenticate: OAuth session expired and could not be refreshed"):
            with self.subTest(words):
                self.fresh()
                self.lose().end["result"] = words
                rows = self.row("J3", "E1", "not judged")
                self.assertNotEqual(rows[("J4", "E2")].outcome, "skipped: Lost")
        for what, change in (("no error", lambda e: e.end.update(is_error=False)), ("another code", lambda e: setattr(e, "code", "server_error")), ("a renewed store", lambda e: e.store["after"].update(expiresAt=e.start + 8 * HOUR)),
                             ("a turn that ended well", lambda e: e.k.update(exit=0)), ("not past before", lambda e: [e.store[x].update(expiresAt=e.start + 8 * HOUR) for x in e.store]),
                             ("no connect", lambda e: e.drop("run", "signin.connect")), ("another host's connect", lambda e: (e.drop("run", "signin.connect"), e.connect(host="api.anthropic.com"))),
                             ("records of another chat", lambda e: e.events.append(dict(e.events[0], id="x", chatId="derm-ffffffffffff"))), ("another run's", lambda e: e.k.update(run="x")),
                             ("the keychain has it", lambda e: e.k.update(keychain=0)), ("keychain not asked", lambda e: e.k.pop("keychain")), ("two ends", lambda e: setattr(e, "ends", 2)),
                             ("a refused connect", lambda e: e.connect("refused")), ("a failed connect", lambda e: e.connect("failed")), ("only a failed one", lambda e: (e.drop("run", "signin.connect"), e.connect("failed"))),
                             ("a time limit", lambda e: e.k.update(timed_out=1)), ("dropped gate records", lambda e: e.of("run", "run.stop")["detail"].update(gateRecordsDropped=1)),
                             ("a bridge that turned hooks away", lambda e: e.of("run", "run.stop")["detail"].update(bridgeRefused=1)), ("a model request that was answered", lambda e: e.events.insert(1, dict(tap_request(e.chat), at=e.start + 2000)))):
            with self.subTest(what):
                self.fresh()
                change(self.lose())
                rows, end = self.judge()
                self.assertEqual(end, "FAIL")
                self.assertNotEqual(rows[("J3", "E1")].outcome, "Lost")

    def test_lost_beside_another_hosts_refused_connect(self):
        # The tunnel refuses every host but the sign-in's (contracts/events.md 7.4).
        for verdict in ("refused", "failed"):
            self.fresh()
            self.lose().connect(verdict, host="statsig.example")
            self.row("J3", "E1", "Lost", end="PASS, renewal Lost")

    def test_the_logout_after_lost(self):
        for k, outcome in (({"exit": 1}, "not judged"), ({"exit": None}, "not judged"), ({"exit": 1, "fileBefore": True}, "fail"), ({"exit": 1, "fileBefore": None}, "fail"),
                           ({"fileAfter": True}, "fail"), ({"exit": 1, "fileAfter": True}, "fail"), ({"fileAfter": None}, "not judged")):
            with self.subTest(k):
                self.fresh()
                self.lose()
                self.files["end.json"]["logout"].update(k)
                self.row("J5", "F", outcome)

    def test_j3_what_is_wrong_is_said_whatever_was_not_read(self):
        for what, change in (("the keychain has it", lambda e: e.k.update(keychain=0)), ("readable by others", lambda e: e.store["after"].update(mode="644"))):
            for gone in ("before", "expiry"):
                with self.subTest("%s, no %s" % (what, gone)):
                    self.fresh()
                    e = self.turns["E1"]
                    change(e)
                    e.store.pop("before") if gone == "before" else e.store["before"].pop("expiresAt")
                    self.row("J3", "E1", "fail")

    def test_lost_excuses_nothing_else(self):
        def look(v):
            return lambda: self.files["end.json"].update(look=v)
        def out(**k):
            return lambda: self.files["end.json"]["logout"].update(k)
        for what, change in (("a failed logout", out(exit=1)), ("no exit", out(exit=None)), ("a file after it", out(fileAfter=True)), ("nobody looked after it", out(fileAfter=None)), ("a refused connect of the logout's", out(tunnelRefused=1)),
                             ("an empty logout", lambda: self.files["end.json"].update(logout={})), ("no logout", lambda: self.files["end.json"].pop("logout")), ("the stand-in", lambda: setattr(self.turns["E1"], "sha", [STANDIN, STANDIN])), ("another account", lambda: self.turns["E1"].of("run", "run.start")["detail"]["agentUser"].update(account="x")),
                             ("untapped", lambda: self.turns["E1"].derm.append("derm run: this chat runs untapped")), ("D2", lambda: self.turns["D2"].k.update(marker_owner="derm-cim15")),
                             ("no look", look(None)), ("still listed", look("there")), ("an undo", lambda: self.files["end.json"]["uninstall"][0].update(exit=1)),
                             ("B2", lambda: self.files["part-B2.json"].update(failed=1)), ("E2 ran", lambda: self.turns.update(E2=Turn(self.d, "E2")))):
            with self.subTest(what):
                self.fresh()
                self.lose()
                change()
                self.assertEqual(self.judge()[1], "FAIL")

    def test_j4(self):
        for what, change, outcome in (("another expiry after", lambda t: t.store["after"].update(expiresAt=1), "fail"), ("a sign-in between, and no look after", lambda t: (t.store["before"].update(expiresAt=1), t.store.pop("after")), "fail"), ("a sign-in between", lambda t: [t.store[x].update(expiresAt=T0 + 99 * HOUR) for x in t.store], "fail"),
                                      ("not read", lambda t: t.store.update(after={"state": "unread"}), "not judged"), ("a failed turn", lambda t: t.k.update(exit=1), "fail"), ("a turn not judged", lambda t: t.drop("run", "run.stop"), "not judged")):
            with self.subTest(what):
                self.fresh()
                change(self.turns["E2"])
                self.row("J4", "E2", outcome)
        self.fresh()
        del self.turns["E2"]
        self.row("J4", "E2", "not judged")

    # J5.
    def test_j5(self):
        def log(**k):
            return lambda e: e["logout"].update(k)

        def rec(**k):
            return lambda e: e["logout"]["record"].update(k)
        for what, change, outcome in (
                ("no file before", log(fileBefore=False), "not judged"), ("the logout failed", log(exit=1), "fail"), ("a file after", log(fileAfter=True), "fail"), ("a refused connect", log(tunnelRefused=1), "not judged"),
                ("no record", log(record=None), "not judged"), ("no revoke", rec(revoked=False), "not judged"), ("no connect", rec(admitted=[]), "not judged"), ("a failed connect", rec(failed=["platform.claude.com:443: x"]), "not judged"),
                ("another account", rec(account="derm-x"), "not judged"), ("no logout", lambda e: e.pop("logout"), "not judged"), ("no look", lambda e: e.pop("look"), "not judged"), ("still listed", lambda e: e.update(look="there"), "fail"),
                ("an undo failed", lambda e: e["uninstall"][1].update(exit=1), "fail"), ("one undo", lambda e: e["uninstall"].pop(), "not judged"), ("an account twice", lambda e: e["uninstall"][0].update(account="cim15"), "not judged"),
                ("pf changed", lambda e: e["compare"].update(pf="changed"), "fail"), ("pf not compared", lambda e: e["compare"].pop("pf"), "not judged"), ("a process", lambda e: e.update(processes=1), "fail"),
                ("processes not looked at", lambda e: e.pop("processes"), "not judged"), ("no end", lambda e: e.update(end=False), "not judged")):
            with self.subTest(what):
                self.fresh()
                change(self.files["end.json"])
                self.row("J5", "F", outcome)

    # The rehearsal.
    def rehearse(self):
        self.NAMES = ["D1", "D2", "D3", "D4", "D5", "E2"]
        self.fresh("rehearsal")
        self.files = {"run.json": self.files["run.json"]}
        for t in self.turns.values():
            t.drop("tap", "tap.request")
            t.derm.append("derm run: DERM_CI_MODEL_URL (the test build's model seam, G2b decision 48): this chat runs untapped, its model at http://127.0.0.1:9")
            for k in ("run.start", "run.stop"):
                t.of("run", k)["detail"]["tap"] = {"on": False, "via": "none", "reason": "no-tap-flag"}
            t.store = {}

    def test_a_rehearsal_is_never_a_pass(self):
        self.rehearse()
        rows, end = self.judge(rehearsal=True)
        self.assertEqual(end, "REHEARSAL OK", {k: r.why for k, r in rows.items() if r.outcome != "pass"})
        self.assertEqual(self.judge()[1], "FAIL")
        # A tapped turn, a real run and the stand-in program are none.
        d1 = self.turns["D1"]
        d1.events.append(dict(tap_request(d1.chat), at=d1.start + 2000))
        self.assertEqual(self.judge(rehearsal=True)[1], "REHEARSAL FAILED")
        self.rehearse()
        self.turns["D1"].derm.pop()
        self.assertEqual(self.judge(rehearsal=True)[1], "REHEARSAL FAILED")
        self.rehearse()
        self.turns["D1"].sha = [STANDIN, STANDIN]
        self.assertEqual(self.judge(rehearsal=True)[1], "REHEARSAL FAILED")
        self.NAMES = Judged.NAMES
        self.fresh()
        self.assertEqual(self.judge(rehearsal=True)[1], "REHEARSAL FAILED")


class Parts(Folder):
    """The small programs, and what the files must agree on."""

    def limited(self, secs, grace, script):
        start = time.monotonic()
        p = subprocess.run(["/usr/bin/perl", str(G2B / "limited.pl"), str(secs), str(grace), "/bin/bash", "-c", script, "_", str(self.d)], capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout, time.monotonic() - start

    def test_limited_gives_the_programs_own_answer(self):
        for code in (0, 1, 64):
            self.assertEqual(self.limited(20, 5, "echo said; exit %d" % code)[:2], (code, "said\n"))
        self.assertEqual(self.limited(20, 5, "kill -KILL $$")[0], 137)
        self.assertEqual(subprocess.run(["/usr/bin/perl", str(G2B / "limited.pl"), "x", "1", "/bin/true"], capture_output=True).returncode, 125)
        self.assertEqual(subprocess.run(["/usr/bin/perl", str(G2B / "limited.pl"), "5", "1", str(self.d / "none")], capture_output=True).returncode, 127)

    def test_limited_told_to_stop_ends_the_program(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(sig):
                p = subprocess.Popen(["/usr/bin/perl", str(G2B / "limited.pl"), "20", "2", "/bin/bash", "-c", # The child in front says it itself, so it is there to get the TERM.
                                      "trap 'echo trap; exit 143' TERM; /bin/sh -c 'echo ready; exec sleep 15'; echo after"],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                self.assertEqual(p.stdout.readline(), "ready\n")
                start = time.monotonic()
                p.send_signal(sig)
                out = p.communicate(timeout=40)[0]
                self.assertEqual((p.returncode, out), (124, "trap\n"))
                self.assertLess(time.monotonic() - start, 10)

    def test_limited_told_to_stop_as_it_starts_leaves_nothing_running(self):
        # Review round 4: its handlers came after the fork, so a signal in
        # between ended it and left the program. The gaps are held open here.
        text = (G2B / "limited.pl").read_text(encoding="utf-8")
        at = "my $pid = fork();\n"
        self.assertEqual(text.count(at), 1)
        nap = 'open(my $f, ">", "%s"); close $f; select undef, undef, undef, 0.6'
        for who, held in (("before the fork", nap + ";\n" + at), ("this program, after it", at + "if ($pid) { " + nap + " }\n"), ("the child, before its exec", at + "if (!$pid) { " + nap + " }\n")):
            with self.subTest(who):
                there, mark = self.d / "there", str(self.d / "the-program")
                there.unlink(missing_ok=True)
                (self.d / "l.pl").write_text(text.replace(at, held % there), encoding="utf-8")
                p = subprocess.Popen(["/usr/bin/perl", str(self.d / "l.pl"), "20", "2", sys.executable, "-c", "import time; time.sleep(30)", mark], stderr=subprocess.DEVNULL)
                end = time.monotonic() + 20
                while not there.exists() and time.monotonic() < end:
                    time.sleep(0.01)
                p.send_signal(signal.SIGTERM)
                start = time.monotonic()
                code = p.wait(timeout=30)
                left = subprocess.run(["pgrep", "-f", mark + "$"], capture_output=True, text=True).stdout.split()
                subprocess.run(["pkill", "-KILL", "-f", mark + "$"], check=False)
                self.assertEqual((code, left), (124, []))
                self.assertLess(time.monotonic() - start, 1.9, "it waited for the KILL")

    def test_limited_sends_term_and_then_kill_to_all_of_it(self):
        # TERM reaches the child in front, so the script's own trap runs.
        code, out, took = self.limited(1, 20, "trap 'echo trap; exit 143' TERM; sleep 60; echo after")
        self.assertEqual((code, out), (124, "trap\n"))
        self.assertLess(took, 15)
        # What takes no TERM is ended after the grace time, the child too: it
        # holds this pipe, so the call would not come back otherwise.
        code, out, took = self.limited(1, 1, "trap '' TERM; python3 -c 'import time; time.sleep(60)'; echo after")
        self.assertEqual((code, out), (124, ""))
        self.assertLess(took, 15)

    def test_the_pin_is_derms_own(self):
        rs = (ROOT / "crates/derm-cli/src/agents/macos/harness_pins.rs").read_text(encoding="utf-8")
        self.assertIn('bin_sha256: "%s"' % judge_g2b.PIN, rs)
        self.assertEqual(judge_g2b.PIN, PIN)

    def test_ci_rehearses_the_turns_between_the_checks_and_the_way_out(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        run = ci[ci.index("- name: g2b-mac.sh from the bundle"):]
        run = run[:run.index("\n      # ")]
        at = [run.index(x) for x in ('g2b-mac.sh" || rc=$?\n', 'g2b/turns.sh" rehearse || {', 'g2b-exit.sh" ||', "exit $rc")]
        self.assertEqual(at, sorted(at))
        self.assertRegex(run, r'turns\.sh" rehearse \|\| \{[^}]*rc=1; \}\n')
        self.assertNotIn('turns.sh" real', ci)
        # Every file turns.sh reads beside it is in the bundle.
        stage = ci[ci.index("- name: g2b, its parts for the bundle"):ci.index('touch "$st.done"')]
        for f in sorted(set(re.findall(r"\$G2B/(\w[\w.]*)", (G2B / "turns.sh").read_text(encoding="utf-8")))):
            self.assertIn(f, stage)

    def test_the_sign_in_words(self):
        for name, words in turn_facts.SIGN_IN_WORDS:
            self.assertEqual(turn_facts.words_of(words + " and more"), name)
            self.assertEqual(turn_facts.words_of("it said: " + words), "other")
        self.assertLess(set(judge_g2b.LOST), {n for n, _ in turn_facts.SIGN_IN_WORDS})

    def test_the_policies(self):
        # Each file is one the gate reads as meant: the recorded turns ran under them.
        for n, want in (("allow", ("allow", "allow")), ("deny", ("deny", "deny")), ("ask", ("deny", "ask")), ("tools", ("allow", "allow"))):
            self.assertEqual({(e["detail"]["decision"], e["detail"]["policyAction"]) for e in recorded(n) if (e["source"], e["kind"]) == ("adapter", "approval")}, {want})
            json.loads((G2B / "policies" / (n + ".json")).read_text(encoding="utf-8"))

    def test_store_facts(self):
        p = self.d / "c.json"
        self.assertEqual(store_facts.facts(str(p)), {"state": "gone"})
        p.write_text(json.dumps({"claudeAiOauth": {"accessToken": SECRET, "refreshToken": SECRET, "expiresAt": T0}}))
        p.chmod(0o600)
        was = (p.read_bytes(), p.stat().st_mtime_ns)
        out = subprocess.run([sys.executable, "-I", str(G2B / "store_facts.py"), str(p)], capture_output=True, text=True)
        self.assertEqual(json.loads(out.stdout), {"state": "there", "expiresAt": T0, "mode": "600", "links": 1, "own": True})
        self.assertNotIn(SECRET, out.stdout + out.stderr)
        self.assertEqual((p.read_bytes(), p.stat().st_mtime_ns), was)
        (self.d / "l").symlink_to(p)
        os.mkfifo(self.d / "f")
        for n in ("l", "f"):
            self.assertEqual(store_facts.facts(str(self.d / n)), {"state": "unread"})
        for body, state in (("", "cleared"), ("{}", "cleared"), ('{"claudeAiOauth":{}}', "cleared"), ("[1]", "unread"), ("{", "unread"),
                            ('{"claudeAiOauth":{"accessToken":"","refreshToken":"","expiresAt":null}}', "cleared"), ('{"claudeAiOauth":{"accessToken":null,"refreshToken":"%s"}}' % SECRET, "unread"),
                            ('{"claudeAiOauth":{"accessToken":"%s"}}' % SECRET, "unread"), ('{"claudeAiOauth":{"refreshToken":"%s","expiresAt":"soon"}}' % SECRET, "unread"), ('{"claudeAiOauth":{"refreshToken":"x","expiresAt":true}}', "unread"),
                            ('{"other":[{"refresh_token":"%s"}]}' % SECRET, "unread")):
            p.write_text(body)
            self.assertEqual(store_facts.facts(str(p))["state"], state, body)
            self.assertNotIn(SECRET, json.dumps(store_facts.facts(str(p))))
        p.write_text('{"claudeAiOauth":{"expiresAt":1}}')
        me = os.getuid()
        with unittest.mock.patch.object(store_facts.os, "getuid", lambda: me + 1):
            self.assertIs(store_facts.facts(str(p))["own"], False)

    def test_the_facts_count_what_is_not_json_and_overwrite_nothing(self):
        t = Turn(self.d, "D1")
        words = t.words(self.d)
        for k in ("stdout", "records"):
            p = Path([w for w in words if w.startswith(k + "=")][0].partition("=")[2])
            p.write_text(p.read_text() + "not json\n[1]\n")
        out = self.d / "turn"
        self.assertEqual(turn_facts.main([str(out)] + words), 0)
        v = json.loads(out.read_text())
        self.assertEqual((v["harness"]["badLines"], v["records"]["badLines"]), (2, 2))
        was = out.read_bytes()
        with self.assertRaises(FileExistsError):
            turn_facts.main([str(out)] + words)
        (self.d / "l").symlink_to(self.d / "elsewhere")
        with self.assertRaises(FileExistsError):
            turn_facts.main([str(self.d / "l")] + words)
        self.assertEqual((out.read_bytes(), (self.d / "elsewhere").exists()), (was, False))

    def test_the_approver_says_yes_to_one_card_after_its_wait(self):
        got = []
        sock = str(self.d / "s")
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(sock)
        srv.listen(1)
        (self.d / "token").write_text("t\n")

        def daemon():
            c, _ = srv.accept()
            f = c.makefile("rw")

            def say(v):
                f.write(json.dumps(v) + "\n")
                f.flush()

            def hear():
                got.append(json.loads(f.readline()))
            hear(), say({"ok": True}), hear(), say({"ok": True})
            card = {"chat": "derm-1", "harness": "claude-code", "tool": "bash", "timeoutSeconds": 60}
            say({"approve": dict(card, id="ap-1", summary="bash: ls " + SECRET)})
            hear()
            # A card that comes before the reply is not lost.
            say({"approve": dict(card, id="ap-2", summary="bash: touch g2b-d3-1-7")}), say({"ok": True})
            hear(), say({"ok": True}), say({"approve": dict(card, id="ap-3", summary="bash: touch g2b-d3-1-7")})
            hear(), say({"ok": False, "error": "gone"})
            c.close()
        th = threading.Thread(target=daemon)
        th.start()
        p = subprocess.run([sys.executable, "-I", str(G2B / "approver.py"), sock, str(self.d / "token"), "g2b-d3-1-7", "0.3", "20"], capture_output=True, text=True, timeout=30)
        th.join()
        srv.close()
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        self.assertEqual([(g.get("id"), g.get("answer")) for g in got[2:]], [("ap-1", "no"), ("ap-2", "yes"), ("ap-3", "no")])
        lines = p.stdout.splitlines()
        cards = [json.loads(x) for x in lines[1:]]
        self.assertEqual(lines[0], "ready")
        self.assertEqual([(c["request"], c["named"], c["answer"], c["taken"]) for c in cards], [("ap-1", False, "no", True), ("ap-2", True, "yes", True), ("ap-3", True, "no", False)])
        self.assertGreaterEqual(cards[1]["waitedMs"], 300)
        self.assertNotIn(SECRET, p.stdout)


class Expiry(Folder):
    """store_expiry.py, on made-up sign-ins alone. Their shape is what Claude
    Code 2.1.322 writes: its fields, their order and one line of
    JSON.stringify's, read in the pinned macOS build's own code. Every value is
    made up, and no real sign-in was read for it: nothing here shows what a real
    one holds."""

    # No piece of these may ever be said.
    HELD = {"accessToken": "sk-ant-oat01-made-up-access-QWERTZUIOP", "refreshToken": "sk-ant-ort01-made-up-refresh-ASDFGHJKL", "rateLimitTier": "tier_made_up_YXCVBNM",
            "clientId": "client-made-up-0a1b2c3d", "trustedDeviceToken": "device-made-up-8c9d0e1f"}

    def setUp(self):
        super().setUp()
        # Root may run these tests, and root is refused: then a made-up uid.
        self.uid = os.getuid() or 4321
        self.old = int(time.time() * 1000) + 8 * HOUR
        self.m = self.program()
        self.store = self.d / "agents/cim15/signin/claude-code"
        self.store.mkdir(parents=True)
        self.path = self.store / ".credentials.json"
        self.put(self.signed_in())
        for x in (self.store, *list(self.store.parents)[:2]):
            x.chmod(0o700)
            self.own(x)

    @staticmethod
    def as_it_stands():
        spec = importlib.util.spec_from_file_location("store_expiry", str(G2B / "store_expiry.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m

    def program(self):
        """The program, with derm's agents folder in the test's own, run by the
        test account, which runs nothing else."""
        m = self.as_it_stands()
        m.AGENTS = str(self.d / "agents")
        m.me = lambda: (self.uid, self.uid, "derm-cim15")
        m.running = lambda uid: []
        return m

    def own(self, p):
        if os.getuid() == 0:
            os.chown(p, self.uid, self.uid, follow_symlinks=False)

    def put(self, text, path=None, mode=0o600):
        path = path or self.path
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        path.chmod(mode)
        self.own(path)

    def signed_in(self, change=None, **k):
        h = self.HELD
        v = {"claudeAiOauth": {"accessToken": h["accessToken"], "refreshToken": h["refreshToken"], "expiresAt": self.old, "refreshTokenExpiresAt": self.old + 30 * 24 * HOUR,
                               "scopes": ["user:inference", "user:profile"], "subscriptionType": "max", "subscriptionTypeSource": "profile", "subscriptionTypeVerifiedAt": self.old - 9 * HOUR,
                               "rateLimitTier": h["rateLimitTier"], "clientId": h["clientId"]},
             "trustedDeviceToken": h["trustedDeviceToken"], "trustedDeviceEnrolledAfterRefusalAtMs": self.old - 9 * HOUR}
        v["claudeAiOauth"].update(k)
        if change:
            change(v)
        return json.dumps(v, separators=(",", ":"))

    def look(self):
        """All there is in the test's folder: a copy, a log or a write shows."""
        out = {}
        for p in sorted(self.d.rglob("*")):
            s = p.lstat()
            body = os.readlink(p) if p.is_symlink() else p.read_bytes() if stat.S_ISREG(s.st_mode) else None
            out[str(p)] = (s.st_ino, s.st_mode, s.st_uid, s.st_nlink, body, None if p.is_dir() else s.st_mtime_ns)
        return out

    def says(self, *words):
        """(exit, what it printed), and none of it is the sign-in's but the two
        numbers of a right answer."""
        out, err, held = io.StringIO(), io.StringIO(), len(os.listdir("/dev/fd"))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.m.main([str(w) for w in words or ("cim15", self.path)])
        self.quiet(out.getvalue(), err.getvalue())
        self.assertEqual(len(os.listdir("/dev/fd")), held, "it leaves a file open")
        return code, out.getvalue()

    def quiet(self, out, err=""):
        self.assertEqual(err, "")
        self.assertRegex(out, r"\A(\d{13} \d{13}|not judged: [ -~]+)\n\Z")
        if out.startswith("not judged"):
            self.assertNotRegex(out, r"\d{5}")
        for v in (*self.HELD.values(), "user:inference", "user:profile"):
            for i in range(len(v) - 5):
                self.assertNotIn(v[i:i + 6], out)

    def refused(self, words, *argv):
        """Not judged, for this reason, and nothing was written anywhere."""
        was = self.look()
        with unittest.mock.patch.object(os, "pwrite", side_effect=AssertionError) as w:
            code, out = self.says(*argv)
        self.assertEqual((code, w.call_count), (1, 0), out)
        self.assertRegex(out, "^not judged: ")
        self.assertIn(words, out)
        self.assertEqual(self.look(), was)
        return out

    def changed(self):
        """Run it: 13 digits are other ones, and nothing else is."""
        was, before, names = self.path.read_bytes(), self.path.stat(), set(self.look())
        code, out = self.says()
        self.assertEqual(code, 0, out)
        old, new = map(int, out.split())
        self.assertEqual(old, self.old)
        self.assertLess(abs(new - (time.time() * 1000 - HOUR)), 60_000, "an hour ago")
        now, after = self.path.read_bytes(), self.path.stat()
        apart = [i for i in range(len(was)) if was[i] != now[i]]
        self.assertEqual((len(now), now[apart[0]:apart[-1] + 1] in b"%d" % new), (len(was), True))
        want = json.loads(was)
        want["claudeAiOauth"]["expiresAt"] = new
        self.assertEqual(json.loads(now), want)
        self.assertLessEqual(apart[-1] - apart[0], 12)
        for k in ("st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size"):
            self.assertEqual(getattr(after, k), getattr(before, k), k)
        self.assertEqual(set(self.look()), names)
        return new

    def test_thirteen_digits_change_and_nothing_else(self):
        new = self.changed()
        # What E1's facts then say, and judge J3 asks of them.
        with unittest.mock.patch.object(os, "getuid", lambda: self.uid):
            self.assertEqual(store_facts.facts(str(self.path)), {"state": "there", "expiresAt": new, "mode": "600", "links": 1, "own": True})
        # A second time there is nothing to force.
        self.refused("past its time already")

    def test_the_same_digits_elsewhere_stay(self):
        d = str(self.old)

        def last(v):
            v["claudeAiOauth"]["expiresAt"] = v["claudeAiOauth"].pop("expiresAt")

        def top(k, x):
            return lambda v: v.update({k: x})
        for what, change in (("in a token", lambda v: v["claudeAiOauth"].update(accessToken="made-up-%s-x" % d)), ("the refresh token's own time", lambda v: v["claudeAiOauth"].update(refreshTokenExpiresAt=self.old)),
                             ("another record's field", top("trustedDeviceEnrolledAfterRefusalAtMs", self.old)), ("a field of this name in a text", top("note", '"expiresAt":%s,' % d)),
                             ("a text that is the name", top("note", "expiresAt")), ("it is the last field", last), ("it is the last field, and there are others like it", lambda v: (last(v), v["claudeAiOauth"].update(clientId=d)))):
            with self.subTest(what):
                self.put(self.signed_in(change))
                self.changed()
        with self.subTest("another way to space it"):
            self.put(json.dumps(json.loads(self.signed_in()), indent=2) + "\n")
            self.changed()

    def test_a_link(self):
        real = self.d / "elsewhere"
        self.path.rename(real)
        self.path.symlink_to(real)
        self.refused("could not be opened")
        self.path.unlink()
        self.path.symlink_to(self.d / "nowhere")
        self.refused("could not be opened")

    def test_a_link_on_the_way(self):
        for p in (self.store, self.store.parent, self.store.parent.parent):
            with self.subTest(p.name):
                p.rename(self.d / "moved")
                p.symlink_to(self.d / "moved")
                self.refused("could not be opened")
                p.unlink()
                (self.d / "moved").rename(p)
        self.changed()

    def test_a_second_name_of_the_file(self):
        os.link(self.path, self.d / "second")
        self.refused("link")

    def test_a_mode_that_is_not_0600(self):
        for mode in (0o644, 0o640, 0o604, 0o660, 0o606, 0o700, 0o400, 0o4600):
            with self.subTest("%o" % mode):
                self.path.chmod(mode)
                if stat.S_IMODE(self.path.stat().st_mode) == mode:
                    self.refused("could not be opened" if mode == 0o400 and os.getuid() else "mode")

    def owners(self, change):
        """os.fstat, with another owner for what `change` picks."""
        real = os.fstat

        def fstat(fd):
            s = real(fd)
            return os.stat_result([self.uid + 1 if i == 4 and change(s) else x for i, x in enumerate(s)])
        return unittest.mock.patch.object(os, "fstat", fstat)

    def test_another_owner(self):
        with self.owners(lambda s: stat.S_ISREG(s.st_mode)):
            self.refused("not the account's own")
        with self.owners(lambda s: stat.S_ISDIR(s.st_mode)):
            self.refused("a folder on the way")

    def test_a_folder_others_can_write(self):
        for p in (self.store, self.store.parent, self.store.parent.parent):
            for mode in (0o770, 0o707):
                with self.subTest("%s %o" % (p.name, mode)):
                    p.chmod(mode)
                    self.refused("a folder on the way")
                    p.chmod(0o700)

    def test_what_is_there_is_no_file(self):
        self.path.unlink()
        self.refused("could not be opened (ENOENT)")
        self.path.mkdir()
        self.refused("could not be opened")
        self.path.rmdir()
        os.mkfifo(self.path, 0o600)
        self.own(self.path)
        self.refused("not a regular file")
        shutil.rmtree(self.store)
        self.refused("could not be opened (ENOENT)")

    def test_root_never(self):
        for uid, euid in ((0, 0), (self.uid, 0), (0, self.uid)):
            with self.subTest("%d %d" % (uid, euid)):
                self.m.me = lambda: (uid, euid, "root" if uid == 0 else "derm-cim15")
                self.refused("root")
                # Not by its name either, which sudo lets a caller choose.
                self.m.me = lambda: (uid, euid, "derm-cim15")
                self.refused("root")

    def test_another_user(self):
        for name in ("runner", "derm-runner", "tonyg", "cim15", "derm-cim15b", "derm-work", ""):
            with self.subTest(name):
                self.m.me = lambda: (self.uid, self.uid, name)
                self.refused("not the test account")
        self.m.me = lambda: (self.uid, self.uid + 1, "derm-cim15")
        self.refused("not the test account")

    def test_a_path_that_is_not_the_stores(self):
        home = self.d / "home/tonyg/.claude"
        other = self.d / "agents/cim15b/signin/claude-code"
        codex = self.d / "agents/cim15/signin/codex"
        for d in (home, other, codex):
            d.mkdir(parents=True)
        self.put(self.signed_in(), home / ".credentials.json")
        self.put(self.signed_in(), other / ".credentials.json")
        self.put(self.signed_in(), codex / "auth.json")
        s = str(self.path)
        for path in (home / ".credentials.json", other / ".credentials.json", codex / "auth.json", self.store, s + "/", s + "x", "/" + s, s.replace("/signin/", "//signin/"), s.replace("/signin/", "/./signin/"),
                     s.replace("/signin/", "/../cim15/signin/"), s.replace("/signin/", "/Signin/"), ".credentials.json", os.path.relpath(s), "~/.claude/.credentials.json", "", "/private/var/lib/derm/agents/cim15/signin/claude-code/.credentials.json"):
            with self.subTest(str(path)):
                self.refused("not the test account's store", "cim15", path)
        # Nor by the account's word, whoever runs it.
        for account in ("cim15b", "work", "", "../cim15", "cim15/", "CIM15"):
            for name in ("derm-cim15", "derm-" + account):
                with self.subTest(account + " as " + name):
                    self.m.me = lambda: (self.uid, self.uid, name)
                    self.refused("not the test account", account, self.d / "agents" / account / "signin/claude-code/.credentials.json")

    def test_words_that_are_not_two(self):
        with unittest.mock.patch.object(os, "open", side_effect=AssertionError):
            for words in ([], ["cim15"], ["cim15", str(self.path), "more"], [str(self.path)]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(self.m.main(words), 1)
                self.assertEqual(out.getvalue(), "not judged: it takes two words, the account and the path\n")

    def test_inside_a_chat_or_beside_one(self):
        for name in ("DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"):
            with unittest.mock.patch.dict(os.environ, {name: "x"}):
                self.refused("inside a chat")
        asked = []
        self.m.running = lambda uid: asked.append(uid) or [77]
        self.refused("is running")
        self.assertEqual(asked, [self.uid])

    def asks_ps(self):
        """self.m with its own look at the processes."""
        m = self.as_it_stands()
        m.AGENTS, m.me = self.m.AGENTS, self.m.me
        self.m = m
        return m

    def test_who_is_running(self):
        m = self.asks_ps()
        p = subprocess.Popen([sys.executable, "-c", "import time; print('up', flush=True); time.sleep(60)"], stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertEqual(p.stdout.readline(), "up\n")
        mine = m.running(os.getuid())
        self.assertIn(p.pid, mine)
        self.assertNotIn(os.getpid(), mine)
        self.assertEqual(m.running(54321), [])
        # A list that cannot be read, or that is not whole, is no answer.
        for what, body in (("fails", "echo $PPID 1 0 0 x; exit 1"), ("is empty", "exit 0"), ("is not of numbers", "echo a b c d e"), ("leaves this program out", "echo 1 0 0 0 launchd")):
            with self.subTest(what):
                (self.d / "ps").write_text("#!/bin/sh\n%s\n" % body)
                (self.d / "ps").chmod(0o755)
                m.PS = str(self.d / "ps")
                self.refused("ValueError" if "numbers" in what else "the list of processes could not be read")

    def test_which_programs_may_be_a_chats(self):
        # The account's, by either uid, with any parent and wherever they are;
        # not the agents that launchd runs for any user.
        m = self.asks_ps()
        m.PS = str(self.d / "ps")
        (self.d / "ps").touch(mode=0o755)

        def listed(*lines):
            (self.d / "ps").write_text("#!/bin/sh\n[ \"$*\" = \"-axo pid=,ppid=,uid=,ruid=,comm=\" ] || exit 9\necho $PPID 1 0 0 x\ncat <<'END'\n%s\nEND\n" % "\n".join(lines))
        me, no = self.uid, self.uid + 1
        agents = ["1 0 0 0 /sbin/launchd", "78 1 %d %d /usr/libexec/lsd" % (me, me), "79 1 %d %d /usr/sbin/cfprefsd" % (me, me), "80 1 %d %d /System/Library/Frameworks/A B.framework/x" % (me, me)]
        for line in ("77 900 %d %d /usr/local/lib/derm/bin/claude" % (me, me), "77 1 %d %d /usr/local/lib/derm/bin/claude" % (me, me), "77 900 %d %d /usr/local/lib/derm/bin/derm-macos-account" % (no, me), "77 900 %d %d claude" % (me, no),
                     "77 1 %d %d /bin/sleep" % (me, me), "77 1 %d %d (sleep)" % (me, me), "77 1 %d %d" % (me, me), "77 900 %d %d /usr/libexec/lsd" % (me, me), "77 1 %d %d /usr/libexecutable" % (me, me), "77 1 %d %d x/usr/libexec/lsd" % (me, me)):
            with self.subTest(line):
                listed(*agents, line)
                self.assertEqual(m.running(me), [77])
                self.refused("a program of the account is running")
        listed(*agents, "77 900 %d %d /usr/local/lib/derm/bin/claude" % (no, no))
        self.assertEqual(m.running(me), [])
        self.changed()

    def test_a_sign_in_that_is_not_as_expected(self):
        d = str(self.old)
        one = '"expiresAt":%s' % d
        right = self.signed_in()

        def other(key, v):
            return self.signed_in(lambda x: x.update({key: {"made-up": v}}))
        for what, text, words in (
                ("two in the record", right.replace(one, one + "," + one), "twice"), ("two in the record, not alike", right.replace(one, '"expiresAt":1,' + one), "twice"), ("two of the record", right[:-1] + "," + right[1:], "twice"),
                ("a server's own", other("mcpOAuth", {"expiresAt": self.old}), "one expiresAt"), ("a server's own, not set", other("mcpOAuth", {"expiresAt": 0}), "one expiresAt"),
                ("a server's own, and null", other("mcpOAuth", {"expiresAt": None}), "one expiresAt"), ("another record's, a text", other("cloudSessionsOauth", {"expiresAt": "soon"}), "one expiresAt"),
                ("another record's, spelled out", other("designOauth", {"spelled": self.old}).replace("spelled", "expires\\u0041t"), "one expiresAt"),
                ("a name that ends like it", right.replace('"trustedDeviceEnrolledAfterRefusalAtMs"', '"x\\"expiresAt"'), "one expiresAt"),
                ("one inside the record", self.signed_in(more={"expiresAt": self.old + 1}), "one expiresAt"), ("a list with one", self.signed_in(lambda x: x.update(more=[{"expiresAt": self.old}])), "one expiresAt"),
                ("only another record's", other("designOauth", {"expiresAt": self.old}).replace(one + ',"refresh', '"refresh', 1), "13 digits"), ("only at the top", self.signed_in(lambda x: (x["claudeAiOauth"].pop("expiresAt"), x.update(expiresAt=self.old))), "13 digits"),
                ("none", self.signed_in(lambda x: x["claudeAiOauth"].pop("expiresAt")), "one expiresAt"), ("no record", "{}", "one expiresAt"), ("a cleared one", self.signed_in(accessToken="", refreshToken="", expiresAt=0), "13 digits"),
                ("12 digits", right.replace(one, one[:-1]), "13 digits"), ("14 digits", right.replace(one, one + "0"), "13 digits"), ("a text", right.replace(one, '"expiresAt":"%s"' % d), "one expiresAt"),
                ("null", right.replace(one, '"expiresAt":null'), "one expiresAt"), ("true", right.replace(one, '"expiresAt":true'), "one expiresAt"), ("less than nothing", right.replace(one, '"expiresAt":-' + d), "one expiresAt"),
                ("a part of one", right.replace(one, one + ".5"), "13 digits"), ("a power of ten", right.replace(one, one + "e0"), "13 digits"), ("a list", right.replace(one, '"expiresAt":[%s]' % d), "one expiresAt"),
                ("its name spelled out", right.replace('"expiresAt"', '"expires\\u0041t"'), "one expiresAt"), ("spelled out, beside a name that ends like it", right.replace('"expiresAt"', '"expires\\u0041t"').replace('"trustedDeviceEnrolledAfterRefusalAtMs"', '"x\\"expiresAt"'), "13 digits"),
                ("spelled out, beside one like it with the same number", self.signed_in(trusted=self.old).replace('"expiresAt"', '"expires\\u0041t"').replace('"trusted"', '"x\\"expiresAt"'), "13 digits"),
                ("a list of them", "[%s]" % right, "13 digits"), ("empty", "", "not JSON"), ("cut short", right[:-1], "not JSON"), ("more after it", right + right, "not JSON"), ("not UTF-8", right.encode().replace(b"max", b"m\xffx"), "not JSON"),
                ("a mark before it", b"\xef\xbb\xbf" + right.encode(), "not JSON"), ("UTF-16", right.encode("utf-16"), "not JSON"), ("a megabyte and more", right[:-1] + " " * (1 << 20) + "}", "too large"),
                ("past its time already", self.signed_in(expiresAt=int(time.time() * 1000) - 2 * HOUR), "past its time already")):
            with self.subTest(what):
                self.assertNotEqual(text, right)
                self.put(text)
                self.refused(words)
        self.put(right)
        self.changed()

    def test_a_file_that_grows_while_it_is_read(self):
        real = os.pread

        def pread(*a):
            with open(self.path, "ab") as f:
                f.write(b" ")
            return real(*a)
        with unittest.mock.patch.object(os, "pread", pread), unittest.mock.patch.object(os, "pwrite", side_effect=AssertionError):
            self.assertEqual(self.says(), (1, "not judged: the store's file changed while it was read\n"))

    def swapped(self, name, how):
        """`name` of os, with the file replaced around its first use on it."""
        real, done = getattr(os, name), []

        def call(what, *a, **k):
            if name == "pwrite" and not done:
                done.append(how())
            out = real(what, *a, **k)
            if name == "open" and what == ".credentials.json":
                done.append(how())
            return out
        return unittest.mock.patch.object(os, name, call), done

    def test_a_file_replaced_while_it_is_open(self):
        other = self.d / "other"

        def renewed():
            self.put(self.signed_in(accessToken="another-made-up"), other)
            os.replace(other, self.path)

        def linked():
            self.put(self.signed_in(), other)
            self.path.unlink()
            self.path.symlink_to(other)
        for what, how in (("by a rename", renewed), ("by a link", linked), ("gone", lambda: self.path.unlink()), ("moved", lambda: self.path.rename(self.d / "moved"))):
            for name in ("open", "pwrite"):
                with self.subTest(what + ", at " + name):
                    for x in (self.path, other, self.d / "moved"):
                        x.unlink(missing_ok=True)
                    self.put(self.signed_in())
                    held = os.open(self.path, os.O_RDONLY)
                    self.addCleanup(os.close, held)
                    was = os.pread(held, 1 << 20, 0)
                    patch, done = self.swapped(name, how)
                    with patch:
                        code, out = self.says()
                    self.assertEqual((code, len(done)), (1, 1), out)
                    self.assertIn("not judged: ", out)
                    # The one that was open is as it was, and so is the new one.
                    self.assertEqual(os.pread(held, 1 << 20, 0), was)
                    if what.startswith("by"):
                        self.assertEqual(json.loads(self.path.read_bytes())["claudeAiOauth"]["expiresAt"], self.old)
                    # Seen before the write there is none, and after it the
                    # old number is there again.
                    self.assertEqual("; the old number was put back" in out, name == "pwrite", out)

    def test_a_change_by_another_while_it_is_open(self):
        # In place and of the same length: neither the path nor the size tells.
        was = self.path.read_bytes()
        patch, done = self.swapped("pwrite", lambda: self.path.write_bytes(was.replace(b"max", b"pro")))
        with patch:
            code, out = self.says()
        self.assertEqual((code, len(done), out), (1, 1, "not judged: the store's file is not what was written; the old number was put back\n"))
        self.assertEqual(self.path.read_bytes(), was.replace(b"max", b"pro"))

    def test_a_write_that_is_cut_short(self):
        was, real = self.path.read_bytes(), os.pwrite

        def cut(*lengths):
            """pwrite, each call for so many bytes; the last for all others.
            Less than nothing: it says all were written, and none was."""
            left = list(lengths)

            def write(fd, data, at):
                n = left.pop(0) if len(left) > 1 else left[0]
                if isinstance(n, BaseException):
                    real(fd, data[:3], at)
                    raise n
                return len(data) if n < 0 else real(fd, data[:n], at)
            return unittest.mock.patch.object(os, "pwrite", write)
        full = OSError(28, self.HELD["accessToken"])
        for what, lengths, why in (("5 of 13", (5, 99), "the write was cut short"), ("none", (0, 99), "the write was cut short"), ("12, and the old ones in pieces", (12, 5), "the write was cut short"), ("one at a time", (1,), "the write was cut short"),
                                   ("an error", (full, 99), "stopped by OSError"), ("a stop", (KeyboardInterrupt(), 99), "stopped by KeyboardInterrupt"), ("nothing, and it does not say so", (-1, 99), "the store's file is not what was written")):
            with self.subTest(what):
                with cut(*lengths):
                    self.assertEqual(self.says(), (1, "not judged: %s; the old number was put back\n" % why))
                self.assertEqual(self.path.read_bytes(), was)
        # Nor is it said when it is not so.
        for what, lengths in (("cut, and none after it", (5, 0)), ("cut, and an error after it", (5, full)), ("cut, and then nothing that says it was all", (5, -1))):
            with self.subTest(what):
                self.put(was)
                with cut(*lengths):
                    code, out = self.says()
                self.assertEqual(code, 1)
                self.assertRegex(out, r"^not judged: .*; the old number could NOT be put back\n$")
                now = self.path.read_bytes()
                self.assertEqual((len(now), now[:was.index(b'"expiresAt"')], now[was.index(b',"refreshTokenExpiresAt"'):]), (len(was), was[:was.index(b'"expiresAt"')], was[was.index(b',"refreshTokenExpiresAt"'):]))

    def test_an_error_nobody_thought_of_says_its_kind_alone(self):
        for where in ("pread", "fstat"):
            for e in (ValueError(self.HELD["accessToken"]), KeyboardInterrupt(self.HELD["refreshToken"]), MemoryError()):
                with self.subTest("%s %s" % (where, type(e).__name__)), unittest.mock.patch.object(os, where, side_effect=e):
                    code, out = self.says()
                    self.assertEqual((code, out), (1, "not judged: stopped by %s\n" % type(e).__name__))

    def test_the_program_whole(self):
        # Its own process: whatever Python itself would print is seen too.
        wrap = ("import importlib.util, sys\ns = importlib.util.spec_from_file_location('m', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "m.AGENTS = sys.argv[2]; m.me = lambda: (int(sys.argv[3]),) * 2 + ('derm-cim15',); m.running = lambda uid: []\nsys.exit(m.main(sys.argv[4:]))")

        def run(*words):
            p = subprocess.run([sys.executable, "-I", *words], capture_output=True, text=True, timeout=60)
            self.quiet(p.stdout, p.stderr)
            return p.returncode, p.stdout
        mine = ("-c", wrap, str(G2B / "store_expiry.py"), str(self.d / "agents"), str(self.uid), "cim15", str(self.path))
        self.put(self.signed_in()[:-1])
        self.assertEqual(run(*mine)[0], 1)
        self.put(self.signed_in())
        self.assertRegex(run(*mine)[1], r"^%d \d{13}\n$" % self.old)
        # As it stands, on its own path: whoever runs these tests is refused,
        # root for being root.
        code, out = run(str(G2B / "store_expiry.py"), "cim15", "/private/var/lib/derm/agents/cim15/signin/claude-code/.credentials.json")
        self.assertEqual(code, 1)
        self.assertIn("root" if os.getuid() == 0 else "not the test account", out)

    def test_all_that_it_may_do(self):
        text = (G2B / "store_expiry.py").read_text(encoding="utf-8")
        tree = ast.parse(text)
        calls = [ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)]
        # Of the system: these, and one program, the list of processes.
        self.assertEqual({c for c in calls if c.split(".")[0] in ("os", "subprocess", "open", "io", "sys", "pwd")},
                         {"os.open", "os.close", "os.fstat", "os.lstat", "os.pread", "os.pwrite", "os.path.samestat", "os.getuid", "os.geteuid", "os.getpid", "os.environ.get", "pwd.getpwuid", "subprocess.Popen", "sys.exit"})
        self.assertEqual({x.names[0].name for x in ast.walk(tree) if isinstance(x, ast.Import)}, {"errno", "json", "os", "pwd", "re", "stat", "subprocess", "sys", "time"})
        self.assertFalse([x for x in ast.walk(tree) if isinstance(x, ast.ImportFrom)])
        # The one open to write takes no link and makes nothing.
        flags = [ast.unparse(n.args[1]) for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "os.open"]
        self.assertEqual(sorted(flags), ["os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW", "os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK"])
        # What it prints: two numbers, a text of its own, an error's kind.
        self.assertEqual(sorted(ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "print"),
                         ["print('%d %d' % expire(*argv))", "print('not judged: %s' % e)", "print('not judged: stopped by %s' % type(e).__name__)"])
        # Every why is written out here, but for an error's number and kind.
        whys = [n.args[-1] for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) in ("No", "need")]
        made = [ast.parse(x, mode="eval").body for x in ('"%s; the old number %s put back" % (why, "was" if put_back(fd, was, at) else "could NOT be")',
                                                         '"the store\'s file could not be opened (%s)" % errno.errorcode.get(e.errno, "no name")', "why")]
        self.assertEqual(sorted(ast.unparse(x) for x in whys if not isinstance(x, ast.Constant)), sorted(map(ast.unparse, made)))

    def test_the_names_are_derms_and_the_runs_own(self):
        m = self.as_it_stands()
        self.assertIn("\nSLUG=%s\n" % m.ACCOUNT, (HERE / "g2b-mac.sh").read_text(encoding="utf-8"))
        agents = ROOT / "crates/derm-cli/src/agents"
        self.assertIn('"%s"];' % m.AGENTS, (agents / "macos/install/apply.rs").read_text(encoding="utf-8"))
        self.assertRegex((agents / "signin.rs").read_text(encoding="utf-8"), r'harness: "%s",\s+file: "%s"' % (m.STORE[1], re.escape(m.FILE)))
        self.assertIn('pub const SIGNIN: &str = "%s";' % m.STORE[0], (ROOT / "crates/derm-core/src/project/mod.rs").read_text(encoding="utf-8"))
        inside = (agents / "mod.rs").read_text(encoding="utf-8").split("fn inside_a_chat()")[1][:200]
        self.assertIn("[%s]" % ", ".join('"%s"' % x for x in m.CHAT), inside)


# In derm's place: what a chat leaves, from the recorded records, for the call
# the stand-in model hands out. It asks the model as Claude Code would.
CHAT = r"""#!/usr/bin/env python3
import glob, json, os, re, socket, subprocess, sys, time, urllib.request
R, a = os.environ["R"], sys.argv[1:]
def first(n):
    p = os.path.join(R, n)
    lines = open(p).read().splitlines() if os.path.exists(p) else []
    if lines: open(p, "w").write("".join(x + "\n" for x in lines[1:]))
    return lines[0] if lines else ""
if a[:2] == ["signin", "mode"] or a[:2] == ["project", "add"]: sys.exit(0)
assert a[:6] == ["run", "claude-code", "--account", "cim15", "--boundary", "none"], a
with open(R + "/ran", "a") as f: f.write(json.dumps(a) + "\n")
does = first("does")
# An E turn of a real run, with no model to ask: it renews, is ready, or is lost.
real = does in ("renews", "ready", "lost")
if does == "hang-hard": import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN)
if does.startswith("hang"): time.sleep(600)
n = len(open(R + "/ran").read().splitlines())
chat = "derm-%012x" % n
B = glob.glob(R + "/private/var/lib/derm/bridges/*")[0]
os.mkdir("%s/%s-%016x" % (B, chat, n)); time.sleep(0.3)
proj = R + "/private/var/lib/derm/agents/cim15/projects/" + os.path.basename(os.getcwd())
os.makedirs(proj + "/work", exist_ok=True); os.makedirs(proj + "/home", exist_ok=True)
print("derm run: claude-code runs as derm-cim15" + ("" if real else "; this chat runs untapped"), file=sys.stderr)
def say(v): print(json.dumps(v), flush=True)
policy = open(R + "/home/.derm/policy.json").read()
kind = "tools" if "grep" in policy else re.search(r'"action":"(\w+)"', policy).group(1)
rec = [json.loads(x)["event"] for x in open("%s/%s.records" % (os.environ["FIXTURES"], kind))]
url = os.environ["DERM_CI_MODEL_URL"]
code = 0
if real:
    more = [e for e in json.load(open(os.environ["FIXTURES"] + "/../../../../../contracts/fixtures/tap/records.json")) if e["kind"] == "tap.request"][0]
    more["detail"]["status"] = 200
    signin = R + "/private/var/lib/derm/agents/cim15/signin/claude-code/.credentials.json"
    v = json.load(open(signin))["claudeAiOauth"] if does != "ready" else {}
    # Claude Code 2.1.322 renews from five minutes before the time, and saves by
    # a new file and a rename (read in its code).
    if v.get("expiresAt", 1e99) <= time.time() * 1000 + 300000:
        if does == "renews":
            v["expiresAt"] = int(time.time() * 1000) + 8 * 3600000
            with open(os.open(signin + ".new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f: json.dump({"claudeAiOauth": v}, f, separators=(",", ":"))
            os.replace(signin + ".new", signin)
        else:
            code = 1
            more = {"id": "connect", "source": "run", "kind": "signin.connect", "detail": {"connectHost": "platform.claude.com", "port": 443, "verdict": "admitted", "route": "tunnel"}}
tools = [{"name": x} for x in ("Bash", "Read", "Grep", "Glob")]
msgs, calls, out = [{"role": "user", "content": a[a.index("-p") + 1]}], [], [e for e in rec if e["source"] == "run"]
if real: out.insert(1, more)
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
while not real:
    b = json.load(op.open(url + "/v1/messages", json.dumps({"model": "m", "messages": msgs, "tools": tools}).encode()))["content"][0]
    if b["type"] != "tool_use" or does == "no-call": break
    say({"type": "assistant", "message": {"content": [b]}})
    old = "toolu_rec_" + (b["name"].lower() if kind == "tools" else kind)
    mine = [json.loads(json.dumps(e).replace(old, b["id"])) for e in rec if old in json.dumps(e)]
    text, wrong = "", False
    if kind == "ask":
        for v in (json.loads(x) for x in open(R + "/answers") if x.strip()):
            for e in mine:
                e["detail"].update({"approval": {"answer": v, "by": "approver"}, "adapter": {"decision": "allow"}}.get(e["source"], {}))
                if e["source"] == "otel": e["detail"]["attributes"]["decision"] = "accept"
    if b["name"] == "Bash" and (kind != "deny" or does == "runs-anyway"):
        open(proj + "/work/" + b["input"]["command"].split()[1], "w").close()
    elif kind == "deny": text, wrong = "derm: rule bash deny", True
    if b["name"] == "Grep": text = subprocess.run(["grep", "-rn", b["input"]["pattern"], b["input"]["path"]], capture_output=True, text=True).stdout
    if b["name"] == "Glob": text = "\n".join(glob.glob(b["input"]["path"] + "/**/*.g2b", recursive=True))
    out += mine
    r = {"type": "tool_result", "tool_use_id": b["id"], "content": text, "is_error": wrong}
    say({"type": "user", "message": {"content": [r]}})
    msgs += [{"role": "assistant", "content": [b]}, {"role": "user", "content": [r]}]
for e in out:
    e["chatId"] = chat
    e["at"] = int(time.time() * 1000)
    if e["source"] == "run":
        e["detail"].update(agentUser={"account": "cim15", "user": "derm-cim15", "harnessExe": R + "/usr/local/lib/derm/bin/claude"}, tap={"on": real})
        e["detail"]["exitCode"] = code
with open(R + "/records-" + chat, "w") as f: f.write("".join(json.dumps({"event": e}) + "\n" for e in out))
if does == "swap": open(R + "/usr/local/lib/derm/bin/claude", "a").write("x")
if code:
    say({"type": "assistant", "error": "authentication_failed", "message": {"content": []}})
    say({"type": "result", "subtype": "success", "is_error": True, "result": "Failed to authenticate: OAuth session expired and could not be refreshed"})
    sys.exit(code)
say({"type": "result", "subtype": "success", "is_error": False, "result": "SENTINEL-MODEL-TEXT"})
"""
# In the approver's and the daemon client's place: no daemon is here. What
# they do against one is Parts' and test_lf_seam.py's to show.
APPROVER = r"""import json, os, sys, time
print("ready", flush=True)
open(os.environ["R"] + "/approver-args", "w").write(" ".join(sys.argv[3:]))
open(os.environ["R"] + "/answers", "w").write('"yes"\n')
seen = set()
while True:
    for f in os.popen("ls " + os.environ["R"] + "/records-* 2>/dev/null").read().split():
        for x in open(f):
            e = json.loads(x)["event"]
            if (e["source"], e["kind"]) == ("approval", "approval") and e["id"] not in seen:
                seen.add(e["id"])
                print(json.dumps({"request": e["detail"]["requestId"], "tool": "bash", "named": True, "answer": "yes", "waitedMs": 3001, "taken": True}), flush=True)
    time.sleep(0.05)
"""
CLIENT = """import os, sys, time
# The daemon gives only what is not older than the time asked for.
if sys.argv[1] == "tail" and 0 <= time.time() * 1000 - int(sys.argv[5]) < 60000: print('{"ok":true}'); print(open(os.environ["R"] + "/records-" + sys.argv[4]).read())
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "the root-macos job runs the script itself on macOS")
class Turns(test_g2b_mac.Run):
    """turns.sh, whole, after a made-up g2b-mac.sh install (test_g2b_mac.py's
    Run). It shows the script's own order, cap, spares, stops and clean-up, and
    nothing about derm, Claude Code or macOS."""

    def setUp(self):
        super().setUp()
        for f in ("turns.sh", "turn_facts.py", "store_facts.py", "store_expiry.py", "judge_g2b.py"):
            if not (G2B / f).exists():
                continue  # Red: store_expiry.py is not written yet.
            t = (G2B / f).read_text(encoding="utf-8")
            if f == "turns.sh":
                t = self.moved(t).replace("/bin/zsh", str(self.d / "zsh")).replace("/usr/bin/security", str(self.d / "security"))
            elif f == "store_expiry.py":
                t = self.here(t)
            self.write("b/scripts/auto/ci/g2b/" + f, t)
        shutil.copytree(G2B / "policies", self.ci / "g2b/policies")
        self.write("b/scripts/auto/ci/g2b/approver.py", APPROVER)
        self.write("b/scripts/auto/ci/daemon_client.py", CLIENT)
        self.write("fake/sudo", self.sudo_that_logs())
        self.write("fake/stat", '#!/bin/bash\necho derm-cim15\n').chmod(0o755)
        self.write("security", "#!/bin/sh\nexit 44\n").chmod(0o755)
        self.write("ps-of-all", '#!/bin/bash\necho "$PPID 1 0 0 x"\ncat "%s/running" 2>/dev/null\ntrue\n' % self.d).chmod(0o755)
        self.write("zsh", '#!/bin/sh\n[ -z "${ZDOTDIR:-}" ] && [ -e "$HOME/.zshenv" ] && exit 0\necho RAN\n').chmod(0o755)
        # The install, as g2b-mac.sh leaves it: the state file is its own.
        self.write("b/bin/derm", CHAT).chmod(0o755)
        p = subprocess.run(["/bin/bash", "-c", '. "$1"; state_begin runner "$(sha_of "$2")" && state_add tried cim15 && state_add uid 602', "_", str(self.ci / "g2b-exit.sh"), str(self.d / "b/bin/derm")],
                           env={"PATH": "%s/fake:/usr/bin:/bin" % self.d, "R": str(self.d)}, capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        lib = "usr/local/lib/derm/"
        self.write(lib + "bin/derm", CHAT)
        self.write(lib + "bin/claude", "the pinned program")
        self.write(lib + "agent-user/uninstall.sh", test_g2b_mac.UNINSTALL).chmod(0o755)
        self.write("private/etc/derm/agents.json", '"derm-cim15"\n')
        self.pin(self.sha("the pinned program"))
        self.write("users", (self.d / "users").read_text() + "derm-cim15 602\n")
        (self.d / "private/var/lib/derm/bridges/501").mkdir(parents=True)
        (self.d / "private/var/lib/derm/agents/cim15/projects/old/home").mkdir(parents=True)
        self.signin = self.d / "private/var/lib/derm/agents/cim15/signin/claude-code/.credentials.json"
        self.signin.parent.mkdir(parents=True)
        for x in [self.d / "usr", self.d / "private", *(self.d / "usr").rglob("*"), *(self.d / "private").rglob("*")]:
            if x.is_dir():
                x.chmod(0o755)
        self.ev = self.d / "evidence"
        self.ev.mkdir(mode=0o700)

    def here(self, t):
        """store_expiry.py for a machine where every user is the one who runs
        the tests (root, it may be), and the list of processes is a file."""
        for a, b in (('AGENTS = "/private/', 'AGENTS = "%s/private/' % self.d), ('PS = "/bin/ps"', 'PS = "%s/ps-of-all"' % self.d), ("pwd.getpwuid(uid).pw_name", '"derm-cim15"'), ("need(0 not in", "need(-1 not in")):
            self.assertEqual(t.count(a), 1, a)
            t = t.replace(a, b)
        return t

    def sudo_that_logs(self):
        return "#!/bin/bash\necho \"$*\" >>\"$R/sudo-log\"\n" + test_g2b_mac.FAKES["sudo"]

    def by(self, user):
        """What was run as `user`, in order."""
        head = "-n -H -u %s /usr/bin/env DERM_TEST_HOME=record " % user
        return [x[len(head):] for x in (self.d / "sudo-log").read_text().splitlines() if x.startswith(head)]

    def sha(self, text):
        import hashlib
        return hashlib.sha256(text.encode()).hexdigest()

    def pin(self, sha):
        p = self.ci / "g2b/judge_g2b.py"
        t = re.sub(r'(?m)^PIN = ".*"$', 'PIN = "%s"' % sha, p.read_text())
        p.write_text(re.sub(r'(?m)^PROGRAM = "(?!%s)' % re.escape(str(self.d)), 'PROGRAM = "%s' % self.d, t))

    def turns(self, kind="rehearse", code=0, before="", **env):
        # sh() runs a script by its name; this one takes a word.
        self.write("b/scripts/auto/ci/run-turns", 'exec %s/bin/bash "%s" %s\n' % (before, self.ci / "g2b/turns.sh", kind))
        got, out = self.sh("run-turns", DERM_G2B_EVIDENCE=str(self.ev), FIXTURES=str(G2B / "fixtures"), **env)
        self.assertEqual(got, code, out)
        return out

    def does(self, *words):
        self.write("does", "".join(w + "\n" for w in words))

    def ran(self):
        f = self.d / "ran"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def ledger(self):
        return (self.ev / "ledger").read_text().split("\n")[:-1]

    def clean(self):
        self.assertFalse((self.d / "private/tmp/derm-m15").exists() or (self.d / "home/.derm/policy.json").exists())
        self.assertFalse((self.d / "private/var/db/derm-g2b-stage1.lock").exists())
        self.assertEqual(self.running(), [])
        self.assertTrue(self.installed() and self.state.exists())
        self.assertEqual(self.undone(), [])
        if self.signin.exists():
            self.assertNotIn("made-up", self.signin.read_text())

    def test_a_right_rehearsal(self):
        out = self.turns()
        self.assertIn("g2b-stage1: REHEARSAL OK\n", out)
        self.assertNotIn("PASS", out)
        self.assertEqual(self.ledger(), ["D1 1", "D2 1", "D3 1", "D4 1", "D5 1", "E2 1"])
        self.assertIn("STOPPED before E1: ", out)
        self.assertIn("a rehearsal has no sign-in; the made-up one was changed as E1 asks, and is gone", out)
        self.clean()
        ran = self.ran()
        self.assertEqual(len(ran), 6)
        # The words of each turn: a -p text, and what plan 2.2 names.
        for a in ran:
            self.assertIn("-p", a)
            self.assertNotIn("--ungated", a)
        self.assertEqual([("--allowedTools" in a, "--tools" in a) for a in ran], [(True, False)] * 4 + [(False, True), (False, False)])
        self.assertEqual(ran[4][ran[4].index("--tools") + 1], "Bash,Read,Grep,Glob")
        # Nothing of the reply, and nothing left in the account's folders.
        self.assertNotIn("SENTINEL", out + "".join(p.read_text() for p in self.ev.iterdir()))
        left = [str(p) for p in (self.d / "private/var/lib/derm/agents/cim15/projects").rglob("*") if "g2b" in p.name or p.name == ".zshenv"]
        self.assertEqual([x for x in left if "turns-" not in Path(x).name], [])
        # E2 ran in the second project.
        self.assertEqual({p.name for p in (self.d / "private/var/lib/derm/agents/cim15/projects").iterdir()}, {"old", "turns-1", "turns-2"})
        # The turns were counted where a second start sees them.
        self.assertIn("turns were already started in this run", self.turns(code=64))
        self.way_out()

    def test_who_writes_what(self):
        self.turns()
        account, person = self.by("derm-cim15"), self.by("runner")
        # Review M2 of B2: root writes nothing by path in the account's or the
        # person's folders. The plants are the account's own.
        for name in (".zshenv", "notes.txt", ".g2b"):
            self.assertEqual(len([x for x in account if x.startswith("/usr/bin/tee ") and x.endswith(name)]), 1, name)
        code = re.sub(r"(?m)(^|\s)#\s.*$", "", (G2B / "turns.sh").read_text(encoding="utf-8"))
        theirs = r"\$\{?(H|PH|HOMEDIR|START|RUN|SIGNIN)\b\}?"
        for part in re.split(r"&&|\|\||;|\n", code):
            if re.search(r"\bas \"\$[AP]\"|\| *put_as\b", part):
                continue
            self.assertNotRegex(part, r">+ ?\"?" + theirs)
            self.assertNotRegex(part, r"\b(rm|touch|mkdir|chown|chmod|install|tee|ln|cp|mv)\b[^\n]*\"" + theirs)
        # Each turn's policy file is written before it and gone after it.
        did = [("put" if x.startswith("/usr/bin/tee ") else "gone" if x.startswith("/bin/rm -f ") else "run")
               for x in person if x.endswith("/.derm/policy.json") and "/bin/chmod" not in x or "/built/derm run " in x]
        self.assertEqual(did, ["put", "run", "gone"] * 6)
        # D3's approver waits 3 s, and knows the command's own file.
        self.assertRegex((self.d / "approver-args").read_text(), r"^g2b-d3-1-\d+ 3 300$")

    def test_the_part_has_an_end_of_its_own(self):
        t = self.ci / "g2b/turns.sh"
        was = t.read_text()
        self.assertEqual(was.count("PART_LIMIT=900"), 1)
        t.write_text(was.replace("PART_LIMIT=900", "PART_LIMIT=2"))
        self.does("hang")
        out = self.turns(code=1)
        self.assertEqual(self.ledger(), ["D1 1"])
        self.assertIn("the time for all turns is over", out)
        self.assertIn("g2b-turns: FAIL: stopped", out)
        self.clean()

    def test_ci_s_limit_ends_what_hangs_and_leaves_the_way_out(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        secs, grace = map(int, re.search(r'/usr/bin/perl "\$b/scripts/auto/ci/g2b/limited\.pl" (\d+) (\d+) /bin/bash "\$b/scripts/auto/ci/g2b/turns\.sh" rehearse', ci).groups())
        limit = int(re.search(r"PART_LIMIT=(\d+)", (G2B / "turns.sh").read_text(encoding="utf-8")).group(1))
        self.assertLess(limit + 60, secs)
        self.assertLessEqual(secs + grace, 1300)
        # A child outside every turn that ends at nothing but a KILL: at TERM
        # the script cannot run its own trap before it.
        t = self.ci / "g2b/turns.sh"
        was = t.read_text()
        self.assertEqual(was.count('BEFORE="" FOUND1=""'), 1)
        stuck = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(100)"
        t.write_text(was.replace('BEFORE="" FOUND1=""', "/usr/bin/python3 -c '%s' \"$S/stuck\"\n" % stuck + 'BEFORE="" FOUND1=""'))
        out = self.turns(code=124, before="/usr/bin/perl %s 3 2 " % (G2B / "limited.pl"))
        self.assertNotIn("REHEARSAL", out)
        self.assertEqual(self.running(), [])
        self.way_out()
        self.nothing_changed()

    def test_the_keychain_is_asked_by_both_names(self):
        store = "/x/signin/claude-code"
        name = "Claude Code-credentials-" + self.sha(store)[:8]
        self.write("security", '#!/bin/sh\necho "$3" >>"$R/asked"\ncase "$3" in *-credentials) exit ${BARE:-44} ;; esac\nexit ${HASHED:-44}\n').chmod(0o755)
        script = '. "$1"; A=derm-cim15 H=/x; as() { shift; shift; "$R/security" "$@"; }; keychain_says; echo "$?"'
        for env, want in (({}, "44"), ({"HASHED": "0"}, "0"), ({"BARE": "0"}, "0"), ({"HASHED": "36"}, "36"), ({"BARE": "51"}, "51")):
            with self.subTest(env):
                (self.d / "asked").unlink(missing_ok=True)
                p = subprocess.run(["/bin/bash", "-c", script, "_", str(self.ci / "g2b/turns.sh")], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "R": str(self.d), **env})
                self.assertEqual((p.stdout.strip(), p.stderr), (want, ""))
                self.assertEqual((self.d / "asked").read_text().splitlines(), ["Claude Code-credentials", name])

    def test_the_gate_that_was_skipped_fails_the_rehearsal(self):
        self.does("", "runs-anyway")
        out = self.turns(code=1)
        self.assertRegex(out, r"J2 D2: fail \(the denied command made its file")
        self.assertIn("g2b-stage1: REHEARSAL FAILED", out)
        self.clean()

    def test_spares(self):
        self.does("no-call", "", "no-call", "no-call")
        self.assertIn("REHEARSAL OK", self.turns())
        self.assertEqual(self.ledger(), ["D1 1", "D1 2", "D2 1", "D2 2", "D2 3", "D3 1", "D4 1", "D5 1", "E2 1"])

    def test_the_spares_and_the_cap_have_an_end(self):
        self.does(*["no-call"] * 20)
        out = self.turns(code=1)
        self.assertEqual(self.ledger(), ["D1 1", "D1 2", "D1 3", "D1 4", "D2 1", "D3 1", "D4 1", "D5 1", "E2 1"])
        self.assertIn("no spare is left", out)

    def test_the_cap_is_the_state_files(self):
        t = self.ci / "g2b/turns.sh"
        t.write_text(t.read_text().replace("MAX_TURNS=10", "MAX_TURNS=3"))
        out = self.turns(code=1)
        self.assertEqual((len(self.ran()), self.ledger()), (3, ["D1 1", "D2 1", "D3 1"]))
        self.assertIn("that is the cap", out)
        self.assertIn("g2b-turns: FAIL: stopped", out)
        self.clean()

    def test_no_spare_after_a_fail(self):
        self.does("", "runs-anyway", "no-call")
        out = self.turns(code=1)
        self.assertEqual(self.ledger(), ["D1 1", "D2 1", "D3 1", "D4 1", "D5 1", "E2 1"])
        self.assertIn("no spare: a turn has failed", out)

    def test_the_program_that_is_not_the_pinned_one(self):
        self.pin(PIN)
        self.assertIn("is not the pinned Claude Code", self.turns(code=64))
        self.assertEqual(self.ran(), [])
        # And one that is changed during a turn.
        self.pin(self.sha("the pinned program"))
        self.does("", "swap")
        self.assertRegex(self.turns(code=1), r"J1 D2: fail \(the program's sha256 after")

    def test_a_turn_that_hangs_is_stopped(self):
        t = self.ci / "g2b/turns.sh"
        t.write_text(t.read_text().replace("TURN_LIMIT=300", "TURN_LIMIT=2"))
        # One that ends at TERM, and one that only a KILL ends.
        self.does("hang", "hang-hard")
        out = self.turns(code=1)
        self.assertRegex(out, r"attempt 1: J1 D1: ")
        for n in ("D1", "D2"):
            self.assertTrue(json.loads((self.ev / ("turn-%s-1.json" % n)).read_text())["derm"]["timedOut"])
        self.assertEqual(self.ledger()[2:], ["D3 1", "D4 1", "D5 1", "E2 1"])
        self.clean()

    def test_a_kill_in_a_turn_leaves_the_way_out_and_the_count(self):
        t = self.ci / "g2b/turns.sh"
        was = t.read_text()
        for sig, code in (("TERM", 143), ("KILL", -signal.SIGKILL)):
            at = 't1="$(now_ms)"'
            self.assertEqual(was.count(at), 1)
            t.write_text(was.replace(at, at + "; kill -%s $$; sleep 1" % sig))
            out = self.turns(code=code)
            self.assertNotIn("REHEARSAL", out)
            self.assertEqual(self.ledger(), ["D1 1"])
            self.assertEqual(judge_g2b.judge(self.ev, True)[1], "REHEARSAL FAILED")
            if sig == "TERM":
                self.clean()
                s = self.state.read_text()
                self.assertIn("\nturn D1 1\n", s)
                self.assertIn("\npart D\n", s)
                self.state.write_text(s.replace("turn D1 1\n", ""))
                for f in ("ledger", "run.json"):
                    (self.ev / f).unlink()
        self.way_out()
        self.nothing_changed()

    def test_refusals_change_nothing(self):
        users = (self.d / "users").read_text()
        state = self.state.read_text()

        def person(name, sip=SIP_ON):
            self.write("users", users + "%s 701\n" % name)
            self.write("auid", "701\n")
            self.write("sip", sip + "\n")
            self.state.write_text(state.replace("person runner", "person " + name))
            return {"SUDO_USER": name}
        cred = self.d / "private/var/lib/derm/agents/cim15/signin/claude-code/.credentials.json"

        def signed_in(word="yes"):
            cred.parent.mkdir(parents=True, exist_ok=True)
            cred.write_text("{}")
            self.state.write_text(self.state.read_text().replace("signin no", "signin " + word))
        for what, kind, setup, words in (
                ("no word", "", dict, "say rehearse or real"), ("Tony", "real", lambda: person("tonyg"), "'tonyg', not the runner's own user"), ("Tony rehearses", "rehearse", lambda: person("tonyg"), "'tonyg', not the runner's own user"),
                ("CI's runner on a Mac", "rehearse", lambda: self.write("sip", SIP_ON + "\n") and {}, "SIP is not off"), ("the Mac's runner rehearses", "rehearse", lambda: person("derm-runner"), "rehearsal is not for derm-runner"),
                ("CI makes real turns", "real", dict, "real is not for runner"), ("real with SIP off", "real", lambda: person("derm-runner", SIP_OFF), "SIP is not on"),
                ("real with no sign-in", "real", lambda: person("derm-runner"), "part C comes first, and it is not built"),
                ("a rehearsal beside a sign-in", "rehearse", lambda: signed_in() or {}, "never run beside one"), ("and beside a file alone", "rehearse", lambda: signed_in("no") or {}, "never run beside one"),
                ("no install", "rehearse", lambda: self.state.unlink() or {}, "no state file"), ("another's install", "rehearse", lambda: self.state.write_text(state.replace("person runner", "person x")) and {}, "the install is x's"),
                ("another derm", "rehearse", lambda: (self.d / "usr/local/lib/derm/bin/derm").write_text("x") and {}, "not the copy the run installed"),
                *[("derm's copies: " + x, "rehearse", (lambda x: lambda: (self.d / "usr/local/lib/derm" / x).chmod(0o777) or {})(x), "not root's alone") for x in ("bin/claude", "bin/derm", "bin", "")],
                ("a policy file", "rehearse", lambda: self.write("home/.derm/policy.json", "{}") and {}, "policy file of their own"), ("no evidence folder", "rehearse", lambda: self.ev.rmdir() or {}, "the evidence folder"),
                ("an evidence folder others write", "rehearse", lambda: self.ev.chmod(0o777) or {}, "group or world writable"), ("the audit session", "rehearse", lambda: self.write("auid", "9\n") and {}, "the audit session is uid 9's")):
            with self.subTest(what):
                env = setup() or {}
                before = self.state.read_text() if self.state.exists() else None
                out = self.turns(kind, code=64, **env)
                self.assertIn(words, out)
                self.assertIn("nothing was changed", out)
                self.assertEqual(self.ran(), [])
                self.assertFalse((self.d / "private/tmp/derm-m15").exists() or (self.d / "private/var/db/derm-g2b-stage1.lock").exists())
                self.assertEqual(self.state.read_text() if self.state.exists() else None, before)
                self.write("users", users)
                self.write("auid", "501\n")
                self.write("sip", SIP_OFF + "\n")
                self.state.write_text(state)
                (self.d / "usr/local/lib/derm/bin/derm").write_text(CHAT)
                for x in ("bin/claude", "bin/derm", "bin", ""):
                    (self.d / "usr/local/lib/derm" / x).chmod(0o755)
                shutil.rmtree(self.d / "home/.derm", ignore_errors=True)
                shutil.rmtree(cred.parent.parent, ignore_errors=True)
                shutil.rmtree(self.ev, ignore_errors=True)
                self.ev.mkdir(mode=0o700)

    def test_a_real_run_stops_before_e1(self):
        # Made-up sign-in, made-up derm: only where the script goes and stops.
        self.as_the_macs_runner()
        out = self.turns("real", code=3, SUDO_USER="derm-runner", DERM_CI_MODEL_URL="http://127.0.0.1:9")
        self.assertIn("STOPPED before E1", out)
        self.assertIn("STOPPED before E2", out)
        self.assertIn("this run cannot pass", out)
        self.assertNotIn(SECRET, out)
        self.assertFalse([x for x in self.ledger() if x[0] == "E"])
        for a in self.ran():
            self.assertNotIn("--settings", a)
        self.clean()

    # E1 and E2 of a real run, on a made-up sign-in, with a made-up derm and
    # Claude Code: the script's own way through them and the judge's rows.
    def signs_in(self, **k):
        """What part C would leave, on the Mac runner's machine. Its bytes."""
        if "person derm-runner" not in self.state.read_text():
            self.as_the_macs_runner()
        self.old = int(time.time() * 1000) + 8 * HOUR
        v = dict({"accessToken": SECRET, "refreshToken": SECRET, "expiresAt": self.old, "refreshTokenExpiresAt": self.old + 30 * 24 * HOUR, "scopes": ["user:inference"], "subscriptionType": "max"}, **k)
        self.signin.unlink(missing_ok=True)
        self.signin.write_text(json.dumps({"claudeAiOauth": v}, separators=(",", ":")))
        self.signin.chmod(0o600)
        self.signin.parent.chmod(0o700)
        return self.signin.read_bytes()

    def from_e1(self):
        """The script without its D turns, for what they have no part in."""
        t = self.ci / "g2b/turns.sh"
        at = "for t in D1 D2 D3 D4 D5 E1 E2; do"
        self.assertEqual(t.read_text().count(at), 1)
        t.write_text(t.read_text().replace(at, "for t in E1 E2; do"))

    def real(self, *does, code=0):
        self.does(*does)
        out = self.turns("real", code=code, SUDO_USER="derm-runner", DERM_CI_MODEL_URL="http://127.0.0.1:9")
        for text in (out, *(p.read_text() for p in self.ev.iterdir())):
            self.assertNotIn(SECRET, text)
        self.assertNotIn("PASS", out)
        self.clean()
        return out

    def expiries(self):
        return [x for x in self.by("derm-cim15") if "/store_expiry.py" in x]

    def turn_of(self, name):
        return json.loads((self.ev / ("turn-%s-1.json" % name)).read_text())

    def test_a_real_run_makes_e1_and_e2(self):
        # Its D turns all fail: no model is there to ask.
        self.signs_in()
        out = self.real("", "", "", "", "", "renews", "ready")
        self.assertEqual(self.ledger(), ["D1 1", "D2 1", "D3 1", "D4 1", "D5 1", "E1 1", "E2 1"])
        e1, e2 = self.turn_of("E1"), self.turn_of("E2")
        new = e1["store"]["before"]["expiresAt"]
        self.assertIn("  note: E1: the sign-in's expiry time was %d and is %d (ms)\n" % (self.old, new), out)
        self.assertLess(abs(new - (e1["started"] - HOUR)), 60_000)
        # What the judge makes of it: the renewal landed, and E2 kept it.
        for n in ("E1", "E2"):
            self.assertIn("turn %s: pass" % n, out)
        self.assertIn("J3 E1: pass", out)
        self.assertEqual(judge_g2b.j4(e2, e1, "pass").outcome, "pass", judge_g2b.j4(e2, e1, "pass").why)
        self.assertIn("g2b-turns: the turns are made; judge_g2b.py run judges them", out)
        # The program ran once, by the account's hand, after D5 and before E1.
        self.assertEqual(self.expiries(), ["/usr/bin/python3 -I %s/private/tmp/derm-m15/ci/store_expiry.py cim15 %s" % (self.d, self.signin)])
        log = (self.d / "sudo-log").read_text().splitlines()
        runs = [i for i, x in enumerate(log) if "/built/derm run " in x]
        self.assertEqual([i for i, x in enumerate(log) if "/store_expiry.py" in x and runs[4] < i < runs[5]], [i for i, x in enumerate(log) if "/store_expiry.py" in x])
        self.assertEqual(len(runs), 7)

    def test_e1_changes_the_sign_ins_expiry_and_nothing_else(self):
        # A Claude Code that does not renew leaves what the program wrote.
        self.from_e1()
        was = self.signs_in()
        out = self.real("ready", "ready")
        new = self.turn_of("E1")["store"]["before"]["expiresAt"]
        self.assertEqual(self.signin.read_bytes(), was.replace(b'"expiresAt":%d' % self.old, b'"expiresAt":%d' % new))
        self.assertIn("turn E1: not judged", out)
        self.assertEqual(self.ledger(), ["E1 1", "E2 1"], "no spare for E1, and E2 all the same")

    def test_a_lost_renewal_has_no_e2(self):
        self.from_e1()
        self.signs_in()
        out = self.real("lost", "ready")
        self.assertEqual(self.ledger(), ["E1 1"])
        self.assertIn("turn E1: Lost", out)
        self.assertIn("STOPPED before E2: E1's renewal is Lost (J3)", out)
        self.assertEqual(len(self.ran()), 1)
        self.assertIn("g2b-turns: the turns are made", out)

    def test_no_e1_and_no_e2_where_the_program_does_not_write(self):
        self.from_e1()
        was = self.signs_in()
        self.write("running", "77 900 %d %d /usr/local/lib/derm/bin/claude\n" % ((os.getuid(),) * 2))
        out = self.real("renews", "ready", code=3)
        self.assertIn("  STOPPED before E1: store_expiry.py: not judged: a program of the account is running, and that may be a chat (exit 1)\n", out)
        self.assertIn("  STOPPED before E2: E1 was not made\n", out)
        self.assertIn("this run cannot pass", out)
        self.assertEqual((self.ledger(), self.ran()), ([], []))
        self.assertEqual((self.signin.read_bytes(), len(self.expiries())), (was, 10))

    def capped(self, n):
        t = self.ci / "g2b/turns.sh"
        self.assertEqual(t.read_text().count("MAX_TURNS=10"), 1)
        t.write_text(t.read_text().replace("MAX_TURNS=10", "MAX_TURNS=%d" % n))

    def test_a_real_run_without_its_e2_cannot_pass(self):
        self.from_e1()
        self.capped(1)
        self.signs_in()
        out = self.real("renews", "ready", code=3)
        self.assertEqual(self.ledger(), ["E1 1"])
        self.assertIn("turn E1: pass", out)
        self.assertIn("STOPPED before E2: 1 turns were started, and that is the cap", out)
        self.assertIn("this run cannot pass", out)

    def test_a_sign_in_is_left_as_it_is_when_e1_cannot_start(self):
        self.from_e1()
        self.capped(0)
        was = self.signs_in()
        out = self.real("renews", "ready", code=3)
        self.assertIn("STOPPED before E1: 0 turns were started, and that is the cap", out)
        self.assertEqual((self.expiries(), self.signin.read_bytes()), ([], was))

    def alone(self, mode, function, program=None, does=""):
        """One function of turns.sh's, on the files a run would have by then:
        (whether it said yes, what it printed, "<OLD> <NEW>" after it)."""
        ci = self.d / "private/tmp/derm-m15/ci"
        ci.mkdir(parents=True, exist_ok=True)
        for f in ("store_facts.py", "store_expiry.py"):
            shutil.copy(self.ci / "g2b" / f, ci / f)
        if program is not None:
            (ci / "store_expiry.py").write_text(program)
        script = '. "$1"; MODE=%s SLUG=cim15 A=derm-cim15 S="$2" SIGNIN="$3"; %s\n%s; echo "answer=$? $OLD $NEW"' % (mode, does, function)
        p = subprocess.run(["/bin/bash", "-c", script, "_", str(self.ci / "g2b/turns.sh"), str(ci.parent), str(self.signin)], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                           env={"PATH": "%s/fake:/usr/bin:/bin" % self.d, "R": str(self.d)})
        self.assertEqual(p.stderr, "")
        out, _, end = p.stdout.rpartition("answer=")
        return end.startswith("0 "), out, end.partition(" ")[2].strip()

    def test_e1_goes_on_at_two_numbers_and_nothing_else(self):
        self.signs_in()
        yes, out, numbers = self.alone("real", "expire")
        self.assertTrue(yes, out)
        self.assertRegex(numbers, r"^%d \d{13}$" % self.old)
        for says in ("", "1797000000000", "1797000000000 179700000000", "1797000000000 17970000000000", "1797000000000 1796000000000\nmore", "more\n1797000000000 1796000000000",
                     "1797000000000 1796000000000 more", "1797000000000  1796000000000", "-797000000000 1796000000000", "not judged: x"):
            with self.subTest(says):
                yes, out, numbers = self.alone("real", "expire", "print(%r, end='')\n" % says)
                self.assertEqual((yes, out, numbers), (False, "  STOPPED before E1: store_expiry.py: %s (exit 0)\n" % (says or "no answer"), ""))
        # The two numbers, and an end that is not 0, or none.
        for says, code in (("import sys; print('1797000000000 1796000000000'); sys.exit(1)", 1), ("import os; os.kill(os.getpid(), 15)", 143)):
            with self.subTest(says):
                yes, out, numbers = self.alone("real", "expire", says)
                self.assertEqual((yes, numbers), (False, ""))
                self.assertRegex(out, r"^  STOPPED before E1: store_expiry\.py: .* \(exit %d\)\n$" % code)

    def test_a_real_run_has_no_made_up_file_and_a_rehearsal_no_other(self):
        was = self.signs_in()
        for mode, does in (("rehearsal", ""), ("real", "MADE_UP=1"), ("other", "")):
            with self.subTest(mode):
                yes, out, _ = self.alone(mode, "expire", does=does)
                self.assertEqual((yes, out), (False, "  STOPPED before E1: a run of this kind (%s) has no such file\n" % mode))
                self.assertEqual((self.signin.read_bytes(), (self.d / "sudo-log").exists()), (was, False))

    def test_a_chat_that_ends_a_little_later_is_waited_for(self):
        # The program is asked again while it says so, and only then: here its
        # list of processes has the chat for the first three looks.
        was = self.signs_in()
        self.write("ps-of-all", '#!/bin/bash\necho x >>"%s/looks"\necho "$PPID 1 0 0 x"\n[ "$(wc -l <"%s/looks")" -gt "$(cat "%s/chat-for")" ] || echo "77 900 %d %d /usr/local/lib/derm/bin/claude"\n' % (self.d, self.d, self.d, os.getuid(), os.getuid()))
        self.write("fake/ps", '#!/bin/bash\n[ "$*" = "-axo uid=,pid=,ppid=,comm=" ] || exit 9\nprintf "  602   77  900 /usr/local/lib/derm/bin/claude\\n 1602 78 1 x\\n  501  602 1 y\\n"\n').chmod(0o755)
        looks = self.d / "looks"
        for chat_for, yes, n in ((3, True, 4), (99, False, 10)):
            with self.subTest(chat_for):
                self.write("chat-for", "%d\n" % chat_for)
                looks.unlink(missing_ok=True)
                self.signin.write_bytes(was)
                said, out, _ = self.alone("real", "expire")
                self.assertEqual((said, len(looks.read_text().split())), (yes, n), out)
                if not yes:
                    self.assertEqual(out, "  note: E1: running as derm-cim15 (pid, parent, program): 77  900 /usr/local/lib/derm/bin/claude;\n"
                                          "  STOPPED before E1: store_expiry.py: not judged: a program of the account is running, and that may be a chat (exit 1)\n")
                    self.assertEqual(self.signin.read_bytes(), was)
        # Any other no is not asked again.
        self.write("chat-for", "0\n")
        looks.unlink()
        self.signin.chmod(0o644)
        self.assertFalse(self.alone("real", "expire")[0])
        self.assertEqual(len(looks.read_text().split()), 1)

    def test_the_account_runs_the_python_that_the_shim_finds(self):
        # On macOS /usr/bin/python3 is Apple's shim, which root asks. And from
        # /: the folder this was started in may be closed to the account.
        self.signs_in()
        self.write("real-python", '#!/bin/sh\necho "$PWD $*" >>"$R/asked"\nexec /usr/bin/python3 "$@"\n').chmod(0o755)
        self.write("shim", '#!/bin/sh\n[ "$*" = "-I -c import sys; print(sys.executable)" ] || exit 9\necho "$R/real-python"\n').chmod(0o755)
        t = self.ci / "g2b/turns.sh"
        at = '"$(/usr/bin/python3 -I -c'
        self.assertEqual(t.read_text().count(at), 1)
        t.write_text(t.read_text().replace(at, '"$("$R/shim" -I -c'))
        yes, out, _ = self.alone("real", 'expire && RAW="$R" && store_now facts')
        self.assertTrue(yes, out)
        ci = "%s/private/tmp/derm-m15/ci" % self.d
        self.assertEqual((self.d / "asked").read_text(), "/ -I %s/store_expiry.py cim15 %s\n/ -I %s/store_facts.py %s\n" % (ci, self.signin, ci, self.signin))
        self.assertEqual(json.loads((self.d / "facts").read_text())["state"], "there")

    # The rehearsal of E1's program.
    def test_a_rehearsal_gives_the_program_a_made_up_file_alone(self):
        out = self.turns()
        self.assertIn("REHEARSAL OK", out)
        old, new = map(int, re.search(r"  note: E1: the sign-in's expiry time was (\d{13}) and is (\d{13}) \(ms\)\n", out).groups())
        self.assertLess(abs(old - new - 9 * HOUR), 60_000)
        # By the account's hand, and between two chats: put, changed, looked
        # at, taken away.
        log = (self.d / "sudo-log").read_text().splitlines()
        runs = [i for i, x in enumerate(log) if "/built/derm run " in x]
        self.assertEqual(len(runs), 6)
        head = "-n -H -u derm-cim15 /usr/bin/env DERM_TEST_HOME=record "
        ours = [(i, x) for i, x in enumerate(log) if ".credentials.json" in x]
        self.assertTrue(all(runs[4] < i < runs[5] and x.startswith(head) for i, x in ours), ours)
        self.assertEqual([x[len(head):].split()[0] for _, x in ours], ["/bin/sh", "/usr/bin/python3", "/usr/bin/cmp", "/usr/bin/python3", "/bin/rm"])
        self.assertEqual(list(self.signin.parent.iterdir()), [])
        self.assertFalse([p for p in self.ev.iterdir() if "E1" in p.name])

    def test_the_rehearsal_sees_what_became_of_the_made_up_file(self):
        body = ("import os, re, sys, time\nf = sys.argv[2]; t = open(f).read(); old = re.search(r'\"expiresAt\":(\\d+)', t).group(1); new = str(int(time.time() * 1000) - 3600000)\n"
                "put = lambda x: open(f, 'r+').write(x)\n%s\nprint(old, new)\n")
        right = "t = t.replace(old, new); put(t)"
        for what, does in (("nothing is written", ""), ("another byte too", right + "; put(t.replace('max', 'pro'))"), ("the wrong 13 digits", "put(t.replace(str(int(old) + 2592000000), new))"), ("a byte more", right + "; put(t + ' ')"),
                           ("another mode", right + "; os.chmod(f, 0o644)"), ("two links", right + "; os.link(f, f + '.old')"), ("a number it does not say", "put(t.replace(old, str(int(new) - 1)))"), ("a time to come", "new = str(int(old) + 1); put(t.replace(old, new))"),
                           ("an old number it does not say", right + "; old = new"), ("gone", "os.unlink(f)")):
            with self.subTest(what):
                yes, out, _ = self.alone("rehearsal", "rehearse_e1", body % does)
                self.assertFalse(yes, out)
                self.assertIn("  FAIL: E1: the 13 digits of the made-up file are not all that changed", out)
                self.assertNotIn("changed as E1 asks", out)
                self.assertFalse(self.signin.exists())
                (self.d / (str(self.signin) + ".old")).unlink(missing_ok=True)
        # The same, done right, is taken: the look is not at how it was done.
        yes, out, _ = self.alone("rehearsal", "rehearse_e1", body % right)
        self.assertTrue(yes, out)
        self.assertIn("  STOPPED before E1: a rehearsal has no sign-in; the made-up one was changed as E1 asks, and is gone\n", out)
        # One that cannot be taken away is no yes either.
        yes, out, _ = self.alone("rehearsal", "rehearse_e1", does='there() { true; }')
        self.assertFalse(yes, out)
        self.assertIn("  FAIL: E1: the made-up file is still at %s\n" % self.signin, out)

    def test_a_program_that_fails_the_rehearsal_ends_it(self):
        self.from_e1()
        self.write("running", "77 900 %d %d /usr/local/lib/derm/bin/claude\n" % ((os.getuid(),) * 2))
        out = self.turns(code=1)
        self.assertIn("STOPPED before E1: store_expiry.py: not judged: a program of the account is running", out)
        self.assertIn("g2b-turns: FAIL: stopped", out)
        self.assertNotIn("REHEARSAL", out)
        self.assertEqual((self.ledger(), self.ran()), ([], []))
        self.assertFalse(self.signin.exists())
        self.clean()
        self.way_out()

    def test_a_stop_while_the_made_up_file_is_there(self):
        self.from_e1()
        t = self.ci / "g2b/turns.sh"
        was = t.read_text()
        at = "\tif expire; then\n"
        self.assertEqual(was.count(at), 1)
        for sig, code in (("TERM", 143), ("KILL", -signal.SIGKILL)):
            t.write_text(was.replace(at, "\tkill -%s $$; sleep 1\n" % sig + at))
            out = self.turns(code=code)
            self.assertNotIn("REHEARSAL", out)
            if sig == "TERM":
                self.assertNotIn("LEFT", out)
                self.assertFalse(self.signin.exists())
                self.clean()
                for p in self.ev.iterdir():
                    p.unlink()
        # After a KILL the way out stops at it, as at any sign-in.
        self.assertIn("made-up", self.signin.read_text())
        self.assertIn("a sign-in may be live; nothing was removed", self.way_out(4, "STOPPED"))
        self.signin.unlink()
        self.way_out()
        self.nothing_changed()

    def test_a_file_that_is_there_is_not_the_rehearsals_to_take(self):
        # An empty one is no sign-in (g2b-exit.sh), and still somebody's.
        self.from_e1()
        self.signin.write_text("")
        out = self.turns(code=1)
        self.assertIn("FAIL: E1: no made-up file could be put at", out)
        self.assertNotIn("REHEARSAL", out)
        self.assertEqual((self.signin.read_text(), self.expiries()), ("", []))
        self.clean()

    def test_a_real_run_has_an_end_of_its_own(self):
        t = self.ci / "g2b/turns.sh"
        was = t.read_text()
        self.assertEqual(was.count("REAL_PART_LIMIT=3600"), 1)
        t.write_text(was.replace("REAL_PART_LIMIT=3600", "REAL_PART_LIMIT=3").replace("PART_LIMIT=900", "PART_LIMIT=1"))
        self.as_the_macs_runner()
        self.does("hang")
        out = self.turns("real", code=1, SUDO_USER="derm-runner", DERM_CI_MODEL_URL="http://127.0.0.1:9")
        self.assertIn("the time for all turns is over (3 s)", out)
        self.assertEqual(self.ledger(), ["D1 1"])
        self.clean()

    def as_the_macs_runner(self):
        self.write("users", (self.d / "users").read_text() + "derm-runner 501\n")
        self.write("sip", SIP_ON + "\n")
        self.state.write_text(self.state.read_text().replace("person runner", "person derm-runner").replace("signin no", "signin yes"))
        self.write("private/var/lib/derm/agents/cim15/signin/claude-code/.credentials.json", '{"claudeAiOauth":{"refreshToken":"%s"}}' % SECRET)

    def test_nothing_signs_in_or_out_or_writes_a_sign_in(self):
        code = "".join(re.sub(r"(?m)(^|\s)#\s.*$", "", (G2B / f).read_text(encoding="utf-8")) for f in ("turns.sh", "store_facts.py", "approver.py", "turn_facts.py"))
        for word in (r"auth log(in|out)", r"agents log(in|out)", r"\blogout\b", r"uninstall", r"O_RDWR", r"LIFTED", r"TONYS_YES", r"\btruncate\b"):
            self.assertNotRegex(code, word)
        store = (G2B / "store_facts.py").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"os\.open\((.*)\)", store), ["path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK"])
        self.assertNotRegex(store, r"\bopen\((?!path, os\.O_RDONLY)|\.write\(|\"wb?\"")
        # What says that E1 or E2 is not made says it, and no more.
        stop = re.search(r"(?ms)^e_stop\(\) \{.*?^\}$", code).group(0)
        self.assertRegex(stop, r"\n\treturn 1\n\}$")

    def test_the_one_way_to_the_program_that_writes(self):
        # 13 digits of a sign-in are all that is ever written (Expiry).
        code = re.sub(r"(?m)(^|\s)#\s.*$", "", (G2B / "turns.sh").read_text(encoding="utf-8"))

        def body(name):
            return re.search(r"(?ms)^%s\(\) \{.*?^\}$" % name, code).group(0)
        runs = [x.strip() for x in code.splitlines() if "store_expiry.py" in x and "e_stop" not in x and "FAIL" not in x and not x.startswith("cp ")]
        self.assertEqual(runs, ['said="$(account_py "$S/ci/store_expiry.py" "$SLUG" "$SIGNIN")"'])
        self.assertRegex(code, r'(?m)^account_py\(\) \{ \(cd / && as "\$A" [^&|;]*; print\(sys\.executable\)[^&|;]* -I "\$@" 2>/dev/null\); \}$')
        self.assertIn(runs[0], body("expire"))
        # A real run's sign-in, or the rehearsal's made-up file; E1 asks for it
        # before it is counted.
        self.assertIn('case "$MODE:$MADE_UP" in real: | rehearsal:1) ;; *) e_stop E1 ', body("expire"))
        self.assertLess(body("expire").index('case "$MODE:$MADE_UP"'), body("expire").index(runs[0]))
        self.assertEqual(re.findall(r"(?m)^.*(?<!_)\bexpire\b(?!\(\)).*$", code), ["\tif expire; then", '\t[ "$1" != E1 ] || expire || return 1'])
        self.assertIn("\tif expire; then", body("rehearse_e1"))
        for first in ('-ge "$MAX_TURNS"', '-ge "$PART_LIMIT"', "turn_is "):
            self.assertLess(body("attempt").index(first), body("attempt").index("expire || return 1"))
        self.assertLess(body("attempt").index("expire || return 1"), body("attempt").index("state_add turn"))
        self.assertEqual(re.findall(r"(?m)^.*\brehearse_e1\b(?!\(\)).*$", code), ["\tE1:rehearsal) rehearse_e1; return ;;"])
        self.assertEqual(re.findall(r"MADE_UP=\S*", code), ['MADE_UP=""', "MADE_UP=1", 'MADE_UP=""', 'MADE_UP=""'])
        # No sign-in's text comes into the script, or goes to another file.
        for x in code.splitlines():
            if "SIGNIN" in x and not x.startswith("SIGNIN="):
                self.assertRegex(x, r'account_py "\$S/ci/store_(facts|expiry)\.py"|cmp -s - "\$SIGNIN"|echo "  (FAIL|LEFT): |set -C; cat >"\$1"|/bin/rm -f "\$SIGNIN"|there "\$SIGNIN"', x)


SIP_ON, SIP_OFF = test_g2b_mac.SIP_ON, test_g2b_mac.SIP_OFF
for _n in dir(test_g2b_mac.Run):
    if _n.startswith("test_") and _n not in Turns.__dict__:
        # Run's own tests are test_g2b_mac.py's.
        setattr(Turns, _n, None)


if __name__ == "__main__":
    unittest.main()
