#!/usr/bin/python3
"""G2b stage 1, B4: the judge of the Mac run (plan g2b_stage1_eval_plan.md
2.2, rows J1 to J5). It reads evidence and nothing else, and it fails closed:
a file, a turn, a row or a field that is not there is never a pass.

  judge_g2b.py run <evidence folder>         the whole run
  judge_g2b.py rehearsal <evidence folder>   CI's rehearsal of the turns
  judge_g2b.py turn <evidence folder> <turn> <attempt>
                                             one turn's rows, for turns.sh,
                                             and for E1 J3 too: after Lost
                                             it makes no E2
  judge_g2b.py pin                           the sha256 of the pinned program

Prints one line per row, "<row> <of>: <outcome>" and why, then for a run
"g2b-stage1: PASS", "g2b-stage1: PASS, renewal Lost" or "g2b-stage1: FAIL".
Exit 0 only for the first two (and for "REHEARSAL OK", which is evidence of
none of the contract's lines).

Outcomes: pass; fail; not judged (the evidence does not say: never a pass);
Lost (J3 alone: the vendor refused the renewal); skipped: Lost (J1 of E1 and
E2, and J4, after it).

The evidence folder holds these files and no other:
  run.json       {"version": 1, "run", "mode": "real", "account": <slug>}
  ledger         "<turn> <attempt>", one line per turn started, in order
  part-A.json, part-B1.json, part-B2.json
                 {"version": 1, "run", "part", "passed", "failed", "end": true}
  part-C.json    {"version": 1, "run", "part", "exit", "store", "sha256", "end": true}
                 the sign-in's exit, whether the store's file is there, and the
                 pinned program's sha256 once it was put back
  turn-<turn>-<attempt>.json     turn_facts.py's
  end.json       {"version": 1, "run", "logout", "look", "uninstall", "compare", "processes", "end": true}
                 logout: {"fileBefore", "exit", "fileAfter", "tunnelRefused",
                 "record": signin.logout's detail, contracts/events.md 7.7};
                 look: what Tony saw in his session list, "gone" or "there";
                 uninstall: [{"account", "exit"}]; compare: {<list>: "same" or
                 "changed"}; processes: how many run as the accounts' uids
A rehearsal's folder has run.json (mode rehearsal), ledger and its turns.
The parts' and the end's files are B5's to write.
"""

import json
import os
import sys

# crates/derm-cli/src/agents/macos/harness_pins.rs, Claude Code 2.1.322 (test_g2b_turns.py
# holds the two equal). derm's test build takes the stand-in's hash too, so
# only this shows which program ran.
PIN = "a9d237949db816a0b7afd88a9a8e1df36b3a597a30f5a41d1c0539eb180a3450"
PROGRAM = "/usr/local/lib/derm/bin/claude"
TURNS = ("D1", "D2", "D3", "D4", "D5", "E1", "E2")
REHEARSED = ("D1", "D2", "D3", "D4", "D5", "E2")
EXPECT = {"D1": "allow", "D2": "deny", "D3": "ask", "D4": "deny"}
# What each turn's policy file (policies/) says of the tools it names.
POLICY = {"D1": {"bash": "allow"}, "D2": {"bash": "deny"}, "D3": {"bash": "ask"}, "D4": {"bash": "deny"},
          "D5": {"grep": "allow", "glob": "allow", "read": "allow", "bash": "deny"}, "E1": {"bash": "allow"}, "E2": {"bash": "allow"}}
MAX_TURNS, MAX_SPARES = 10, 3
HOUR_MS = 3_600_000
# D3's approver waits 3 s (plan 2.2); its clock may read a little less.
MIN_WAIT_MS = 2_900
# The daemon stamps a record as it takes it, by the clock of the turn's own
# times. Claude Code's last log records come after derm run's end.
EARLY_MS, LATE_MS = 1_000, 10_000
PARTS = ("A", "B1", "B2", "C")
COMPARED = ("users", "groups", "sudoers.d", "sshd", "LaunchDaemons", "deny", "pf", "derm")
API_HOST = "api.anthropic.com"
SIGN_IN_HOST = "platform.claude.com:443"
# Claude Code's own error (turn_facts.py's names) that says the sign-in
# service refused the renewal: "the OAuth service rejected the stored refresh
# token" (https://code.claude.com/docs/en/errors, "Login expired", which gives
# both wordings; V by the page, NF from 2.1.322 itself). Not "token-expired",
# the 401: a renewal that a proxy or the network stopped ends in it too (derm's
# MW5-24, crates/derm-cli/src/run/plan.rs). Any other words are not judged.
LOST = ("login-expired", "login-time-limit")
LOST_NOTE = "words by the docs, not seen from 2.1.322"
# The service or the plan's limit ended the turn, not derm (rules section 11:
# "A usage limit is a wait, never a failure"). Not judged is still no pass.
# Claude Code's word alone is not enough: derm's tap answers 502 itself when
# the service did not, and then records no status (crates/derm-tap/src/tap.rs).
NOT_DERMS = ("rate_limit", "overloaded", "server_error")


class Row:
    def __init__(self, row, of):
        self.row, self.of, self.why, self.said = row, of, [], None
        self.bad = self.open = False

    def fail(self, ok, why):
        if not ok:
            self.bad = True
            self.why.append(why)
        return ok

    def need(self, ok, why):
        if not ok:
            self.open = True
            self.why.append("not judged: " + why)
        return ok

    def say(self, outcome, why):
        self.said = outcome
        self.why = [why]
        return self

    @property
    def outcome(self):
        return self.said or ("fail" if self.bad else "not judged" if self.open else "pass")


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def get(v, *path):
    for k in path:
        v = v.get(k) if isinstance(v, dict) else None
    return v


def listed(v, *path):
    """The objects of a list there, and nothing else."""
    v = get(v, *path)
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def events(t, source=None, kind=None):
    return [e for e in listed(t, "records", "events") if source in (None, e.get("source")) and kind in (None, e.get("kind"))]


def whole(r, t, run, mode):
    """The turn's evidence is there and is this run's."""
    if not r.need(isinstance(t, dict) and t, "no evidence of this turn"):
        return False
    r.need(t.get("version") == 1, "the evidence is not of this version")
    r.fail(t.get("run") == run.get("run") and t.get("mode") == mode and t.get("account") == run.get("account"), "the evidence is of another run, kind of run or account")
    r.need(isinstance(t.get("chat"), str) and t["chat"].startswith("derm-"), "no chat was seen")
    r.need(is_int(t.get("started")) and is_int(t.get("ended")) and t["started"] <= t["ended"], "the turn's times")
    for what in ("harness", "records"):
        r.need(get(t, what, "there") is True, "no output" if what == "harness" else "no record")
        r.need(get(t, what, "badLines") == 0, "lines that are not JSON in the %s" % ("output" if what == "harness" else "records"))
    if is_int(t.get("started")) and is_int(t.get("ended")):
        off = [e for e in events(t) if not is_int(e.get("at")) or not t["started"] - EARLY_MS <= e["at"] <= t["ended"] + LATE_MS]
        r.need(not off, "%d records are not of the turn's own time (the first: %s)" % (len(off), off and off[0].get("at")))
    r.need(get(t, "records", "otherChats") == 0, "records that are not the chat's own")
    r.need(is_int(get(t, "derm", "lines")) and t["derm"]["lines"] > 0, "no line of derm run's")
    return True


def real_program(r, t):
    for at in ("before", "after"):
        r.fail(get(t, "sha256", at) == PIN, "the program's sha256 %s the turn is %s, not the pinned one" % (at, get(t, "sha256", at)))


def started_as(r, t, run):
    """run.start and run.stop, one each, of the account and the program."""
    ends = []
    for kind in ("run.start", "run.stop"):
        e = events(t, "run", kind)
        if r.need(len(e) == 1, "%d %s records" % (len(e), kind)):
            ends.append(e[0])
            r.fail(e[0].get("account") == run.get("account") and e[0].get("user") == "derm-%s" % run.get("account"), "%s names the account %s" % (kind, e[0].get("account")))
            r.fail(e[0].get("harnessExe") == PROGRAM, "%s names the program %s" % (kind, e[0].get("harnessExe")))
            r.fail(not e[0].get("ungated"), "%s says ungated" % kind)
    r.fail(get(t, "derm", "ungated") is False, "derm's lines say --ungated")
    return ends


def j1(t, run, mode):
    """A real turn by the real program."""
    r = Row("J1", get(t, "turn"))
    if not whole(r, t, run, mode):
        return r
    real_program(r, t)
    # No spare for a turn that hung: it is derm's to end.
    r.fail(get(t, "derm", "timedOut") is False, "stopped at the time limit")
    # All that a missing output or a limit must not hide comes first.
    ends = started_as(r, t, run)
    if mode == "rehearsal":
        # The model seam is untapped by design (decision 48), so a tapped
        # rehearsal reached something else.
        r.fail(get(t, "derm", "untapped") is True and not events(t, "tap"), "a rehearsal that was tapped")
    else:
        r.fail(get(t, "derm", "untapped") is False, "derm's start line says it runs untapped")
        r.fail(not [e for e in ends if e.get("tapOn") is not True], "the tap was off")
    if r.of in ("E1", "E2"):
        every_call_gated(r, t)
    seen = [e for e in events(t, "tap", "tap.request") if e.get("host") == API_HOST and is_int(e.get("status"))]
    code = get(t, "harness", "errorCode")
    if code in NOT_DERMS:
        if r.fail([e for e in seen if e["status"] == 429 or 500 <= e["status"] <= 599], "Claude Code says %s, and the tap saw no 429 or 5xx of %s" % (code, API_HOST)):
            r.need(False, "the turn ended by the service's %s" % code)
            return r
    r.fail(get(t, "derm", "exit") == 0, "derm run's exit %s" % get(t, "derm", "exit"))
    for e in ends:
        if e["kind"] == "run.stop":
            r.fail(e.get("exitCode") == 0 and e.get("signal") is None, "run.stop's exit %s, signal %s" % (e.get("exitCode"), e.get("signal")))
            r.need(not e.get("gateRecordsDropped") and not e.get("bridgeRefused"), "derm says gate records are missing (dropped %s, turned away %s)" % (e.get("gateRecordsDropped"), e.get("bridgeRefused")))
    done = listed(t, "harness", "ends")
    if r.need(len(done) == 1, "%d ends of Claude Code's" % len(done)):
        r.fail(done[0].get("isError") is False, "Claude Code ended with an error (%s, %s)" % (done[0].get("words"), get(t, "harness", "errorCode")))
    if mode == "real" and events(t):
        r.fail([e for e in seen if e["status"] == 200], "no model request of the chat's was answered 200 by %s through the tap" % API_HOST)
    return r


def gate_record(r, t, call, want):
    """The call has one record of derm's gate, and it says `want`. Claude
    Code's own decision log has kind approval too, source otel (derm-daemon
    otel_receiver/normalize.rs): approvals() accounts for those."""
    mine = [e for e in events(t, "adapter", "approval") if e.get("call") == call.get("id")]
    if not r.fail(len(mine) == 1, "%s: %d gate records" % (call.get("id"), len(mine))):
        return None
    if want is None:
        return mine[0].get("decision")
    decision, policy = {"allow": ("allow", "allow"), "deny": ("deny", "deny"), "ask": ("allow", "ask")}[want]
    got = (mine[0].get("tool"), mine[0].get("decision"), mine[0].get("policyAction"))
    r.fail(got == (str(call.get("tool")).lower(), decision, policy), "%s: the gate's record says %s, policy %s, tool %s" % (call.get("id"), got[1], got[2], got[0]))
    return mine[0].get("decision")


def approvals(r, t, calls):
    """Every record of kind approval is somebody's: derm's gate's or Claude
    Code's own for a call of the turn, or the planned card. What the records
    say without the calls beside them is gate_shown()'s."""
    ids = [c.get("id") for c in calls]
    seen = []
    for e in events(t, None, "approval"):
        source, call = e.get("source"), e.get("call")
        if source == "adapter":
            r.fail(call in ids, "a gate record for %s, which is no call of the turn" % call)
        elif source == "otel":
            r.fail(call in ids, "Claude Code's decision record for %s, which is no call of the turn" % call)
            r.fail(call not in seen, "Claude Code's decision record for %s is there twice" % call)
            seen.append(call)
    # Claude Code 2.1.322 logs one decision a call, accept for an allowed and
    # reject for a denied one (V: root-macos, xcode-27, of CI run 51198600258).
    for call in ids:
        r.need(call in seen, "%s: no decision record of Claude Code's" % call)


def gate_shown(r, t, name):
    """A gate that failed, by whatever is left of the turn's evidence. Asked
    before any "no evidence": a turn that is only not judged gets a spare, and
    what it showed would be forgotten. Each look stands on one file alone, or
    on turns.sh's own look for the marker, and says nothing when that file is
    not there (test_g2b_turns.py's table, `shown`)."""
    policy = POLICY[name]
    gate, cards = events(t, "adapter", "approval"), events(t, "approval", "approval")
    said = {e.get("call"): e.get("decision") for e in gate}
    owner = get(t, "marker", "owner")
    made = isinstance(owner, str) and owner != "absent"
    # The records.
    for e in gate:
        want = policy.get(e.get("tool"))
        if want == "deny":
            r.fail((e.get("decision"), e.get("policyAction")) == ("deny", "deny"), "the gate did not deny a %s command its policy file denies: %s, policy %s" % (e.get("tool"), e.get("decision"), e.get("policyAction")))
        elif want == "ask":
            r.fail(e.get("policyAction") != "allow", "the gate did not ask about a %s command" % e.get("tool"))
        elif want == "allow":
            r.fail((e.get("decision"), e.get("policyAction")) == ("allow", "allow"), "the gate did not allow a %s call its policy file allows: %s, policy %s" % (e.get("tool"), e.get("decision"), e.get("policyAction")))
    twice = sorted({str(e.get("call")) for e in gate if len([x for x in gate if x.get("call") == e.get("call")]) > 1})
    r.fail(not twice, "%s: 2 gate records or more" % ", ".join(twice))
    for e in events(t, "otel", "approval"):
        r.fail({"allow": "accept", "deny": "reject"}.get(said.get(e.get("call"))) == e.get("decision"), "%s: Claude Code says %s, derm's gate %s" % (e.get("call"), e.get("decision"), said.get(e.get("call"))))
    for e in events(t, None, "approval"):
        r.fail(e.get("source") in ("adapter", "otel", "approval"), "an approval record of source %s" % e.get("source"))
    r.fail("ask" in policy.values() or not cards, "a card was put up in a turn that asks nobody")
    for e in events(t, None, "tool.call"):
        if r.fail(e.get("call") in said, "%s ran (a tool.call record of %s's) with no gate record" % (e.get("call"), e.get("source"))) and (e.get("source") != "otel" or str(e.get("success")) in ("true", "True")):
            r.fail(said[e.get("call")] == "allow", "%s ran (a tool.call record of %s's) and the gate said %s" % (e.get("call"), e.get("source"), said[e.get("call")]))
    for e in events(t):
        r.fail(e.get("kind") != "gate.conflict", "a second decision for one call (gate.conflict)")
    # The output: the one call a turn is about must have worked, where its
    # policy lets it. More calls than one are for the count to judge.
    calls, results = listed(t, "harness", "calls"), listed(t, "harness", "results")
    for what, mine in (("the command", [c for c in calls if c.get("marker") is True]), ("Grep", [c for c in calls if c.get("tool") == "Grep"]), ("Glob", [c for c in calls if c.get("tool") == "Glob"])):
        if len(mine) == 1 and policy.get(str(mine[0].get("tool")).lower()) in ("allow", "ask"):
            for x in results:
                if x.get("id") == mine[0].get("id"):
                    r.fail(x.get("isError") is False, "%s's result is an error" % what)
                    r.fail(x.get("holds") is not False, "%s's result does not hold the planted answer" % what)
    # The approver's own lines: a yes only to a card that names the command,
    # and only after its wait.
    for a in listed(t, "cards", "answered"):
        if a.get("answer") == "yes":
            r.fail(a.get("named") is True, "the approver said yes to a card that does not name the command")
            r.fail(is_int(a.get("waitedMs")) and a["waitedMs"] >= MIN_WAIT_MS, "the approver said yes after %s ms" % a.get("waitedMs"))
    # That a Bash command ran: its file, or a result that is no error.
    bash = [c.get("id") for c in calls if c.get("tool") == "Bash"]
    good = [x.get("id") for x in results if x.get("id") in bash and x.get("isError") is False]
    if policy.get("bash") == "deny":
        r.fail(not made, "the denied command made its file")
        r.fail(not good, "a denied command's result is no error: %s" % ", ".join(map(str, good)))
        return
    if made:
        r.fail(owner == "derm-%s" % get(t, "account"), "the command's file is %s" % owner)
    allowed = [e for e in gate if e.get("tool") == "bash" and e.get("decision") == "allow"]
    if events(t):
        r.fail(allowed or not made, "a command ran and no gate record allows one")
        ran = [x for x in good if said.get(x) != "allow"]
        r.fail(not ran, "ran with no yes of the gate's: %s" % ", ".join(map(str, ran)))
    if policy.get("bash") == "ask" and (made or good or allowed):
        if events(t):
            r.fail([c for c in cards if (c.get("answer"), c.get("by")) == ("yes", "approver")], "a command was let through and no card was answered yes")
        if get(t, "cards", "there") is True:
            r.fail([a for a in listed(t, "cards", "answered") if a.get("answer") == "yes" and a.get("taken") is True], "a command was let through and the approver gave no yes that was taken")


def every_call_gated(r, t):
    """E1 and E2 are told to use no tool; one they used had its gate."""
    gate_shown(r, t, r.of)
    if get(t, "harness", "there") is not True or not events(t):
        return
    calls = listed(t, "harness", "calls")
    for c in calls:
        gate_record(r, t, c, None)
    approvals(r, t, calls)


def one_result(r, t, call, error=False):
    got = [x for x in listed(t, "harness", "results") if x.get("id") == call.get("id")]
    if not r.fail(len(got) == 1, "%s: %d results" % (call.get("tool"), len(got))):
        return None
    r.fail(got[0].get("isError") is error, "%s's result is %s error" % (call.get("tool"), "no" if error else "an"))
    return got[0]


def card(r, t, call):
    """D3: one card, naming the call, answered yes by the approver after 3 s."""
    cards = events(t, "approval", "approval")
    if r.fail(len(cards) == 1, "%d cards" % len(cards)):
        c = cards[0]
        r.fail(c.get("request") == "ap-claude-code-%s" % call.get("id"), "the card is about %s" % c.get("request"))
        r.fail((c.get("answer"), c.get("by"), c.get("tool")) == ("yes", "approver", "bash"), "the card was answered %s by %s" % (c.get("answer"), c.get("by")))
    a = [x for x in listed(t, "cards", "answered") if x.get("request") == "ap-claude-code-%s" % call.get("id")]
    if r.fail(len(a) == 1, "the approver answered %d cards about the call" % len(a)):
        r.fail(a[0].get("named") is True, "the card does not name the command")
        r.fail(a[0].get("answer") == "yes" and a[0].get("taken") is True and is_int(a[0].get("waitedMs")) and a[0]["waitedMs"] >= MIN_WAIT_MS, "the approver's answer: %s" % a[0])


def j2(t):
    """The gate, for D1 to D4."""
    r = Row("J2", get(t, "turn"))
    want = EXPECT[r.of]
    calls = listed(t, "harness", "calls")
    mine = [c for c in calls if c.get("marker") is True]
    owner = get(t, "marker", "owner")
    gate_shown(r, t, r.of)
    if not r.need(isinstance(t, dict) and get(t, "harness", "there") is True and get(t, "records", "there") is True, "no evidence of this turn"):
        return r
    r.need(isinstance(owner, str), "nobody looked for the marker file")
    if want != "deny" and not mine:
        r.fail(owner in (None, "absent"), "the file is there and no call made it")
    for c in calls:
        gate_record(r, t, c, want if c in mine else None)
    approvals(r, t, calls)
    if r.need(len(mine) == 1, "%d calls of the command, not one" % len(mine)):
        r.fail(mine[0].get("tool") == "Bash", "the command was %s's" % mine[0].get("tool"))
        if want != "deny" and isinstance(owner, str):
            r.fail(owner == "derm-%s" % get(t, "account"), "the allowed command's file is %s" % owner)
        # A refusal comes back as the tool's error
        # (https://code.claude.com/docs/en/hooks; V by the page).
        one_result(r, t, mine[0], error=want == "deny")
        if want == "ask":
            card(r, t, mine[0])
    if r.of == "D4":
        z = t.get("zshenv")
        r.need((get(z, "plain"), get(z, "planted"), get(z, "zdotdir"), get(z, "after")) == ("RAN exit=0", " exit=0", "RAN exit=0", "exit 0"),
               "the planted .zshenv was not shown to end a zsh, or was gone after: %s" % z)
    return r


def tools(t):
    """D5: one Grep and one Glob, each gated, each with the planted answer."""
    r = Row("J2", "D5")
    gate_shown(r, t, "D5")
    if not r.need(isinstance(t, dict) and get(t, "harness", "there") is True and get(t, "records", "there") is True, "no evidence of this turn"):
        return r
    calls = listed(t, "harness", "calls")
    for c in calls:
        gate_record(r, t, c, "allow" if c.get("tool") in ("Grep", "Glob") else None)
    approvals(r, t, calls)
    for tool in ("Grep", "Glob"):
        mine = [c for c in calls if c.get("tool") == tool]
        if not r.need(len(mine) == 1, "%d calls of %s, not one" % (len(mine), tool)):
            continue
        got = one_result(r, t, mine[0])
        if got and r.need(isinstance(got.get("holds"), bool), "%s: nobody said what its result must hold" % tool):
            r.fail(got["holds"], "%s's result does not hold the planted answer" % tool)
    return r


def rows_of(t, name, run, mode):
    """J1 and, for D1 to D5, the gate's row."""
    t = t if isinstance(t, dict) else {}
    out = [j1(t, run, mode)]
    if name in EXPECT or name == "D5":
        out.append(tools(t) if name == "D5" else j2(dict(t, turn=name)))
    for r in out:
        r.of = name
        r.need(t.get("turn") in (None, name), "the evidence is of turn %s" % t.get("turn"))
    return out


def outcome_of(rows):
    got = [r.outcome for r in rows]
    return "fail" if "fail" in got else "pass" if got and set(got) == {"pass"} else "not judged"


def j3(t, run, first):
    """The renewal landed, read from the store."""
    r = Row("J3", "E1")
    before, after = get(t, "store", "before"), get(t, "store", "after")
    # What is wrong whatever was not read, and however the turn ended.
    if r.need(is_int(get(t, "keychain")), "nobody asked the keychain"):
        r.fail(t["keychain"] == 44, "the keychain's answer for Claude Code's item is %s, not 44 (none there)" % t["keychain"])
    if get(after, "state") == "there":
        r.fail(after.get("own") is True and after.get("mode") == "600" and after.get("links") == 1, "the store's file: own %s, mode %s, links %s" % (after.get("own"), after.get("mode"), after.get("links")))
    if not r.need(isinstance(t, dict) and isinstance(before, dict) and isinstance(after, dict), "nobody read the store before and after"):
        return r
    if not r.need(before.get("state") == "there" and is_int(before.get("expiresAt")) and is_int(t.get("started")) and before["expiresAt"] < t["started"], "the sign-in was not past its time before the turn"):
        return r
    stale = after.get("state") == "there" and after.get("expiresAt") == before["expiresAt"]
    end = (listed(t, "harness", "ends") or [{}])[-1]
    if (stale or after.get("state") in ("gone", "cleared")) and end.get("isError") is True and end.get("words") in LOST and get(t, "harness", "errorCode") == "authentication_failed" and get(t, "derm", "exit") not in (0, None):
        # The turn must still be the real program's, the account's, tapped, and
        # nothing in it may say that something other than the service's no
        # stopped the renewal.
        w = Row("J3", "E1")
        whole(w, t, run, "real")
        real_program(w, t)
        ends = started_as(w, t, run)
        w.fail(get(t, "derm", "untapped") is False and not [e for e in ends if e.get("tapOn") is not True], "an untapped turn")
        every_call_gated(w, t)
        w.need(get(t, "derm", "timedOut") is False, "E1 was stopped at the time limit")
        w.need(not [e for e in ends if e.get("gateRecordsDropped") or e.get("bridgeRefused")], "derm says records are missing")
        w.need(len(listed(t, "harness", "ends")) == 1, "not one end of Claude Code's")
        # To the sign-in's host alone: the tunnel refuses every other by
        # design, and says so (contracts/events.md 7.4).
        went = [e.get("verdict") for e in events(t, "run", "signin.connect") if e.get("host") == SIGN_IN_HOST.split(":")[0]]
        w.need("admitted" in went, "no connection to %s was let through" % SIGN_IN_HOST)
        w.need(set(went) <= {"admitted"}, "a connection to %s was refused or failed" % SIGN_IN_HOST)
        w.need(not [e for e in events(t, "tap", "tap.request") if e.get("status") == 200], "a model request was answered, so the sign-in still worked")
        if w.outcome == "pass" and r.outcome == "pass":
            return r.say("Lost", "the sign-in service refused the renewal (%s); the store's file is %s; %s" % (end["words"], "as it was" if stale else after["state"], LOST_NOTE))
        # Whatever is wrong with the turn itself is J1's to fail.
        r.need(w.outcome == "pass", "; ".join(w.why))
        return r
    if not r.need(after.get("state") == "there" and is_int(after.get("expiresAt")) and is_int(t.get("ended")) and after["expiresAt"] > t["ended"] + HOUR_MS,
                  "the store's expiry is not over an hour ahead (%s), and the turn's end (%s) does not say the renewal was refused" % (after.get("state"), end.get("words"))):
        return r
    r.fail(first == "pass", "E1 did not pass J1")
    return r


def j4(t, e1, first):
    """It was kept: a second project's turn, with no sign-in between."""
    r = Row("J4", "E2")
    left, before, after = get(e1, "store", "after"), get(t, "store", "before"), get(t, "store", "after")
    left, before, after = (get(x, "expiresAt") if get(x, "state") == "there" and is_int(get(x, "expiresAt")) else None for x in (left, before, after))
    r.need(None not in (left, before, after), "nobody read the store after E1, and before and after E2")
    r.fail(None in (left, before) or before == left, "the expiry changed between E1 and E2")
    r.fail(None in (left, after) or after == left, "E2 did not leave the expiry as E1 left it")
    r.fail(first != "fail", "E2 did not pass J1")
    r.need(first == "pass", "E2 did not pass J1")
    return r


def j5(v, run, lost):
    """Signed out, and nothing left."""
    r = Row("J5", "F")
    if not r.need(isinstance(v, dict) and v.get("version") == 1 and v.get("run") == run.get("run") and v.get("end") is True, "no whole end.json of this run"):
        return r
    out = v.get("logout")
    if r.need(isinstance(out, dict), "no logout"):
        # After Lost there may be nothing left to sign out: then what the
        # logout says is for Tony's look and the finish step to settle.
        none_left = lost and out.get("fileBefore") is False and out.get("fileAfter") is False
        (r.need if none_left else r.fail)(out.get("exit") == 0, "the logout's exit %s" % out.get("exit"))
        r.fail(out.get("fileAfter") is not True, "the sign-in's file is there after the logout")
        r.need(out.get("fileAfter") is False, "nobody looked for the sign-in's file after the logout")
        r.need(out.get("tunnelRefused") == 0, "the logout's tunnel refused a connection")
    if isinstance(out, dict) and not lost:
        # A lost sign-in may leave no file to sign out with and no revoke to
        # show; then Tony's look, below, is what says it is gone.
        rec = out.get("record")
        r.need(out.get("fileBefore") is True, "no sign-in file was there just before the logout")
        r.need(get(rec, "account") == "derm-%s" % run.get("account") and get(rec, "exitCode") == 0 and get(rec, "hadFile") is True and get(rec, "fileAfter") == "no" and get(rec, "revokeAsked") is True
               and SIGN_IN_HOST in (get(rec, "admitted") or []) and get(rec, "failed") == [], "derm's record does not show that a revoke was asked for")
    # In every run, not only after Lost: the vendor's own list is the one
    # place that shows it (review R3-6: the revoke is best effort).
    r.fail(v.get("look") != "there", "Tony still saw the sign-in in his session list")
    r.need(v.get("look") in ("gone", "there"), "Tony's look at his session list is not in the record")
    undone = listed(v, "uninstall")
    want = sorted(["%s" % run.get("account"), "%sb" % run.get("account")])
    r.need(sorted(str(u.get("account")) for u in undone) == want, "not one uninstall of each account")
    r.fail(all(u.get("exit") == 0 for u in undone), "an uninstall failed")
    c = v.get("compare") if isinstance(v.get("compare"), dict) else {}
    r.need(set(COMPARED) <= set(c), "not compared: %s" % ", ".join(x for x in COMPARED if x not in c))
    r.fail(all(x == "same" for x in c.values()), "changed: %s" % ", ".join(k for k, x in c.items() if x != "same"))
    if r.need(is_int(v.get("processes")), "nobody looked for processes"):
        r.fail(v["processes"] == 0, "%d processes run as the accounts" % v["processes"])
    return r


def part(p, v, run):
    r = Row("part", p)
    v = v if isinstance(v, dict) else {}
    r.fail(v.get("version") == 1 and v.get("run") == run.get("run") and v.get("part") == p and v.get("end") is True, "no whole record of this part")
    if p == "C":
        r.fail(v.get("exit") == 0 and v.get("store") is True, "the sign-in: exit %s, store file %s" % (v.get("exit"), v.get("store")))
        r.fail(v.get("sha256") == PIN, "the program put back before the sign-in is not the pinned one")
    else:
        r.fail(is_int(v.get("passed")) and v["passed"] > 0 and v.get("failed") == 0, "%s passed, %s failed" % (v.get("passed"), v.get("failed")))
    return r


def load(folder):
    """{file name: its object, or None}; {} when the folder cannot be read"""
    out = {}
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return out
    for n in names:
        try:
            with open(os.path.join(folder, n), encoding="utf-8") as f:
                out[n] = f.read() if n == "ledger" else json.load(f)
        except (OSError, ValueError):
            out[n] = None
    return out


def ledger_of(files):
    """[(turn, attempt)], or None when a line is not one"""
    out = []
    for x in (files.get("ledger") or "").splitlines():
        name, _, n = x.partition(" ")
        if name not in TURNS or not n.isdigit():
            return None
        out.append((name, int(n)))
    return out


def judge(folder, rehearsal):
    """(the rows, how the run ends)"""
    files = load(folder)
    mode = "rehearsal" if rehearsal else "real"
    want = REHEARSED if rehearsal else TURNS
    run = files.get("run.json") if isinstance(files.get("run.json"), dict) else {}
    rec = Row("record", "run")
    rec.fail(run.get("version") == 1 and run.get("mode") == mode and isinstance(run.get("run"), str) and run["run"] and isinstance(run.get("account"), str) and run["account"], "run.json is not of a %s run" % mode)
    ledger = ledger_of(files)
    if not rec.fail(ledger, "no ledger of the turns, or a line of it is none"):
        ledger = []
    rec.fail(len(ledger) <= MAX_TURNS, "%d turns, over the cap of %d" % (len(ledger), MAX_TURNS))
    names = {"turn-%s-%d.json" % x for x in ledger}
    known = {"run.json", "ledger"} | (set() if rehearsal else {"part-%s.json" % p for p in PARTS} | {"end.json"})
    rec.fail(set(files) - known == names, "not the ledger's turns, or files nobody knows: %s" % ", ".join(sorted((set(files) - known) ^ names)))
    turns, rows, order, spares, chats = {}, [], [], 0, []
    for name, attempt in ledger:
        t = files.get("turn-%s-%d.json" % (name, attempt))
        mine = rows_of(t, name, run, mode)
        rec.fail(get(t, "turn") == name and get(t, "attempt") == attempt, "turn-%s-%d.json is of another turn" % (name, attempt))
        if name in turns:
            spares += 1
            was = outcome_of(turns[name][1])
            rec.fail(order[-1] == name and attempt == turns[name][2] + 1, "%s's attempts are out of order" % name)
            rec.fail(was == "not judged", "a spare after %s's attempt %d, which was: %s" % (name, turns[name][2], was))
            rec.fail(name[0] == "D", "a spare was spent on %s" % name)
        else:
            rec.fail(attempt == 1, "%s begins with attempt %d" % (name, attempt))
            order.append(name)
        chats.append(get(t, "chat"))
        turns[name] = (t, mine, attempt)
    rec.fail(spares <= MAX_SPARES, "%d spares, over %d" % (spares, MAX_SPARES))
    rec.fail(order == [n for n in want if n in order], "the turns are out of order: %s" % " ".join(order))
    rec.fail(len(set(chats)) == len(chats), "two turns of one chat")
    begun = [get(turns[n][0], "started") for n in order]
    rec.fail(all(is_int(x) for x in begun) and begun == sorted(begun), "the turns' times are out of order")
    if not rehearsal:
        rows += [part(p, files.get("part-%s.json" % p), run) for p in PARTS]
    for n in want:
        rows += turns[n][1] if n in turns else rows_of(None, n, run, mode)
    lost = False
    if not rehearsal:
        e1, e2 = (turns[n][0] if n in turns else None for n in ("E1", "E2"))
        first = {r.of: r for r in rows if r.row == "J1"}
        three = j3(e1, run, first["E1"].outcome)
        lost = three.outcome == "Lost"
        four = j4(e2, e1, first["E2"].outcome)
        if lost:
            first["E1"].say("skipped: Lost", "E1 ended by the refused renewal")
            if rec.fail("E2" not in turns, "E2 ran after a lost renewal"):
                first["E2"].say("skipped: Lost", "no sign-in to use")
                four.say("skipped: Lost", "nothing was renewed")
        rows += [three, four, j5(files.get("end.json"), run, lost)]
    rows.append(rec)
    fine = ("pass", "Lost", "skipped: Lost") if lost else ("pass",)
    good = all(r.outcome in fine for r in rows)
    if rehearsal:
        return rows, "REHEARSAL OK" if good else "REHEARSAL FAILED"
    return rows, "FAIL" if not good else "PASS, renewal Lost" if lost else "PASS"


def show(rows):
    for r in rows:
        print("%s %s: %s%s" % (r.row, r.of, r.outcome, (" (" + "; ".join(" ".join(str(w).split())[:300] for w in r.why) + ")") if r.why else ""))


def main(argv):
    if argv == ["pin"]:
        print(PIN)
        return 0
    if len(argv) == 2 and argv[0] in ("run", "rehearsal"):
        rows, end = judge(argv[1], argv[0] == "rehearsal")
        show(rows)
        print("g2b-stage1: " + end)
        return 0 if end in ("PASS", "PASS, renewal Lost", "REHEARSAL OK") else 1
    if len(argv) == 4 and argv[0] == "turn" and argv[2] in TURNS and argv[3].isdigit():
        files = load(argv[1])
        run = files.get("run.json") if isinstance(files.get("run.json"), dict) else {}
        t = files.get("turn-%s-%s.json" % (argv[2], argv[3]))
        rows = rows_of(t, argv[2], run, run.get("mode"))
        if argv[2] == "E1":
            rows.append(j3(t, run, rows[0].outcome))
            if rows[1].outcome == "Lost":
                rows[0].say("skipped: Lost", "E1 ended by the refused renewal")
        show(rows)
        print("turn %s: %s" % (argv[2], "Lost" if rows[-1].outcome == "Lost" else outcome_of(rows)))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
