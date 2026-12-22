#!/usr/bin/python3
"""G2b stage 1, B1: judges one seam turn (contract G2-macos-accounts.md,
acceptance lines 2 and 8) from what the stand-in model wrote down
(lf_model.py) and the daemon's records of the turn's chat (daemon_client.py
tail). CI's, and g2b-mac.sh's.

  lf_judge.py <chat> <model log> <records> <offered> <call>...

<offered>: "need=Grep,Glob": every request answered with a step offered all
of these; "log": what was offered is a fact, only noted. Either way a turn
with no request that offered a tool fails.
<call>: "<id>|<tool>|<allow or deny>|<reason>|<answer>": the call has exactly
one gate record in the chat, by that tool name, whose
decision and policyAction are both the word given (an ask the approver
answered has policyAction ask) and whose reason is the one given; and exactly
one result, which holds <answer>, and is no error when the call is allowed.

Three writers use kind approval (contracts/events.md; read in the source and
seen in the real daemon's tail, 22 Dec 2026), and their source tells them
apart. "adapter": derm's gate (derm-cli's hook/claude_format/mod.rs,
Decision::event), the call's id in detail.toolUseId: the gate record. "otel":
Claude Code's own log event tool_decision (derm-daemon's
otel_receiver/normalize.rs), the id in detail.attributes.tool_use_id: it says
nothing of derm's gate, so it is a note, at most one a call and only for a
call of this turn. "approval": an ask card (derm-daemon's daemon.rs), which no
turn here should have. That one, and any other approval record, is a FAIL.

Prints "ok <text>", "bad <text>" and "note <text>" lines, then "end <n>",
n being the ok and bad lines. The caller fails a judge with no such end. A
file that is missing or empty gives bad lines, never a skip.
"""

import json
import sys


def lines_of(path):
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    v = json.loads(line)
                except ValueError:
                    continue
                if isinstance(v, dict):
                    out.append(v)
    except OSError:
        pass
    return out


def approvals_of(records, chat):
    """[(source, the id of its call, detail)]"""
    out = []
    for r in records:
        e = r.get("event")
        if chat and isinstance(e, dict) and e.get("kind") == "approval" and e.get("chatId") == chat:
            d = e.get("detail")
            d = d if isinstance(d, dict) else {}
            a = d.get("attributes")
            own = a.get("tool_use_id") if isinstance(a, dict) else None
            source = e.get("source")
            if source == "adapter":
                cid = d.get("toolUseId")
            elif source == "otel":
                cid = own
            else:
                cid = d.get("toolUseId") or own or d.get("requestId")
            out.append((source, cid, d))
    return out


def short(v, most=300):
    return " ".join(str(v).split())[:most]


def judge(chat, log, records, offered, calls):
    """[(ok, bad or note, text)]"""
    out = []

    def check(good, right, wrong):
        out.append(("ok", right) if good else ("bad", wrong))

    requests = [r for r in log if "request" in r and r.get("offered")]
    for tools in sorted({",".join(map(str, r["offered"])) for r in requests}):
        n = [r["request"] for r in requests if ",".join(map(str, r["offered"])) == tools]
        out.append(("note", "requests %s offered: %s" % (",".join(map(str, n)), tools)))
    if offered == "log":
        check(requests, "the tools each request offered are logged", "not judged: no request offered a tool")
    else:
        need = [t for t in offered[len("need="):].split(",") if t] if offered.startswith("need=") else []
        steps = [r for r in requests if r.get("sent") or r.get("missing")]
        lacking = [r["request"] for r in steps if not set(need) <= set(r["offered"])]
        check(need and steps and not lacking,
              "%s offered in each of the %d requests that drove the turn" % (" and ".join(need), len(steps)),
              "%s not offered: requests %s of the %d that drove the turn" % (" and ".join(need) or "nothing named", lacking, len(steps)))

    approvals = approvals_of(records, chat)
    gate = [(cid, d) for source, cid, d in approvals if source == "adapter"]
    for call in calls:
        cid, tool, decision, reason, answer = call.split("|", 4)
        mine = [d for i, d in gate if i == cid]
        got = [tuple(d.get(k) for k in ("tool", "decision", "policyAction", "reason")) for d in mine]
        check(got == [(tool, decision, decision, reason)],
              "%s: one gate record, %s by the policy file (%s)" % (cid, decision, reason),
              "%s: %d gate records, not one of (%s, %s, %s, %s): %s" % (cid, len(got), tool, decision, decision, reason, short(got)))
        results = [r for r in log if "step" in r and r.get("id") == cid]
        texts = {json.dumps([r.get("step"), r.get("text"), bool(r.get("is_error"))]) for r in results}
        good = bool(answer) and len(texts) == 1 and answer in str(results[0].get("text"))
        if decision == "allow":
            good = good and not results[0].get("is_error")
        check(good, "%s: one result, holding '%s'" % (cid, answer),
              "%s: not one good result holding '%s': %s" % (cid, answer, short(sorted(texts))))
    ids = [call.split("|", 1)[0] for call in calls]
    # The daemon writes no toolUseId in an otel record's own detail.
    own = [(cid, d) for source, cid, d in approvals if source == "otel" and cid in ids and "toolUseId" not in d]
    for cid, d in own:
        out.append(("note", "%s: Claude Code's own record of it (otel): %s" % (cid, short(d["attributes"].get("decision")))))
    others = len(approvals) - len(gate) - len({cid for cid, _ in own})
    check(calls and not others and sorted(str(cid) for cid, _ in gate) == sorted(ids),
          "the chat has %d gate records, one per call" % len(gate),
          "the chat '%s' has %d gate records for %d calls, and %d approval records that are neither the gate's nor Claude Code's one for a call: %s"
          % (chat, len(gate), len(calls), others, short(", ".join("%s %s" % (source, cid) for source, cid, _ in approvals), 4000)))
    return out


def main(argv):
    chat, log, records, offered = argv[:4]
    out = judge(chat, lines_of(log), lines_of(records), offered, argv[4:])
    for word, text in out:
        print("%s %s" % (word, " ".join(text.split())))
    print("end %d" % sum(1 for word, _ in out if word != "note"))


if __name__ == "__main__":
    main(sys.argv[1:])
