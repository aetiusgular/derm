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
one gate record (kind approval) in the chat, by that tool name, whose
decision and policyAction are both the word given (an ask the approver
answered has policyAction ask) and whose reason is the one given; and exactly
one result, which holds <answer>, and is no error when the call is allowed.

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
    out = []
    for r in records:
        e = r.get("event")
        if chat and isinstance(e, dict) and e.get("kind") == "approval" and e.get("chatId") == chat:
            d = e.get("detail")
            out.append(d if isinstance(d, dict) else {})
    return out


def short(v):
    return " ".join(str(v).split())[:300]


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
    for call in calls:
        cid, tool, decision, reason, answer = call.split("|", 4)
        mine = [d for d in approvals if d.get("toolUseId") == cid]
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
    ids = sorted(str(d.get("toolUseId")) for d in approvals)
    check(calls and len(ids) == len(calls),
          "the chat has %d gate records, one per call" % len(ids),
          "the chat '%s' has %d gate records for %d calls: %s" % (chat, len(ids), len(calls), short(ids)))
    return out


def main(argv):
    chat, log, records, offered = argv[:4]
    out = judge(chat, lines_of(log), lines_of(records), offered, argv[4:])
    for word, text in out:
        print("%s %s" % (word, " ".join(text.split())))
    print("end %d" % sum(1 for word, _ in out if word != "note"))


if __name__ == "__main__":
    main(sys.argv[1:])
