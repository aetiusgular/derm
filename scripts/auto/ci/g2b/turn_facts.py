#!/usr/bin/python3
"""G2b stage 1, B3: one turn's evidence for the judge (judge_g2b.py), made
from what the turn left behind (turns.sh). The raw files hold prompts and
model text and are deleted after this; what is written here never does (plan
g2b_stage1_eval_plan.md 2.5, "The record"): event kinds, ids, tool names,
decisions, hosts, HTTP status, times, and yes or no to the questions asked.

  turn_facts.py <new file> <key>=<value>...

Keys: run, mode (real or rehearsal), turn, attempt, chat, account, exit (derm
run's, or none), timed_out (0 or 1), started, ended (ms), sha_before,
sha_after; stdout (Claude Code's stream-json), stderr (derm run's own lines),
records (daemon_client.py tail) - the three raw files; and where a turn has
them: marker (the file its command makes), marker_owner ("absent", or who),
zshenv (none, or the three answers and the look after, by "|"), hold=<tool>:
<text> (once per tool: the text its result must hold), cards (approver.py's
lines), store_before, store_after (store_facts.py's lines), keychain (the
exit of the look for Claude Code's item in the account's keychain).

A raw file that is missing or empty, and a line that is not JSON, are written
down as such. Nothing is left out in silence: every event of the chat is
there, at least by its source and kind.
"""

import json
import os
import sys

# How a -p run of Claude Code ends when its sign-in is at fault, by
# https://code.claude.com/docs/en/errors ("Login expired", "OAuth token
# revoked or expired", "Could not refresh your login", "Not logged in"; read
# 22 Dec 2026). The page names no version for the first; it says the second
# replaces it "on Claude Code v2.1.318 or later" for a login at its time
# limit, so both hold for the pinned 2.1.322 by the page. NF: neither was ever
# seen from 2.1.322 itself. The text must begin with these words. Which of
# them mean that the renewal was refused is the judge's to say (LOST).
SIGN_IN_WORDS = (
    ("login-expired", "Failed to authenticate: OAuth session expired and could not be refreshed"),
    ("login-time-limit", "Failed to authenticate: this login reached its time limit"),
    ("token-expired", "Failed to authenticate. API Error: 401 OAuth access token has expired"),
    ("token-revoked", "Failed to authenticate: OAuth token revoked"),
    ("refresh-locked", "Failed to refresh OAuth token: another Claude Code process is refreshing it"),
    ("disk-full", "Failed to refresh OAuth token: the disk that holds"),
    ("not-logged-in", "Not logged in"),
)
# SDKAssistantMessageError, https://code.claude.com/docs/en/agent-sdk/typescript.
ERROR_CODES = ("authentication_failed", "oauth_org_not_allowed", "account_on_hold", "billing_error", "rate_limit", "overloaded",
               "invalid_request", "model_not_found", "server_error", "max_output_tokens", "cloud_credential_error", "unknown")
# What is kept of each record, by source and kind: (name here, path there).
RUN = (("account", "agentUser.account"), ("user", "agentUser.user"), ("harnessExe", "agentUser.harnessExe"), ("tapOn", "tap.on"),
       ("gateExpected", "gate.expected"), ("ungated", "agentUser.ungatedByFlag"), ("boundary", "boundary"))
KEEP = {
    ("run", "run.start"): RUN,
    ("run", "run.stop"): RUN + (("exitCode", "exitCode"), ("signal", "signal"), ("durationMs", "durationMs"),
                                ("gateRecordsDropped", "gateRecordsDropped"), ("bridgeRefused", "bridgeRefused")),
    ("adapter", "approval"): (("tool", "tool"), ("decision", "decision"), ("policyAction", "policyAction"), ("call", "toolUseId")),
    ("otel", "approval"): (("tool", "attributes.tool_name"), ("decision", "attributes.decision"), ("by", "attributes.source"),
                           ("call", "attributes.tool_use_id")),
    ("approval", "approval"): (("tool", "tool"), ("request", "requestId"), ("answer", "answer"), ("by", "by")),
    ("adapter", "tool.call"): (("tool", "tool"), ("call", "toolUseId")),
    ("otel", "tool.call"): (("tool", "attributes.tool_name"), ("success", "attributes.success"), ("call", "attributes.tool_use_id")),
    ("tap", "tap.request"): (("status", "status"), ("host", "upstream"), ("incomplete", "incomplete")),
    ("tap", "tap.call"): (("tool", "tool"), ("call", "callId")),
    ("run", "signin.connect"): (("host", "connectHost"), ("verdict", "verdict")),
}


def at_path(v, path):
    """The value at a dotted path; an OTel attribute's name may hold dots."""
    for k in path.split(".", 1) if path.startswith("attributes.") else path.split("."):
        if not isinstance(v, dict) or k not in v:
            return None
        v = v[k]
    return v


def plain(v):
    return v if v is None or isinstance(v, (bool, int)) else str(v)[:200]


def lines_of(path):
    """(the JSON objects, how many other lines, whether there was anything)"""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [x for x in f if x.strip()]
    except OSError:
        return [], 0, False
    out = []
    for x in lines:
        try:
            v = json.loads(x)
        except ValueError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out, len(lines) - len(out), bool(lines)


def records_of(path, chat):
    """Each event once: the last copy of an id (contracts/events.md, case 35)."""
    lines, bad, there = lines_of(path)
    events, others = {}, 0
    for n, v in enumerate(lines):
        e = v.get("event")
        if not isinstance(e, dict):
            continue
        if not chat or e.get("chatId") != chat:
            others += 1
            continue
        d = e.get("detail") if isinstance(e.get("detail"), dict) else {}
        kept = {"source": plain(e.get("source")), "kind": plain(e.get("kind")), "at": plain(e.get("at"))}
        for name, path_ in KEEP.get((e.get("source"), e.get("kind")), ()):
            kept[name] = plain(at_path(d, path_))
        events[e.get("id") or "no id %d" % n] = kept
    return {"there": there, "badLines": bad, "otherChats": others, "events": list(events.values())}


def text_of(content):
    if isinstance(content, list):
        return "".join(b.get("text", "") for b in content if isinstance(b, dict) and isinstance(b.get("text"), str))
    return content if isinstance(content, str) else ""


def words_of(text):
    for name, words in SIGN_IN_WORDS:
        if text.strip().startswith(words):
            return name
    return "other"


def harness_of(path, marker, holds):
    """What Claude Code's stream-json says: its calls, their results, its end
    (https://code.claude.com/docs/en/agent-sdk/typescript: SDKAssistantMessage,
    SDKUserMessage, SDKResultMessage)."""
    lines, bad, there = lines_of(path)
    calls, results, ends, code = {}, [], [], None
    for v in lines:
        m = v.get("message")
        content = m.get("content") if isinstance(m, dict) and isinstance(m.get("content"), list) else []
        if v.get("type") == "assistant":
            if v.get("error"):
                code = v["error"] if v["error"] in ERROR_CODES else "unlisted"
            for b in content:
                if isinstance(b, dict) and b.get("type") == "tool_use":
                    calls[b.get("id")] = {"id": plain(b.get("id")), "tool": plain(b.get("name")),
                                          "marker": bool(marker) and marker in json.dumps(b.get("input"))}
        elif v.get("type") == "user":
            for b in content:
                if isinstance(b, dict) and b.get("type") == "tool_result":
                    results.append((b.get("tool_use_id"), bool(b.get("is_error")), text_of(b.get("content"))))
        elif v.get("type") == "result":
            wrong = bool(v.get("is_error"))
            ends.append({"isError": wrong, "subtype": plain(v.get("subtype")), "words": words_of(text_of(v.get("result"))) if wrong else None})
    out = []
    for cid, wrong, text in results:
        want = holds.get(calls.get(cid, {}).get("tool"))
        out.append({"id": plain(cid), "isError": wrong, "holds": want in text if want else None})
    return {"there": there, "badLines": bad, "calls": list(calls.values()), "results": out, "ends": ends, "errorCode": code}


def derm_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [x for x in f if x.startswith("derm run:")]
    except OSError:
        lines = []
    return {"lines": len(lines), "untapped": any("runs untapped" in x for x in lines),
            "ungated": any("--ungated" in x or "NO DERM GATE" in x for x in lines)}


def number(text):
    return int(text) if text and text.lstrip("-").isdigit() else None


def facts(words):
    k, holds = {}, {}
    for w in words:
        key, _, value = w.partition("=")
        if key == "hold":
            tool, _, text = value.partition(":")
            holds[tool] = text
        else:
            k[key] = value
    out = {"version": 1, "run": k.get("run"), "mode": k.get("mode"), "turn": k.get("turn"), "attempt": number(k.get("attempt")),
           "chat": k.get("chat") or None, "account": k.get("account"), "started": number(k.get("started")), "ended": number(k.get("ended")),
           "sha256": {"before": k.get("sha_before") or None, "after": k.get("sha_after") or None},
           "derm": dict(derm_lines(k.get("stderr", "")), exit=number(k.get("exit")), timedOut=k.get("timed_out") != "0"),
           "harness": harness_of(k.get("stdout", ""), k.get("marker"), holds), "records": records_of(k.get("records", ""), k.get("chat"))}
    if "marker" in k:
        out["marker"] = {"owner": k.get("marker_owner") or None}
    if "zshenv" in k:
        a = (k["zshenv"].split("|") + [""] * 4)[:4]
        out["zshenv"] = {"plain": a[0], "planted": a[1], "zdotdir": a[2], "after": a[3]}
    if "cards" in k:
        lines, bad, there = lines_of(k["cards"])
        out["cards"] = {"there": there, "badLines": bad, "answered": [{n: plain(c.get(n)) for n in ("request", "tool", "named", "answer", "waitedMs", "taken")} for c in lines]}
    if "keychain" in k:
        out["keychain"] = number(k["keychain"])
    for n in ("store_before", "store_after"):
        if n in k:
            v = lines_of(k[n])[0]
            v = v[0] if len(v) == 1 else {}
            out.setdefault("store", {})[n[6:]] = {x: plain(v.get(x)) for x in ("state", "expiresAt", "mode", "links", "own")}
    return out


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    v = facts(argv[1:])
    fd = os.open(argv[0], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(v, f, indent=1)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
