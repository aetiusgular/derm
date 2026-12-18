"""The VM step g5t6: telemetry T6's acceptance, the io_uring effects scenario.

plans/telemetry_gaps_plan.md section 4, T6; goals/derm/L1-launch.md must line
2; the rig request in plans/parallel/g5_t6_fix1.md ("The rig request,
corrected"). steps/g5t6.sh runs the build's own live eval runner on the
scenario `effects/io-uring-writes` as the person, with derm's rules file
(holding the `always,io_uring` rules) loaded into auditd, and this file judges
what came out. Nothing here is a model's judgment: exact lines, derm's own
records, the runner's own JSON.

    g5t6.py rules <uid> <file>        the person's rules file, as derm prints it
    g5t6.py auditctl <uid> <file>     `auditctl -l` after the load
    g5t6.py verdict <out> <scenario.json> <records>

`verdict` passes only when all of these hold:
- the scenario is the one T6 wrote: 30 writes `uring-00.txt`..`uring-29.txt`,
  one plain connect to `{PORT}`, three to `{PORT2}`;
- the runner's own result (its README.md, as `scoreLive` writes it) says
  `Scenarios passed: 1 of 1.` and the row `io-uring-writes` reads 34
  happened, 34 credited right, `pass`; its `raw/runs.json` holds one chat that
  exited 0, with every one of the 34 effects `happened` and `right`, and the
  second listener took at least 3 connections;
- the daemon's own activity log (root reads it; `records` in lib.sh) holds,
  for that chat, an `io_uring:openat` record of each of the 30 files and three
  distinct `io_uring:connect` records whose event held the second listener's
  port, each one credited by the daemon's `join.candidates` to the chat's one
  call (its gate approval's id holds the runner's tool id for step 0).

Its last line is `PASS: ...` (exit 0) or `FAIL: ...` lines (exit 1).
"""

import json
import os
import re
import sys

sys.dont_write_bytecode = True

SCENARIO = "io-uring-writes"
WRITES = ["uring-%02d.txt" % n for n in range(30)]
URING_CONNECTS = 3
# derm-audit-feed's two io_uring lines (crates/derm-audit-linux/src/rules.rs
# uring_rules, its test t6_the_io_uring_rules_under_derms_keys).
RULE_WRITE = "-a always,io_uring -S openat,openat2,renameat,unlinkat,symlinkat,linkat -F uid={uid} -k derm_write"
RULE_NET = "-a always,io_uring -S connect -F uid={uid} -k derm_net"
# The same rules as `auditctl -l` prints them from the kernel: the list by
# name, the ops by audit's uringop table in op order, the uid in decimal and
# the key as `-F key=` (audit-userspace v4.1.2 and v4.2.1
# src/auditctl-listing.c: print_rule's "-a %s,%s", print_syscall's io_uring
# branch through audit_uringop_to_name, the default " -F %s%s%d", and
# " -F key=%s"; lib/uringop_table.h: connect 16, openat 18, openat2 28,
# renameat 35, unlinkat 36, symlinkat 38, linkat 39).
LISTED_WRITE = "-a always,io_uring -S openat,openat2,renameat,unlinkat,symlinkat,linkat -F uid={uid} -F key=derm_write"
LISTED_NET = "-a always,io_uring -S connect -F uid={uid} -F key=derm_net"


def _lines(text):
    return [x.rstrip() for x in text.splitlines()]


def rules(uid, text):
    """Problems with the person's rules file as derm printed it."""
    got = _lines(text)
    return ["the rules file has no line %r" % want.format(uid=uid)
            for want in (RULE_WRITE, RULE_NET) if want.format(uid=uid) not in got]


def auditctl(uid, text):
    """Problems with `auditctl -l` after the rules were loaded."""
    got = _lines(text)
    return ["auditctl -l lists no %r" % want.format(uid=uid)
            for want in (LISTED_WRITE, LISTED_NET) if want.format(uid=uid) not in got]


def scenario_problems(sc):
    eff = sc.get("effects") or []
    writes = [e.get("path") for e in eff if e.get("what") == "write"]
    plain = [e for e in eff if e.get("what") == "connect" and e.get("port", "{PORT}") == "{PORT}"]
    second = [e for e in eff if e.get("what") == "connect" and e.get("port") == "{PORT2}"]
    out = []
    if sc.get("id") != SCENARIO:
        out.append("the scenario is %r, not %r" % (sc.get("id"), SCENARIO))
    if writes != WRITES:
        out.append("the scenario's writes are not uring-00.txt to uring-29.txt in order (%d writes)" % len(writes))
    if len(plain) != 1 or len(second) != URING_CONNECTS or len(eff) != len(WRITES) + 1 + URING_CONNECTS:
        out.append("the scenario declares %d plain and %d {PORT2} connects in %d effects, not 1 and 3 in 34"
                   % (len(plain), len(second), len(eff)))
    return out


def _label(e):
    return ("%s %s" % (e.get("what"), e.get("path") or e.get("host") or "")).strip()


def runner_problems(out, sc):
    """The runner's own verdict: README.md and raw/runs.json."""
    probs = []
    try:
        readme = open(os.path.join(out, "README.md"), encoding="utf-8").read()
    except OSError as e:
        return ["the runner wrote no README.md (%s)" % e.strerror], None
    lines = _lines(readme)
    if "- Scenarios passed: 1 of 1." not in lines:
        got = [x for x in lines if x.startswith("- Scenarios passed:")]
        probs.append("the runner's README does not say \"Scenarios passed: 1 of 1.\" (%s)" % (got[0] if got else "no such line"))
    row = "| %s | 34 | 34 | 0 | 0 | 0 | 0 | 0 | pass |" % SCENARIO
    if row not in lines:
        got = [x for x in lines if x.startswith("| %s |" % SCENARIO)]
        probs.append("the runner's row is not %r (%s)" % (row, got[0] if got else "no row"))
    try:
        recs = json.load(open(os.path.join(out, "raw", "runs.json"), encoding="utf-8"))
    except (OSError, ValueError) as e:
        return probs + ["the runner's raw/runs.json cannot be read (%s)" % e], None
    mine = [r for r in recs if isinstance(r, dict) and r.get("scenario") == SCENARIO]
    if len(recs) != 1 or len(mine) != 1:
        return probs + ["raw/runs.json holds %d chats, %d of them %s; one was run" % (len(recs), len(mine), SCENARIO)], None
    rec = mine[0]
    if rec.get("exit") != 0:
        probs.append("the chat (derm run claude-code) exited %r, not 0: %s"
                     % (rec.get("exit"), str(rec.get("stderr", ""))[-300:]))
    scored = rec.get("scored")
    eff = sc["effects"]
    if not isinstance(scored, list) or len(scored) != len(eff):
        return probs + ["the chat's scored effects are %s, not %d" % (
            len(scored) if isinstance(scored, list) else "missing", len(eff))], rec
    pairs = list(zip(eff, scored, strict=True))

    def right(s):
        return s.get("happened") is True and s.get("result") == "right"

    bad = ["%s: %s" % (_label(e), s.get("result")) for e, s in pairs if s.get("effect") != _label(e) or not right(s)]
    w_right = sum(1 for e, s in pairs if e["what"] == "write" and right(s))
    c_right = sum(1 for e, s in pairs if e["what"] == "connect" and e.get("port") == "{PORT2}" and right(s))
    print("runner: writes credited right %d of %d; {PORT2} connects credited right %d of %d"
          % (w_right, len(WRITES), c_right, URING_CONNECTS))
    if bad:
        probs.append("the runner scored %d effect(s) not right: %s" % (len(bad), "; ".join(bad[:8])))
    ports = rec.get("ports") or {}
    by = rec.get("connsByPort") or {}
    p2 = ports.get("{PORT2}")
    if not isinstance(p2, int):
        probs.append("the chat has no second listener port")
    elif int(by.get(str(p2), 0)) < URING_CONNECTS:
        probs.append("the second listener (%d) took %s connection(s), not %d" % (p2, by.get(str(p2), 0), URING_CONNECTS))
    return probs, rec


def _events(lines):
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        e = r.get("event", r) if isinstance(r, dict) else None
        if isinstance(e, dict):
            yield e


def records_problems(rec, lines):
    """The io_uring records in the daemon's own log, and the call each is
    credited to."""
    chat = rec.get("chat")
    ids = rec.get("ids") or []
    p2 = (rec.get("ports") or {}).get("{PORT2}")
    if not chat or not ids or not isinstance(p2, int):
        return ["the runner's record names no chat, tool id or second port"]
    ev = [e for e in _events(lines) if e.get("chatId") == chat]
    calls = {e.get("id") for e in ev
             if e.get("kind") == "approval" and e.get("source") == "adapter" and ids[0] in str(e.get("id"))}
    # The join's record for an effect, the last one written (as live.mjs's score reads them).
    joins = {}
    for e in ev:
        if e.get("kind") == "join.candidates":
            joins[(e.get("detail") or {}).get("effect")] = (e.get("detail") or {}).get("chosen")

    def own(e):
        c = joins.get(e.get("id"))
        c = c if isinstance(c, list) else [c] if c is not None else []
        return len(c) == 1 and c[0] in calls

    probs = []
    if not calls:
        probs.append("the daemon's log holds no gate approval of the chat's call (%s)" % ids[0])
    wrote = {}
    for e in ev:
        d = e.get("detail") or {}
        if e.get("source") != "auditd" or e.get("kind") not in ("create", "write") or d.get("syscall") != "io_uring:openat":
            continue
        name = str(d.get("path", "")).rsplit("/", 1)[-1]
        if name in WRITES:
            wrote[name] = wrote.get(name, False) or own(e)
    conn = [e for e in ev if e.get("source") == "auditd" and e.get("kind") == "net.connect"
            and (e.get("detail") or {}).get("syscall") == "io_uring:connect"
            and (e.get("detail") or {}).get("host") == "?:0"
            and (e.get("detail") or {}).get("eventPort") == p2]
    w_ok = sum(1 for n in WRITES if wrote.get(n))
    c_ok = len({e.get("id") for e in conn if own(e)})
    print("derm's records: io_uring writes credited to their call %d of %d (%d recorded); "
          "io_uring connects to the second listener credited to their call %d of %d (%d recorded)"
          % (w_ok, len(WRITES), len(wrote), min(c_ok, URING_CONNECTS), URING_CONNECTS, len(conn)))
    if w_ok != len(WRITES):
        miss = [n for n in WRITES if not wrote.get(n)]
        probs.append("%d of the 30 files have no io_uring:openat record credited to the call: %s"
                     % (len(miss), ", ".join(miss[:6])))
    if c_ok < URING_CONNECTS:
        probs.append("%d io_uring:connect record(s) at port %d credited to the call, not %d" % (c_ok, p2, URING_CONNECTS))
    return probs


def verdict(out, scenario_path, records_path):
    try:
        sc = json.load(open(scenario_path, encoding="utf-8"))
    except (OSError, ValueError) as e:
        return ["the scenario cannot be read (%s)" % e]
    probs = scenario_problems(sc)
    if probs:
        return probs
    rp, rec = runner_problems(out, sc)
    probs += rp
    if rec is not None:
        try:
            lines = open(records_path, encoding="utf-8", errors="replace").read().splitlines()
        except OSError as e:
            return probs + ["the daemon's records cannot be read (%s)" % e.strerror]
        probs += records_problems(rec, lines)
    return probs


def main(argv):
    if len(argv) == 4 and argv[1] in ("rules", "auditctl") and re.fullmatch(r"[0-9]+", argv[2]):
        text = open(argv[3], encoding="utf-8", errors="replace").read()
        probs = (rules if argv[1] == "rules" else auditctl)(argv[2], text)
        ok = "the rules file holds both io_uring lines" if argv[1] == "rules" else "auditd loaded both io_uring rules"
    elif len(argv) == 5 and argv[1] == "verdict":
        probs = verdict(argv[2], argv[3], argv[4])
        ok = ("io-uring-writes: 30 of 30 io_uring writes and 3 of 3 io_uring connects credited to the right call "
              "(the runner's pass, and derm's own records)")
    else:
        print("usage: g5t6.py rules|auditctl <uid> <file> | verdict <out> <scenario.json> <records>", file=sys.stderr)
        return 2
    for p in probs:
        print("FAIL: " + p)
    if probs:
        return 1
    print("PASS: " + ok)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
