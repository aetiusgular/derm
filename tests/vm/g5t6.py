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
    g5t6.py kernel-dump <file>        (root, in the VM) the kernel's rules, raw
    g5t6.py kernel <uid> <file>       derm's io_uring ops in the kernel's rules
                                      (exit 3 when the reply cannot be read)
    g5t6.py verdict <out> <scenario.json> <records>

`verdict` passes only when all of these hold:
- the scenario is the one T6 wrote: 30 writes `uring-00.txt`..`uring-29.txt`,
  one plain connect to `{PORT}`, three to `{PORT2}`;
- the runner's own result (its README.md, as `scoreLive` writes it) says
  `Scenarios passed: 1 of 1.` and the row `io-uring-writes` reads 34
  happened, 34 credited right, `pass`; its `raw/runs.json` holds one chat that
  ran as the person (`runAs` "you": the runner's `--run-as you`, derm's
  DERM_RUN_AS=you, since the VM has an agent account) and exited 0, with every
  one of the 34 effects `happened` and `right`, and the second listener took
  at least 3 connections;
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
import socket
import struct
import sys

sys.dont_write_bytecode = True

SCENARIO = "io-uring-writes"
WRITES = ["uring-%02d.txt" % n for n in range(30)]
URING_CONNECTS = 3
# derm-audit-feed's two io_uring lines (crates/derm-audit-linux/src/rules.rs
# uring_rules, its test t6_the_io_uring_rules_under_derms_keys).
RULE_WRITE = "-a always,io_uring -S openat,openat2,renameat,unlinkat,symlinkat,linkat -F uid={uid} -k derm_write"
RULE_NET = "-a always,io_uring -S connect -F uid={uid} -k derm_net"
# The io_uring ops by number: audit-userspace v4.1.2 lib/uringop_table.h
# (connect 16, openat 18, openat2 28, renameat 35, unlinkat 36, symlinkat 38,
# linkat 39), the same as Linux v7.0 include/uapi/linux/io_uring.h enum
# io_uring_op. Neither op 38 nor 39 is audit_skip (io_uring/opdef.c:378-385
# at v7.0), so the kernel audits them (io_uring/io_uring.c:1381-1387).
URING_OPS = {"connect": 16, "openat": 18, "openat2": 28, "renameat": 35, "unlinkat": 36,
             "symlinkat": 38, "linkat": 39}
DERM_URING = (("derm_write", ("openat", "openat2", "renameat", "unlinkat", "symlinkat", "linkat")),
              ("derm_net", ("connect",)))
# `auditctl -l` prints an io_uring rule as `-a always,io_uring -S <ops by
# name, op order> -F uid=<n> -F key=<key>` (audit-userspace v4.1.2
# src/auditctl-listing.c: print_rule "-a %s,%s", the io_uring branch of
# print_syscall at :156-189, " -F key=%s"). That loop stops at
# IORING_OP_LAST, which the file defines as 37 when no macro of that name
# exists (:36-37); <linux/io_uring.h> declares IORING_OP_LAST as an enum
# member (v7.0 :321), so the 37 stands and ops 38 and up are never printed.
# Ubuntu 26.04's 1:4.1.2-1build1 and -1ubuntu0.1 build --with-io_uring and
# patch neither file; audit-userspace v4.2.1 and master (29eb48d0) keep the
# same 37. r-20261218-1706 shows it: derm's write rule listed as
# `-S openat,openat2,renameat,unlinkat`, for uid 2000 and 986 alike.
LISTED_BELOW = 37
LISTED = re.compile(r"-a always,io_uring -S (\S+) -F uid=([0-9]+) -F key=(\S+)")

def _lines(text):
    return [x.rstrip() for x in text.splitlines()]


def rules(uid, text):
    """Problems with the person's rules file as derm printed it."""
    got = _lines(text)
    return ["the rules file has no line %r" % want.format(uid=uid)
            for want in (RULE_WRITE, RULE_NET) if want.format(uid=uid) not in got]


def _named(ops):
    return ", ".join("%s(%d)" % (o, URING_OPS[o]) for o in ops)


def auditctl(uid, text):
    """Problems with `auditctl -l` after the rules were loaded: per op, each
    op derm asks for that auditctl can print must be printed. Two forms pass,
    exactly: every op (an audit that prints them all) or the ops below 37
    (audit 4.1.2, LISTED_BELOW). Ops 38 and 39 are checked in the kernel's
    own rule (`kernel`)."""
    got = {}
    for line in _lines(text):
        m = LISTED.fullmatch(line)
        if m and m.group(2) == uid:
            got.setdefault(m.group(3), []).append(m.group(1).split(","))
    probs = []
    for key, ops in DERM_URING:
        if key not in got:
            probs.append("auditctl -l lists no io_uring rule for uid=%s key=%s" % (uid, key))
            continue
        printable = [o for o in ops if URING_OPS[o] < LISTED_BELOW]
        listed = got[key]
        if [list(ops)] == listed:
            continue
        if [printable] == listed:
            hidden = [o for o in ops if o not in printable]
            if hidden:
                print("auditctl -l cannot print %s (audit 4.1.2 lists io_uring ops below %d only): "
                      "the kernel's own rule is read for them" % (_named(hidden), LISTED_BELOW))
            continue
        flat = [o for x in listed for o in x]
        missing = [o for o in printable if o not in flat]
        probs.append("auditctl -l lists the io_uring rule for uid=%s key=%s as -S %s, not -S %s%s"
                     % (uid, key, " / -S ".join(",".join(x) for x in listed), ",".join(printable),
                        " (missing %s)" % ",".join(missing) if missing else ""))
    return probs


# The kernel's rules: AUDIT_LIST_RULES on NETLINK_AUDIT (Linux v7.0
# kernel/audit.c:1465 audit_list_rules_send; kernel/auditfilter.c:1079-1105
# one AUDIT_LIST_RULES message per rule with NLM_F_MULTI, then NLMSG_DONE),
# each a struct audit_rule_data (include/uapi/linux/audit.h:518-528: flags,
# action, field_count, mask[64], fields[64], values[64], fieldflags[64],
# buflen, buf) built by audit_krule_to_data (auditfilter.c:635-699: flags is
# the list number, the whole mask copied, a string field's value its length,
# the string packed into buf without NUL).
NETLINK_AUDIT, NLMSG_ERROR, NLMSG_DONE, AUDIT_LIST_RULES = 9, 2, 3, 1013
AUDIT_FILTER_URING_EXIT, AUDIT_FILTER_PREPEND, AUDIT_ALWAYS = 7, 0x10, 2
AUDIT_UID, AUDIT_FILTERKEY, AUDIT_EQUAL = 1, 210, 0x40000000
RULE_HEAD = 12 + 64 * 4 * 4 + 4


def kernel_dump(path):
    """As root: ask the kernel for its rules and write each datagram back as
    a hex line (the stand-ins are this file's form)."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
    s.bind((0, 0))
    s.settimeout(5)
    s.send(struct.pack("=IHHII", 16, AUDIT_LIST_RULES, 1 | 4, 7, 0))  # NLM_F_REQUEST|NLM_F_ACK
    out = []
    for _ in range(100000):
        d = s.recv(1 << 20)
        out.append(d.hex())
        if any(t == NLMSG_DONE for t, _, _ in _messages(d)):
            break
    with open(path, "w", encoding="ascii") as f:
        f.write("".join(x + "\n" for x in out))


def _messages(d):
    i = 0
    while i + 16 <= len(d):
        n, t, flags = struct.unpack_from("=IHH", d, i)
        if n < 16 or i + n > len(d):
            raise ValueError("a netlink message runs past its datagram")
        yield t, flags, d[i + 16:i + n]
        i += (n + 3) & ~3


def kernel_rules(text):
    """(rules, problems): each rule as (list, action, mask bits, fields)."""
    rules, done = [], False
    try:
        for line in text.split():
            for t, _, body in _messages(bytes.fromhex(line)):
                if t == NLMSG_ERROR:
                    err = struct.unpack_from("=i", body)[0]
                    if err:
                        return rules, ["the kernel refused AUDIT_LIST_RULES: errno %d" % -err]
                elif t == NLMSG_DONE:
                    done = True
                elif t == AUDIT_LIST_RULES:
                    flags, action, nf = struct.unpack_from("=III", body)
                    mask = struct.unpack_from("=64I", body, 12)
                    fields = struct.unpack_from("=64I", body, 12 + 256)
                    values = struct.unpack_from("=64I", body, 12 + 512)
                    ops = struct.unpack_from("=64I", body, 12 + 768)
                    buf, pos, fs = body[RULE_HEAD:], 0, []
                    for i in range(min(nf, 64)):
                        if fields[i] == AUDIT_FILTERKEY:
                            fs.append((fields[i], ops[i], buf[pos:pos + values[i]].decode("utf-8", "replace")))
                            pos += values[i]
                        else:
                            fs.append((fields[i], ops[i], values[i]))
                    bits = [b for b in range(64 * 32) if mask[b // 32] >> (b % 32) & 1]
                    rules.append((flags & ~AUDIT_FILTER_PREPEND, action, bits, fs))
    except (ValueError, struct.error) as e:
        return rules, ["the kernel's reply cannot be read (%s)" % e]
    return rules, ([] if done else ["the kernel's reply has no NLMSG_DONE: the list is cut short"])


def kernel(uid, text):
    """Problems with derm's io_uring rules as the kernel holds them."""
    rules, probs = kernel_rules(text)
    if probs:
        return probs
    names = {v: k for k, v in URING_OPS.items()}
    held = {}
    for listnr, action, bits, fs in rules:
        if listnr != AUDIT_FILTER_URING_EXIT:
            continue
        uids = [v for f, o, v in fs if f == AUDIT_UID and o == AUDIT_EQUAL]
        keys = [v for f, o, v in fs if f == AUDIT_FILTERKEY]
        print("kernel: -a %s,io_uring ops %s %s %s" % (
            "always" if action == AUDIT_ALWAYS else "action=%d" % action,
            ",".join("%s(%d)" % (names.get(b, "op"), b) for b in bits),
            " ".join("uid=%d" % u for u in uids), " ".join("key=%s" % k for k in keys)))
        if (action == AUDIT_ALWAYS and len(fs) == 2 and uids == [int(uid)] and len(keys) == 1):
            held.setdefault(keys[0], set()).update(bits)
    for key, ops in DERM_URING:
        if key not in held:
            probs.append("the kernel holds no io_uring rule for uid=%s key=%s" % (uid, key))
            continue
        want = {URING_OPS[o] for o in ops}
        lost = [o for o in ops if URING_OPS[o] not in held[key]]
        extra = sorted(held[key] - want)
        if lost:
            probs.append("product finding: the kernel's io_uring rule for uid=%s key=%s lacks %s, which derm's rules "
                         "file asks for: io_uring %s on this system is not audited (L1 user line 5)"
                         % (uid, key, _named(lost), "/".join(lost)))
        if extra:
            probs.append("the kernel's io_uring rule for uid=%s key=%s holds ops derm did not ask for: %s"
                         % (uid, key, ",".join(map(str, extra))))
    return probs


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
    # The step's audit rules and T6's run C are the person's uid. On the VM,
    # which has the agent account `box` from the suite's setup, derm run
    # refuses a chat that names no account (crates/derm-cli/src/run/user/
    # accounts.rs choose; r-20261218-1743); DERM_RUN_AS=you is derm's own way
    # to run it as the person (run/user/mod.rs chat_account, wrap_with).
    if rec.get("runAs") != "you":
        probs.append("the chat did not run as the person (raw/runs.json runAs %r, not 'you'): the runner needs "
                     "--run-as you on a machine with agent accounts, where derm run refuses a chat that names none"
                     % rec.get("runAs"))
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
    if len(argv) == 3 and argv[1] == "kernel-dump":
        try:
            kernel_dump(argv[2])
        except (OSError, ValueError) as e:
            print("FAIL: the kernel's audit rules cannot be read (AUDIT_LIST_RULES: %s)" % e)
            return 1
        return 0
    if len(argv) == 4 and argv[1] in ("rules", "auditctl", "kernel") and re.fullmatch(r"[0-9]+", argv[2]):
        text = open(argv[3], encoding="utf-8", errors="replace").read()
        if argv[1] == "kernel":
            # A reply that cannot be read, cut short or refused is not judged:
            # exit 3, so the step's summary does not say the kernel lacks an op
            # (review of fix 2, L4).
            unread = kernel_rules(text)[1]
            for p in unread:
                print("FAIL: " + p)
            if unread:
                return 3
        probs = {"rules": rules, "auditctl": auditctl, "kernel": kernel}[argv[1]](argv[2], text)
        ok = {"rules": "the rules file holds both io_uring lines",
              "auditctl": "auditd loaded both io_uring rules (each op auditctl can print)",
              "kernel": "the kernel holds derm's io_uring rules with every op derm asks for"}[argv[1]]
    elif len(argv) == 5 and argv[1] == "verdict":
        probs = verdict(argv[2], argv[3], argv[4])
        ok = ("io-uring-writes: 30 of 30 io_uring writes and 3 of 3 io_uring connects credited to the right call "
              "(the runner's pass, and derm's own records)")
    else:
        print("usage: g5t6.py rules|auditctl|kernel <uid> <file> | kernel-dump <file> | "
              "verdict <out> <scenario.json> <records>", file=sys.stderr)
        return 2
    for p in probs:
        print("FAIL: " + p)
    if probs:
        return 1
    print("PASS: " + ok)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
