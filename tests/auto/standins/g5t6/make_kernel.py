"""Write the synthesised kernel-*.hex stand-ins for `g5t6.py kernel`.

Each file is what `g5t6.py kernel-dump` writes: one line per netlink datagram
read back from NETLINK_AUDIT after an AUDIT_LIST_RULES request, in hex. The
framing (the NLMSG_ERROR ack echoing the request, then the rules as
AUDIT_LIST_RULES messages with NLM_F_MULTI, then NLMSG_DONE) is the one
`kernel-empty-6.18.hex` recorded from a real kernel; the rule payloads are
struct audit_rule_data as Linux v7.0 builds it (include/uapi/linux/audit.h
struct audit_rule_data; kernel/auditfilter.c audit_krule_to_data: flags is
the list number, values[i] of a string field is its length, the strings
packed without NUL in buf; kernel/audit.c audit_make_reply). Synthesised,
not recorded: the next VM run's g5t6 log prints the real io_uring rules' hex
(rules 9.12: replace these with it).

    python3 tests/auto/standins/g5t6/make_kernel.py
"""

import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
NLMSG_ERROR, NLMSG_DONE, AUDIT_LIST_RULES = 2, 3, 1013
NLM_F_MULTI, NLM_F_CAPPED = 2, 0x100
EXIT, URING = 4, 7
ALWAYS, EQUAL = 2, 0x40000000
UID, ARCH, KEY = 1, 11, 210
OPS = {"connect": 16, "openat": 18, "openat2": 28, "renameat": 35, "unlinkat": 36, "symlinkat": 38, "linkat": 39}
WRITE = ["openat", "openat2", "renameat", "unlinkat", "symlinkat", "linkat"]


def rule(listnr, nums, uid, key, arch=None):
    mask = [0] * 64
    for n in nums:
        mask[n // 32] |= 1 << (n % 32)
    fields, values = [], []
    if arch is not None:
        fields.append(ARCH)
        values.append(arch)
    fields += [UID, KEY]
    values += [uid, len(key)]
    pad = lambda xs: xs + [0] * (64 - len(xs))  # noqa: E731
    body = struct.pack("=III", listnr, ALWAYS, len(fields))
    body += struct.pack("=64I", *mask)
    body += struct.pack("=64I", *pad(fields)) + struct.pack("=64I", *pad(values))
    body += struct.pack("=64I", *pad([EQUAL] * len(fields)))
    body += struct.pack("=I", len(key)) + key.encode()
    return body


def msg(typ, flags, seq, payload):
    n = 16 + len(payload)
    return struct.pack("=IHHII", n, typ, flags, seq, 0) + payload + b"\0" * ((4 - n % 4) % 4)


def dump(rules, seq=7):
    req = struct.pack("=IHHII", 16, AUDIT_LIST_RULES, 1 | 4, seq, 0)
    out = [msg(NLMSG_ERROR, NLM_F_CAPPED, seq, struct.pack("=i", 0) + req)]
    out += [msg(AUDIT_LIST_RULES, NLM_F_MULTI, seq, r) for r in rules]
    out.append(msg(NLMSG_DONE, NLM_F_MULTI, seq, struct.pack("=i", 0)))
    return "".join(d.hex() + "\n" for d in out)


def derm(uid, write=WRITE, net=("connect",)):
    out = [rule(URING, [OPS[o] for o in write], uid, "derm_write")]
    if net:  # () leaves the derm_net rule out
        out.append(rule(URING, [OPS[o] for o in net], uid, "derm_net"))
    return out


def main():
    exit_rule = rule(EXIT, [59, 322], 2000, "derm_exec", arch=0xC000003E)  # execve, execveat, b64
    sets = {
        # As r-20261218-1706's auditctl -l listed: the account (986) and the person (2000).
        "kernel-synth-loaded.hex": [exit_rule] + derm(986) + derm(2000),
        # The kernel lost symlinkat and linkat (a product finding if the VM shows it).
        "kernel-synth-no-38-39.hex": [exit_rule] + derm(986) + derm(2000, WRITE[:4]),
        "kernel-synth-no-openat.hex": [exit_rule] + derm(2000, WRITE[1:]),
        "kernel-synth-no-connect.hex": [exit_rule] + derm(2000, WRITE, ()),
        "kernel-synth-no-uring.hex": [exit_rule],
        "kernel-synth-account-only.hex": [exit_rule] + derm(986),
    }
    for name, rules in sets.items():
        (HERE / name).write_text(dump(rules))


if __name__ == "__main__":
    main()
