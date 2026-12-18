"""Write the kernel-*.hex stand-ins for `g5t6.py kernel`, from recordings.

Each file is what `g5t6.py kernel-dump` writes: one line per netlink datagram
read back from NETLINK_AUDIT after an AUDIT_LIST_RULES request, in hex.

Recorded (rules 9.12), and the only inputs here:
- `kernel-r-20261218-1743-rules.hex`: the four io_uring rule datagrams, verbatim
  from the VM run r-20261218-1743's g5t6 log (derm-vm-results
  `results/r-20261218-1743/steps/g5t6.log`, the lines after "raw
  AUDIT_LIST_RULES datagrams"; that log's sha256 54089326ccfb3666...;
  Ubuntu 26.04, kernel 7.0.0-48-generic, audit 1:4.1.2; suite 03bd3b9d,
  build lane/g5-t6-live 1f703d48). In order: the account's (uid 986)
  derm_write and derm_net, then the person's (uid 2000). The step logs only
  the io_uring rules, not the dump's other datagrams.
- `kernel-empty-6.18.hex`: `g5t6.py kernel-dump` as root in the cloud workspace
  (kernel 6.18.44, no rules): the real NLMSG_ERROR ack (error 0, seq 7) and
  the real 16-byte NLMSG_DONE.

`kernel-r-20261218-1743.hex` is the ack, the four recorded rules and the DONE,
unchanged. Every other file is that one with one named change (`case`), at the
struct audit_rule_data offsets of Linux v7.0 include/uapi/linux/audit.h:518-528
(flags = the list number, action, field_count, mask[64], fields[64],
values[64], fieldflags[64], buflen, buf; all __u32, no padding). No rule
payload here is built from the layout alone any more.

    python3 tests/auto/standins/g5t6/make_kernel.py
"""

import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE / "kernel-r-20261218-1743-rules.hex"
FRAMING = HERE / "kernel-empty-6.18.hex"
# Byte offsets in one AUDIT_LIST_RULES datagram: a 16-byte nlmsghdr, then the struct.
LIST, ACTION, NFIELDS, MASK = 16, 20, 24, 28
FIELDS, VALUES, FFLAGS = MASK + 256, MASK + 512, MASK + 768
# Linux v7.0 include/uapi/linux/audit.h:177, :188, :268, :330.
AUDIT_FILTER_EXIT, AUDIT_NEVER, AUDIT_ARCH, AUDIT_EQUAL = 4, 0, 11, 0x40000000
EPERM = 1


def recorded():
    """(ack, [account write, account net, person write, person net], done)."""
    rules = [bytearray.fromhex(x) for x in RULES.read_text().split()]
    ack, done = (bytearray.fromhex(x) for x in FRAMING.read_text().split())
    assert len(rules) == 4 and len(done) == 16, "the recordings are not the ones this file was written for"
    return ack, rules, done


def u32(d, off, v=None):
    if v is None:
        return struct.unpack_from("=I", d, off)[0]
    struct.pack_into("=I", d, off, v)
    return d


def bits(d, add=(), drop=()):
    for b in add:
        u32(d, MASK + 4 * (b // 32), u32(d, MASK + 4 * (b // 32)) | 1 << (b % 32))
    for b in drop:
        u32(d, MASK + 4 * (b // 32), u32(d, MASK + 4 * (b // 32)) & ~(1 << (b % 32)))
    return d


def arch_field(d):
    """A third field, arch == x86_64, beside uid and key (not a string: buf unchanged)."""
    n = u32(d, NFIELDS)
    u32(d, FIELDS + 4 * n, AUDIT_ARCH)
    u32(d, VALUES + 4 * n, 0xC000003E)
    u32(d, FFLAGS + 4 * n, AUDIT_EQUAL)
    return u32(d, NFIELDS, n + 1)


def case(name):
    ack, (aw, an, pw, pn), done = recorded()
    rules = [aw, an, pw, pn]
    if name == "r-20261218-1743":
        pass
    elif name == "r1743-no-38-39":  # the kernel lost symlinkat and linkat: a product finding
        bits(pw, drop=(38, 39))
    elif name == "r1743-no-openat":
        bits(pw, drop=(18,))
    elif name == "r1743-no-connect":
        rules = [aw, an, pw]
    elif name == "r1743-account-only":
        rules = [aw, an]
    elif name == "r1743-exit-list":  # every rule on the syscall exit list, none on io_uring's (review L2)
        rules = [u32(r, LIST, AUDIT_FILTER_EXIT) for r in rules]
    elif name == "r1743-never":  # the person's write rule as `never` (review L2)
        u32(pw, ACTION, AUDIT_NEVER)
    elif name == "r1743-extra-field":  # the person's write rule with a third field (review L2)
        arch_field(pw)
    elif name == "r1743-extra-op":  # the person's write rule also holds mkdirat (37) (review L2)
        bits(pw, add=(37,))
    elif name == "r1743-refused":  # the request refused: the ack's error EPERM, no list (review L2)
        struct.pack_into("=i", ack, 16, -EPERM)
        return [ack]
    else:
        raise KeyError(name)
    return [ack, *rules, done]


CASES = ("r-20261218-1743", "r1743-no-38-39", "r1743-no-openat", "r1743-no-connect", "r1743-account-only",
         "r1743-exit-list", "r1743-never", "r1743-extra-field", "r1743-extra-op", "r1743-refused")


def main():
    for name in CASES:
        (HERE / ("kernel-%s.hex" % name)).write_text("".join(bytes(d).hex() + "\n" for d in case(name)))


if __name__ == "__main__":
    main()
