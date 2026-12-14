"""Compares two outputs of the Mac block's read-only check (MODE='check' in
root-block.sh; Tony, 13 Dec 22:54 PST): for example CI's macOS 27.0.1 run
and Tony's Mac.

  python3 -I check-compare.py <check output a> <check output b>

The check prints one "pass key: value" or "stop key: value [...]" line per
value it read; a key may have several lines (host_key, sshd_layout, tool).
A read it could not make without writing is "skip key: why": sshd_t on a
Mac with no host keys yet (the driver, on 84b59d32). For each key this
prints one line:

  equal  <key>: <value>               the same lines in both
  differ <key>: <a's> | <b's>         both have it, with other values
  only-a <key>: <a's>                 only the first output has it
  only-b <key>: <b's>                 only the second has it
  not-read <key>: not read on this Mac (a, b, or a and b); the keys that
         depend on it, read only in the other: ...

A not-read key and the keys that depend on it (DEPENDS) are not compared
and do not count as a difference: that Mac did not read them, so nothing
is known either way. The block itself reads them later (sshd_t: step 8).

Left out, and named once at the end: the keys expected to differ from one
Mac to another, which say nothing about whether the block will run the same:
the inventory and its sums (user, group and share names, ids, files), the
members of Remote Login's group, the admin who ran it and their sudo rules,
the free id and the user ids, the free space, and the rig's key and address
(CI's are made up). Every other key is compared.

Exit 0 when every compared key is equal, else 1. The last line, check,
is compared too: it counts the reads not made.
"""

import re
import sys

LINE = re.compile(r"^(pass|stop|skip) ([a-z0-9_.]+): (.*)$")
# A skipped key, and the prefix of the keys read from it.
DEPENDS = {"sshd_t": "sshd_t."}
LEFT_OUT = ("inventory", "inventory_before_sha256", "inventory_after_sha256", "access_ssh_member", "admin",
            "sudo_l_admin", "free_id", "derm_runner", "free_gb", "rig_key", "rig_addr", "sshd_t")


def read(path):
    """{key: [the "mark value" of each line]}, in the order keys first come."""
    keys = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LINE.match(line.rstrip("\n"))
            if m:
                keys.setdefault(m.group(2), []).append("%s %s" % (m.group(1), m.group(3)))
    return keys


def left_out(key):
    return key in LEFT_OUT or key.startswith("sshd_t.allowusers")


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    a, b = read(argv[0]), read(argv[1])
    same = True
    order = list(a) + [k for k in b if k not in a]
    not_read = set()
    for k in order:
        sides = [n for n, v in (("a", a.get(k)), ("b", b.get(k))) if v and v[0].startswith("skip ")]
        if not sides:
            continue
        not_read.add(k)
        pre = DEPENDS.get(k, k + ".")
        deps = [d for d in order if d.startswith(pre)]
        not_read.update(deps)
        if len(sides) == 2:
            tail = "the keys that depend on it: %s" % (", ".join(deps) or "(none read)")
        else:
            other = "b" if sides == ["a"] else "a"
            tail = "the keys that depend on it, read only in %s: %s" % (other, ", ".join(deps) or "(none)")
        print("not-read %s: not read on this Mac (%s); %s" % (k, " and ".join(sides), tail))
    for k in order:
        if k in not_read or left_out(k):
            continue
        va, vb = a.get(k), b.get(k)
        if va is not None and vb is not None:
            if va == vb:
                print("equal %s: %s" % (k, " ; ".join(va)))
            else:
                print("differ %s: %s | %s" % (k, " ; ".join(va), " ; ".join(vb)))
                same = False
        elif va is not None:
            print("only-a %s: %s" % (k, " ; ".join(va)))
            same = False
        else:
            print("only-b %s: %s" % (k, " ; ".join(vb)))
            same = False
    print("left out (expected to differ): %s" % ", ".join(LEFT_OUT + ("sshd_t.allowusers",)))
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
