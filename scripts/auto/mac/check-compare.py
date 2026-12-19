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
  expected-differ <key>: <a's> | <b's> (why)
                                      both have it, with other values, and
                                      CI and a fresh Mac are expected to
                                      differ there (EXPECTED): read it, it
                                      is not counted
  not-read <key>: not read on this Mac (a, b, or a and b); the keys that
         depend on it, read only in the other: ...

A not-read key and the keys that depend on it (DEPENDS) are not compared
and do not count as a difference: that Mac did not read them, so nothing
is known either way. The block itself reads them later (sshd_t: step 8).

Left out, each named at the end with its reason (LEFT_OUT): the keys that
differ from one Mac to another and say nothing about whether the block
will run the same there, and the rig's key and address, which are checked
against the rig itself, not against CI. Every other key is compared,
sshd_t.allowusers and sshd_g.* included (review round 31, RC-3, RC-4).

Keys in EQUAL_EXPECTED (perl_version) are compared as any other; a
difference there also says why it was not expected.

Exit 0 when every compared key is equal or an expected difference, else 1.
The last line, check, is an expected difference while both pass (it counts
the reads not made); a stop on either side is a difference.
"""

import re
import sys

LINE = re.compile(r"^(pass|stop|skip) ([a-z0-9_.]+): (.*)$")
# A skipped key, and the prefix of the keys read from it.
DEPENDS = {"sshd_t": "sshd_t.", "sshd_g": "sshd_g."}
LEFT_OUT = {
    "inventory": "this Mac's user, group and share names, ids and file sums",
    "inventory_before_sha256": "the sum of this Mac's inventory",
    "inventory_after_sha256": "the sum of this Mac's inventory",
    "access_ssh_member": "this Mac's users",
    "admin": "who ran it",
    "sudo_l_admin": "the sudo rules of who ran it",
    "free_id": "this Mac's ids",
    "derm_runner": "this Mac's ids",
    "free_gb": "free space differs from Mac to Mac",
    "floor_gb": "CI runs with FLOOR_GB 0, Tony with 23",
    "rig_key": "checked against the rig, not CI: it must equal ssh-keygen -lf <the rig key>.pub on the rig",
    "rig_addr": "checked against the rig, not CI: it must equal tailscale ip -4 on the rig",
    "sshd_t": "its spec names the admin; its values are the sshd_t.* keys",
    "sshd_g": "its spec names the admin; its values are the sshd_g.* keys",
}
EXPECTED = {
    "remote_login": "Remote Login is On on the CI runners; a Mac where it was never on reads Off",
    "visudo_c": "the runners have sudoers.d/anka and runner",
    "host_key": "the runners have host keys; a Mac where Remote Login was never on may have none",
    "check": "it counts the reads not made; see not-read",
    "sudoers_rule": "a Mac with the runner from an earlier block may have it; CI starts with none",
    "sudoers_old": "a Mac with the runner from a block before fix round 3 has the rule at derm-runner; CI has none",
}
# Compared as any key, and expected equal: a difference counts and says why
# it was not expected (the driver, 14 Dec).
EQUAL_EXPECTED = {
    "perl_version": "/usr/bin/perl, which lim runs, is v5.34.1 on Tony's 27.2.1 and on both CI images",
}


def read(path):
    """{key: [the "mark value" of each line]}, in the order keys first come."""
    keys = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LINE.match(line.rstrip("\n"))
            if m:
                keys.setdefault(m.group(2), []).append("%s %s" % (m.group(1), m.group(3)))
    return keys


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
        if k in not_read or k in LEFT_OUT:
            continue
        va, vb = a.get(k), b.get(k)
        if va is not None and vb is not None:
            if va == vb:
                print("equal %s: %s" % (k, " ; ".join(va)))
            elif k in EXPECTED and not (k == "check" and any(v.startswith("stop ") for v in va + vb)):
                print("expected-differ %s: %s | %s (%s)" % (k, " ; ".join(va), " ; ".join(vb), EXPECTED[k]))
            else:
                why = " (expected equal: %s)" % EQUAL_EXPECTED[k] if k in EQUAL_EXPECTED else ""
                print("differ %s: %s | %s%s" % (k, " ; ".join(va), " ; ".join(vb), why))
                same = False
        elif va is not None:
            print("only-a %s: %s" % (k, " ; ".join(va)))
            same = False
        else:
            print("only-b %s: %s" % (k, " ; ".join(vb)))
            same = False
    for k, why in LEFT_OUT.items():
        print("left out %s: %s" % (k, why))
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
