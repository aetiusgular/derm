"""What the rig's outbound filter blocked since the last look, by name.

  python3 -I net_report.py <state file>

Asks auto-egress on the host (scripts/auto/lib/autolib/egress.py). One `NET`
line a name, for the end of a step's log; in log-only mode "would block".
No answer (a rig without the filter): nothing, and it is not asked again.
"""

import os
import re
import socket
import sys

WHERE = ("10.211.77.1", 1054)
SHOWN = 40


def lines(text, since):
    """(the NET lines for what came after `since`, the newest number)."""
    n, last = {}, since
    for x in text.splitlines():
        m = re.fullmatch(r"(\d+) (end|(?:blocked|would block) [A-Za-z0-9._:()/ ?-]{1,120})", x)
        if not m:
            continue
        last = int(m[1])
        if last > since and m[2] != "end":
            n[m[2]] = n.get(m[2], 0) + 1
    if last < since:  # the filter was started again
        return lines(text, 0)
    out = [f"NET {w}" + (f" ({c} times)" if c > 1 else "") for w, c in n.items()]
    return out[:SHOWN] + ([f"NET and {len(out) - SHOWN} more"] if len(out) > SHOWN else []), last


def main(state):
    first = not os.path.exists(state)
    since = 0
    if not first:
        with open(state, encoding="ascii") as f:
            since = int(f.read() or -1)
    if since < 0:
        return
    try:
        with socket.create_connection(WHERE, 1) as s, s.makefile(encoding="ascii", errors="replace") as f:
            s.settimeout(5)
            got, last = lines(f.read(1 << 20), since)
    except OSError:
        got, last = [], -1
    with open(state, "w", encoding="ascii") as f:
        f.write(str(last))
    if not first:  # the first look is before anything ran
        print("".join(x + "\n" for x in got), end="")


if __name__ == "__main__":
    main(sys.argv[1])
