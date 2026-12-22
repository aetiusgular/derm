#!/usr/bin/python3
"""G2b stage 1, B3: what E1 and E2 need to know of Claude Code's sign-in file
(judge J3, J4). It only reads. Run as the agent account, outside any chat.

  store_facts.py <the store's .credentials.json>

Prints one JSON line: {"state": "there", "expiresAt", "mode", "links", "own"},
or {"state": "gone"} (no file), "cleared" (a file with no sign-in in it) or
"unread" (a link, no plain file, not JSON). Of the sign-in itself it prints
the expiry time and nothing else; the tokens pass through its memory while it
runs. The file's shape is derm's own tests' (crates/derm-cli/tests/
signin_modes_red.rs: claudeAiOauth.expiresAt, in ms). turns.sh calls it only
past E1's stop, which waits for Tony's answer (T3).
"""

import json
import os
import stat
import sys


def facts(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {"state": "gone"}
    except OSError:
        return {"state": "unread"}
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode):
            return {"state": "unread"}
        try:
            v = json.loads(f.read(1 << 20) or b"{}")
        except ValueError:
            return {"state": "unread"}
    at = v.get("claudeAiOauth") if isinstance(v, dict) else None
    at = at.get("expiresAt") if isinstance(at, dict) else None
    out = {"state": "there" if isinstance(at, int) else "cleared", "mode": "%o" % stat.S_IMODE(s.st_mode), "links": s.st_nlink, "own": s.st_uid == os.getuid()}
    if isinstance(at, int):
        out["expiresAt"] = at
    return out


if __name__ == "__main__":
    print(json.dumps(facts(sys.argv[1])))
