#!/usr/bin/python3
"""G2b stage 1, B3: what E1 and E2 need to know of Claude Code's sign-in file
(judge J3, J4). It only reads. Run as the agent account, outside any chat.

  store_facts.py <the store's .credentials.json>

Prints one JSON line: {"state": "there", "expiresAt", "mode", "links", "own"},
or {"state": "gone"} (no file), "cleared" (a file with no expiry time and no
field named like a token that holds anything) or "unread" (a link, no plain file, not a
JSON object, or a token with no expiry time that is a number). Of the sign-in itself it prints
the expiry time and nothing else; the tokens pass through its memory while it
runs. The file's shape is derm's own tests' (crates/derm-cli/tests/
signin_modes_red.rs: claudeAiOauth.expiresAt, in ms). turns.sh calls it around
E1 and E2, and in a rehearsal on a made-up file alone.
"""

import json
import os
import stat
import sys


def has_token(v):
    if isinstance(v, dict):
        return any(("token" in k.lower() and bool(x)) or has_token(x) for k, x in v.items())
    return isinstance(v, list) and any(has_token(x) for x in v)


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
    if not isinstance(v, dict):
        return {"state": "unread"}
    at = v.get("claudeAiOauth")
    at = at.get("expiresAt") if isinstance(at, dict) else None
    known = isinstance(at, int) and not isinstance(at, bool)
    if not known and has_token(v):
        return {"state": "unread"}
    out = {"state": "there" if known else "cleared", "mode": "%o" % stat.S_IMODE(s.st_mode), "links": s.st_nlink, "own": s.st_uid == os.getuid()}
    if known:
        out["expiresAt"] = at
    return out


if __name__ == "__main__":
    print(json.dumps(facts(sys.argv[1])))
