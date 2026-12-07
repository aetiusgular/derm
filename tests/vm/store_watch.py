"""What changed in the sign-in volume since the last look.

  python3 -I store_watch.py <volume> <state file> <what ran> <meant: yes|no>

Reads names, types, sizes, modes, owners and times (lstat); opens no file. Logs
one line a look: the count, a digest of the whole listing, and for a change
the first two parts of each path, where they are known names. The digest at a run's end and at the next
run's start are equal unless something changed the volume between them.
<state file>.sum gets one line a look with the verdict and the counts and no
file's name: run-suite.sh ends each step's log with them, which the runner
publishes. Exit 0: no change, or the first look, whose <what ran> is `start`. 3: a change.
4: the volume was not read, or there was no first look. It shows no read, and a
root process can put times back (with the clock) or change the state file.
"""

import hashlib
import json
import os
import stat
import sys
import time

FIELDS = ("type", "size", "mode", "owner", "group", "mtime", "ctime")
SHOWN = 20
KNOWN = {"claude-code", "codex", "pi", "lost+found", ".credentials.json", ".claude.json", "settings.json", "projects", "sessions",
         "auth.json", "config.toml", "history.jsonl", "log", "agent"}


def listing(top):
    out = {}

    def add(path, rel):
        try:
            s = os.lstat(path)
        except FileNotFoundError:
            return
        size = 0 if stat.S_ISDIR(s.st_mode) else s.st_size
        out[rel] = [stat.S_IFMT(s.st_mode), size, stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid, s.st_mtime_ns, s.st_ctime_ns]
        if stat.S_ISDIR(s.st_mode):
            try:
                names = os.listdir(os.fsencode(path))
            except FileNotFoundError:
                return
            for n in names:
                n = os.fsdecode(n)
                add(path + "/" + n, rel + "/" + n if rel else n)

    add(top, "")
    return out


def shown(rel):
    """At most two parts, each only if it is a name the harnesses are known
    to use: a name can be made to hold anything."""
    parts = [p if p in KNOWN else "(name)" for p in rel.split("/")[:2]]
    return "/".join(parts) + ("/..." if rel.count("/") > 1 else "") if rel else "."


def changes(old, new):
    out = {}
    for rel in sorted(old.keys() | new.keys()):
        if rel not in new:
            what = "gone"
        elif rel not in old:
            what = "new"
        elif old[rel] != new[rel]:
            what = "+".join(f for f, a, b in zip(FIELDS, old[rel], new[rel], strict=True) if a != b)
        else:
            continue
        key = f"{shown(rel)} {what}"
        out[key] = out.get(key, 0) + 1
    return out


def main(top, state, what, meant):
    try:
        rc, verdict = look(top, state, what, meant)
    except Exception as e:  # its text can hold a path
        rc, verdict = 4, f"NOT READ: {getattr(e, 'strerror', None) or type(e).__name__}"
    if rc == 4:
        print(f"{what}: {verdict}")
    with open(state + ".sum", "a", encoding="utf-8") as f:
        f.write(f"STORE {what}: {verdict}\n")
    return rc


def look(top, state, what, meant):
    new = listing(top)
    text = json.dumps(new, sort_keys=True)
    old = None
    if os.path.exists(state):
        with open(state, encoding="utf-8") as f:
            old = json.load(f)
    elif what != "start":
        return 4, "NOT READ: no first look"
    with open(state, "w", encoding="utf-8") as f:
        f.write(text)
    diff = changes(old, new) if old is not None else {}
    word = "first look" if old is None else "no change" if not diff else "changed" if meant == "yes" else "CHANGED, NOT MEANT"
    digest = hashlib.sha256(text.encode()).hexdigest()
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] {what}: {word}; {len(new)} entries, {digest}")
    for key in list(diff)[:SHOWN]:
        print(f"    {key}" + (f" ({diff[key]})" if diff[key] > 1 else ""))
    if len(diff) > SHOWN:
        print(f"    and {len(diff) - SHOWN} more")
    return 3 if diff else 0, f"{word}; {len(new)} entries" + (f", {sum(diff.values())} changed" if diff else "")


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
