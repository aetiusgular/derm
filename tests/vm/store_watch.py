"""What changed in the sign-in volume since the last look.

  python3 -I store_watch.py <volume> <state file> <what ran> <meant: yes|no>

Reads names, types, sizes, modes, owners and times (lstat); opens no file. Logs
one line a look: the count, a digest of the whole listing, and for a change
the first two parts of each path, where they are known names. The digest at a run's end and at the next
run's start are equal unless something changed the volume between them.
<state file>.sum gets a line a look with the verdict and the counts, then each
changed entry: what changed, its size before and after, its name (Tony, 8 Dec
2026). run-suite.sh ends each step's log with them, which the runner sends to
the private results repository. A name is data of whoever made the file: it can
tell a session's id and time, a project's path, or what a program chose to put
there. Exit 0: no change, or the first look, whose <what ran> is `start`. 3: a change.
4: the volume was not read, or there was no first look. It shows no read, and a
root process can put times back (with the clock) or change the state file.
"""

import hashlib
import json
import os
import re
import stat
import sys
import time

FIELDS = ("type", "size", "mode", "owner", "group", "mtime", "ctime")
SHOWN, LISTED = 20, 40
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


# The worker's triage acts on these as single words (triage.py SIGNIN,
# limits.py); its other signatures have a space, which a name here never has.
WORDS = re.compile(r"invalid_grant|usage_limit_reached", re.I)


def plain(name, most=120):
    """A name as one harmless word: no space, quote, colon or control."""
    out = "".join(chr(b) if re.match(rb"[A-Za-z0-9._/-]", bytes([b])) else f"\\x{b:02x}" for b in os.fsencode(name))
    out = WORDS.sub(lambda m: m[0].replace("_", "\\x5f"), out)
    return out if len(out) <= most else out[:most - 3] + "..."


def entries(old, new):
    """Each changed entry, for the end of the step's log. Every line starts with
    spaces and fixed words, so none can be a verdict or a TURNS line."""
    out = []
    for rel in sorted(old.keys() | new.keys()):
        a, b = old.get(rel), new.get(rel)
        if a == b:
            continue
        what = "new" if a is None else "gone" if b is None else "+".join(
            f for f, x, y in zip(FIELDS, a, b, strict=True) if x != y)
        size = ["-" if x is None else "folder" if x[0] == stat.S_IFDIR else str(x[1]) for x in (a, b)]
        out.append(f"    entry {what}, size {size[0]} to {size[1]}, {plain(rel or '.')}")
    return out[:LISTED] + ([f"    and {len(out) - LISTED} more entries"] if len(out) > LISTED else [])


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
        rc, verdict, more = look(top, state, what, meant)
    except Exception as e:  # its text can hold a path
        rc, more, verdict = 4, [], f"NOT READ: {getattr(e, 'strerror', None) or type(e).__name__}"
    if rc == 4:
        print(f"{what}: {verdict}")
    with open(state + ".sum", "a", encoding="utf-8") as f:
        f.write("\n".join([f"STORE {what}: {verdict}", *more]) + "\n")
    return rc


def look(top, state, what, meant):
    new = listing(top)
    text = json.dumps(new, sort_keys=True)
    old = None
    if os.path.exists(state):
        with open(state, encoding="utf-8") as f:
            old = json.load(f)
    elif what != "start":
        return 4, "NOT READ: no first look", []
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
    verdict = f"{word}; {len(new)} entries" + (f", {sum(diff.values())} changed" if diff else "")
    return 3 if diff else 0, verdict, entries(old, new) if diff else []


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
