"""The ENDED records of the sign-in volume (research note vm2_research.md,
section 7; reviews R2-2, R3-1, R3-4, R3-5). Run as a program, with no import of
autolib, by tests/vm/signin.sh (installed in /usr/local/lib/derm-auto/vm) and
by scripts/auto/rig-undo.sh:

  python3 -I ended.py write   <dir> <volume> <pool> <vm> <harness> <store file> <verdict line>
  python3 -I ended.py forget  <dir> <volume> <harness>
  python3 -I ended.py check   <dir> <volume> <pool> <volume folder> <vm>...
  python3 -I ended.py unproven <dir> <volume> <harness>

A record says that `signin.sh --end` proved a harness's sign-in ENDED. It is
one file per harness, <dir>/<volume>.<harness>.json, mode 0600, written whole
(O_EXCL, O_NOFOLLOW, fsync, rename) by root. It holds the volume, the pool,
the VM, the harness, the time and the verdict line, and the store file's
device, inode, size and mtime at proof time; never a token.

A record counts only while all of this holds: it is a plain file, not a link,
owned by the user who reads it (root on the rig: rig-undo.sh refuses to run
otherwise), not writable by group or others (as vmhelper.load_root_cfg checks
root's config); it names this volume, this pool, one of the VMs setup made and
its own harness; and the store file is still the same file, by device, inode,
size and mtime (R3-1). A new sign-in (T4, --rotate) also deletes the record.

check prints one line per harness and exits 0 when each harness with a store
on the volume has a record that counts, else 3, naming each harness that has
none in a line "missing <harness>: <why>". A volume folder that is not there,
or not a folder, is "missing" for every harness: the files cannot be seen, so
nothing is shown ended. So is the folder "-", which rig-undo.sh passes for a
pool whose driver is not dir (review round 25, RU-1).
"""

import json
import os
import stat
import sys
import time

# Each harness's sign-in file in its store folder (tests/vm/old_signin.py
# KINDS). Pi has no sign-in route at this derm, so no store (signin.sh).
STORES = {"claude-code": ".credentials.json", "codex": "auth.json"}
NAME = set("abcdefghijklmnopqrstuvwxyz0123456789-_")


def _name(s):
    if not s or not set(s) <= NAME or s.startswith("-"):
        raise SystemExit("ended.py: not a name: %r" % s)
    return s


def record_path(d, volume, harness, kind="json"):
    return os.path.join(d, "%s.%s.%s" % (_name(volume), _name(harness), kind))


def identity(path):
    """The store file as it is now: (device, inode, size, mtime_ns), or None
    when it is not a plain file (not there, a link, a folder)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return {"dev": st.st_dev, "ino": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns}


def _folder(d):
    """The records' folder: made 0700, and never one that is a link or that
    another user can write."""
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise SystemExit("ended.py: %s is not a folder of this user's alone" % d)


def _write(path, obj):
    new = path + ".new"
    if os.path.lexists(new):
        os.unlink(new)
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, (json.dumps(obj, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(new, path)
    dfd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write(d, volume, pool, vm, harness, store, verdict):
    ident = identity(store)
    if ident is None:
        raise SystemExit("ended.py: %s is not a plain file; no record" % store)
    _folder(d)
    _write(record_path(d, volume, harness), {
        "volume": volume, "pool": pool, "vm": vm, "harness": harness,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "verdict": verdict, "store": ident})
    return 0


def forget(d, volume, harness):
    for kind in ("json", "unproven"):
        p = record_path(d, volume, harness, kind)
        if os.path.lexists(p):
            os.unlink(p)
    return 0


def why_not(d, volume, pool, vms, harness, store):
    """None when the harness's record counts, else why not."""
    p = record_path(d, volume, harness)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return "no ENDED record"
    except OSError:
        return "the record is a link or cannot be opened"
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return "the record is not a plain file"
        if st.st_uid != os.geteuid():
            return "the record is not root's"
        if st.st_mode & 0o022:
            return "the record is writable by others"
        try:
            rec = json.loads(f.read())
        except ValueError:
            return "the record is not its own form"
    if not isinstance(rec, dict):
        return "the record is not its own form"
    if (rec.get("volume"), rec.get("pool"), rec.get("harness")) != (volume, pool, harness) or rec.get("vm") not in vms:
        return "the record names another volume, pool, VM or harness"
    now = identity(store)
    if now is None or rec.get("store") != now:
        return "the store file changed after the proof (a new sign-in?)"
    return None


def check(d, volume, pool, folder, vms):
    missing = 0
    seen = folder != "-" and os.path.isdir(folder) and not os.path.islink(folder)
    for harness, f in STORES.items():
        store = os.path.join(folder, harness, f)
        if folder == "-":
            why = "the pool %s is not a dir pool, so the volume's files cannot be seen" % pool
        elif not seen:
            why = "the volume's files are not at %s" % folder
        elif not os.path.lexists(store) and not os.path.lexists(os.path.join(folder, harness)):
            print("none %s: no store on the volume" % harness)
            continue
        elif not os.path.lexists(store):
            print("none %s: no sign-in file in its store" % harness)
            continue
        else:
            why = why_not(d, volume, pool, vms, harness, store)
        if why is None:
            print("ended %s" % harness)
        else:
            print("missing %s: %s" % (harness, why))
            missing += 1
    return 3 if missing else 0


def unproven(d, volume, harness):
    _folder(d)
    _write(record_path(d, volume, harness, "unproven"), {
        "volume": volume, "harness": harness, "answer": "give up the old %s sign-in unproven" % harness,
        "unproven": True, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    return 0


def main(argv):
    if argv[:1] == ["write"] and len(argv) == 8:
        return write(*argv[1:])
    if argv[:1] == ["forget"] and len(argv) == 4:
        return forget(*argv[1:])
    if argv[:1] == ["check"] and len(argv) >= 6:
        return check(argv[1], argv[2], argv[3], argv[4], argv[5:])
    if argv[:1] == ["unproven"] and len(argv) == 4:
        return unproven(*argv[1:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
