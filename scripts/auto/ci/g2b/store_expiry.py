#!/usr/bin/python3
"""G2b stage 1, B3x: makes the test account's Claude Code sign-in look past its
time, so that the next turn must renew it (plan g2b_stage1_eval_plan.md 2.3;
turn E1, judge J3). turns.sh runs it, as that account, with no chat running.

  store_expiry.py <the run's account> <its store's .credentials.json>
  store_expiry.py --try <the run's account>

It overwrites the 13 digits of one number in place, claudeAiOauth.expiresAt,
with the time an hour ago. The file keeps its length and every other byte. It
prints "<old> <new>" (ms) and ends 0. At anything it does not expect it prints
"not judged: <why>", in this file's own words, and ends 1. If that is before the
write, nothing was written. If the write goes wrong, the old digits go back, but
only over this program's own and only where they are the file's expiry time. The
why then says what became of the number. That is unsaid only when the program is
killed or cannot print, and turns.sh then reads the time itself. Nothing else of
the sign-in is printed, logged, copied or saved; the tokens pass through its
memory while it runs.

--try is for before the sign-in, and g2b-mac.sh runs it. It asks all that turn
E1 asks before it opens a file, so a fault there, of Apple's ctypes say, shows
before anybody signs in. It opens no file and changes nothing. It prints "ready,
run from <its own program, as the kernel names it>", or a why as above.

It takes one file and no other: the store of the test account g2b-mac.sh makes,
by derm's own path, with no link on the way, and only as that account. So never
a person's sign-in, and never an agent account's that is used for work.

Any process of the account's may be a chat, but for the agents that launchd runs
from Apple's own folders. The known cost: another maker's background agent that
runs as the test account too would block E1, every time. The why names what
runs.

The file's shape was read in the pinned macOS build of Claude Code, 2.1.322:
one line of JSON.stringify's, whose claudeAiOauth holds accessToken,
refreshToken, expiresAt, refreshTokenExpiresAt (13 digits as well) and more. It
renews from five minutes before expiresAt. Other records there (mcpOAuth,
designOauth, cloudSessionsOauth) can hold an expiresAt of their own; a test
account has none of them, so a second one is not expected.
"""

import errno
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import time

# test_g2b_turns.py holds these five equal to g2b-mac.sh's and derm's own.
ACCOUNT = "cim15"
AGENTS = "/private/var/lib/derm/agents"
STORE = ("signin", "claude-code")
FILE = ".credentials.json"
# What derm run gives a chat (crates/derm-cli/src/agents/mod.rs, inside_a_chat).
CHAT = ("DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE")
PS = "/bin/ps"
# Where macOS keeps the agents that launchd runs for any user, such as lsd (seen
# under an agent account's uid on CI). A running chat always has its harness,
# which is in none of these folders.
APPLES = ("/System/", "/usr/libexec/", "/usr/sbin/")
# This is not Apple's, though it begins so: the kernel's name for what is on the
# disk that can be written and under no firmlink (XNU vfs_cache.c,
# build_path_with_parent).
WRITABLE = "/System/Volumes/Data/"
DIGITS = 13
HOUR_MS = 3_600_000
# The most that one of Claude Code 2.1.322's two readers of this file takes.
MOST = 1 << 20
# What became of the old number.
BACK = "the old number was put back"
NOT_BACK = "the old number could NOT be put back"
UNDERNEATH = "the file was changed underneath, so nothing more was written to it"


class No(Exception):
    """Not judged, and why: a text of this file's, with nothing of the store's
    but its expiry time."""


def need(ok, why):
    if not ok:
        raise No(why)


def me():
    uid = os.getuid()
    return uid, os.geteuid(), pwd.getpwuid(uid).pw_name


def program(pid):
    """The file that the kernel runs pid from. ps's own name for it is argv[0] on
    macOS: what the process calls itself."""
    path = ""
    try:
        if sys.platform != "darwin":  # where the tests run too
            path = os.readlink("/proc/%d/exe" % pid)
        else:
            import ctypes
            buf = ctypes.create_string_buffer(4096)  # PROC_PIDPATHINFO_MAXSIZE
            if ctypes.CDLL("/usr/lib/libSystem.B.dylib").proc_pidpath(pid, buf, len(buf)) > 0:
                path = os.fsdecode(buf.value)
    except ImportError:
        raise No("Python's ctypes cannot be loaded, so nothing tells what runs") from None
    except (OSError, AttributeError):
        # Elsewhere it is /proc that has no such process.
        need(sys.platform != "darwin", "macOS's proc_pidpath cannot be called, so nothing tells what runs")
    need(path, "the kernel does not name the program of a process")
    return path


def running(uid):
    """(pid, parent, program) of the user's other processes, but for launchd's
    agents: a chat is some of them."""
    p = subprocess.Popen([PS, "-axo", "pid=,ppid=,uid=,ruid="], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        said = p.communicate(timeout=30)[0]
    finally:
        p.kill()
    pids, theirs = [], []
    for line in said.splitlines():
        pid, parent, euid, ruid = map(int, line.split())
        pids.append(pid)
        if uid in (euid, ruid) and pid not in (os.getpid(), p.pid):
            try:
                path = program(pid)
            except No:
                path = ""  # which may be a chat's
            if parent != 1 or not path.startswith(APPLES) or path.startswith(WRITABLE):
                theirs.append((pid, parent, path))
    need(p.returncode == 0 and os.getpid() in pids, "the list of processes could not be read")
    return theirs


def plain(path):
    """A program's path in at most 60 plain signs."""
    path = re.sub("[^ -~]", "?", path)
    return path if len(path) <= 60 else path[:20] + "..." + path[-37:]


def named(theirs):
    """Which processes those are, in at most 280 plain signs: the Mac's report
    cuts a line at 400."""
    said = ["%s (pid %d, parent %d)" % (plain(path) or "a program the kernel does not name", pid, parent) for pid, parent, path in theirs[:3]]
    return ", ".join(said) + (" and %d more" % (len(theirs) - 3) if len(theirs) > 3 else "")


def caller(account):
    """The uid, once this is the test account, and not in a chat."""
    uid, euid, name = me()
    need(0 not in (uid, euid), "it was started as root")
    need(account == ACCOUNT, "that is not the test account")
    need(uid == euid and name == "derm-" + ACCOUNT, "whoever started it is not the test account")
    need(not [x for x in CHAT if os.environ.get(x)], "it was started inside a chat")
    return uid


def alone(uid):
    """Nothing of the account's runs that may be a chat."""
    theirs = running(uid)
    need(not theirs, "a program of the account is running, and that may be a chat: " + named(theirs))


def tried(account):
    """The program this is run from, as the kernel names it, once all that turn
    E1 asks before it opens a file can be asked, and the answer is as it needs."""
    uid = caller(account)
    mine = program(os.getpid())
    alone(uid)
    return plain(mine)


def opened(uid):
    """The store's file, by one folder at a time, so that no link is followed."""
    way = []
    try:
        for name in (AGENTS + "/" + ACCOUNT,) + STORE:
            way.append(os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=way[-1] if way else None))
            s = os.fstat(way[-1])
            need(s.st_uid == uid and not s.st_mode & 0o022, "a folder on the way is not the account's alone")
        return os.open(FILE, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=way[-1])
    except OSError as e:
        raise No("the store's file could not be opened (%s)" % errno.errorcode.get(e.errno, "no name")) from None
    finally:
        for fd in way:
            os.close(fd)


def whole(fd, uid):
    """All of the open file, once it is what a sign-in's file must be."""
    s = os.fstat(fd)
    need(stat.S_ISREG(s.st_mode), "the store's file is not a regular file")
    need(s.st_uid == uid, "the store's file is not the account's own")
    need(stat.S_IMODE(s.st_mode) == 0o600, "the store's file has a mode that is not 0600")
    need(s.st_nlink == 1, "the store's file has another link, or none")
    need(s.st_size <= MOST, "the store's file is too large")
    data = os.pread(fd, s.st_size + 1, 0)
    need(len(data) == s.st_size, "the store's file changed while it was read")
    return data


def same(path, fd):
    """Whether the path still names the file that is open."""
    try:
        return os.path.samestat(os.lstat(path), os.fstat(fd))
    except OSError:
        return False


def found(data):
    """(where the 13 digits begin, the number they are): the one expiresAt of
    the whole file, as its text and as JSON both have it."""
    names = []

    def once(pairs):
        names.extend(k for k, _ in pairs)
        need(len(dict(pairs)) == len(pairs), "a field of the sign-in is there twice")
        return dict(pairs)
    try:
        v = json.loads(data.decode("utf-8"), object_pairs_hook=once)
    except ValueError:
        raise No("the store's file is not JSON") from None
    spots = list(re.finditer(rb'"expiresAt"[ \t\r\n]*:[ \t\r\n]*([0-9]+)', data))
    need(names.count("expiresAt") == 1 and len(spots) == 1, "there is not exactly one expiresAt with a number")
    record = v.get("claudeAiOauth") if isinstance(v, dict) else None
    number = record.get("expiresAt") if isinstance(record, dict) else None
    need(type(number) is int and b"%d" % number == spots[0].group(1) and len(spots[0].group(1)) == DIGITS, "the sign-in's own expiresAt is not a number of 13 digits")
    return spots[0].start(1), number


def held(fd):
    """All that the open file holds now, whatever became of it."""
    return os.pread(fd, MOST + 1, 0)


def reads(fd):
    """What the open file's expiry time is now, in words."""
    try:
        return "its expiry time reads %d" % found(held(fd))[1]
    except (No, OSError):
        return "its expiry time cannot be read"


def put_back(fd, now, at, was):
    """Puts the old digits into the file, all of which is `now`, in as many
    writes as it takes. Says in words whether they are there."""
    done = 0
    while done < DIGITS:
        # Never into a file that another has changed since.
        if held(fd) != now:
            return UNDERNEATH
        n = os.pwrite(fd, was[done:], at + done)
        if n < 1:
            return NOT_BACK
        now = now[:at + done] + was[done:done + n] + now[at + done + n:]
        done += n
    return BACK if held(fd) == now else NOT_BACK


def undone(fd, data, at, digits, wrote):
    """What became of a write that went wrong, in words; `wrote` is how many of
    the digits went in. The old ones go back only over this program's own, seen
    just before as the one expiry time, at the same place, of a file of the same
    length."""
    was, now = data[at:at + DIGITS], held(fd)
    if now == data:
        return "nothing was changed"
    try:
        place = found(now)[0]
    except No:
        place = None
    there, said = now[at:at + DIGITS], UNDERNEATH
    # Cut short, the write left some of the new digits before the old ones.
    if place == at and len(now) == len(data) and there != was and there in [digits[:n] + was[n:] for n in range(1, DIGITS + 1)]:
        try:
            said = put_back(fd, now, at, was)
        except OSError:
            said = NOT_BACK
    elif place != at and wrote and there[:wrote] == digits[:wrote]:
        said = "the file was changed underneath, and this program's digits may have damaged it; nothing more was written to it"
    return said if said == BACK else said + "; " + reads(fd)


def change(fd, uid, path, made):
    """Puts the new number into the open file. `made` holds the old and the new
    one from the write on, for as long as the new one may be there."""
    data = whole(fd, uid)
    at, old = found(data)
    new = int(time.time() * 1000) - HOUR_MS
    need(new < old, "the sign-in is past its time already")
    digits = b"%d" % new
    changed = data[:at] + digits + data[at + DIGITS:]
    need(len(changed) == len(data) and found(changed) == (at, new), "the new number would not be read as the sign-in's")
    need(whole(fd, uid) == data, "the store's file changed while it was open")
    need(same(path, fd), "the store's file was replaced while it was open")
    made[:] = old, new
    wrote = 1  # at the least, where an error comes instead of a count
    try:
        wrote = os.pwrite(fd, digits, at)
        need(wrote == DIGITS, "the write was cut short")
        need(whole(fd, uid) == changed and same(path, fd), "the store's file is not what was written")
    except BaseException as e:
        why = str(e) if isinstance(e, No) else "stopped by " + type(e).__name__
        why += "; " + undone(fd, data, at, digits, wrote)
        del made[:]
        raise No(why) from None


def expire(account, path, made):
    uid = caller(account)
    need(path == "/".join((AGENTS, ACCOUNT) + STORE + (FILE,)), "the path is not the test account's store")
    alone(uid)
    fd = opened(uid)
    try:
        change(fd, uid, path, made)
    finally:
        try:
            os.close(fd)
        except OSError:
            # Without the new number there, the why on its way says more.
            need(not made, "the store's file could not be closed")


def main(argv):
    made = []
    try:
        need(len(argv) == 2, "it takes two words, the account and the path")
        if argv[0] == "--try":
            print("ready, run from " + tried(argv[1]))
            return 0
        expire(*argv, made)
        print("%d %d" % tuple(made))
        return 0
    except No as e:
        why = str(e)
    except BaseException as e:
        # An error's own text may quote what it was given; its kind cannot.
        why = "stopped by " + type(e).__name__
    if made:
        why += "; its expiry time was %d and may now be %d" % tuple(made)
    print("not judged: " + why)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
