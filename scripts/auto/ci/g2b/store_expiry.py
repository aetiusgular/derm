#!/usr/bin/python3
"""G2b stage 1, B3x: makes the test account's Claude Code sign-in look past its
time, so that the next turn must renew it (plan g2b_stage1_eval_plan.md 2.3;
turn E1, judge J3). turns.sh runs it, as that account, with no chat running.

  store_expiry.py <the run's account> <its store's .credentials.json>

It overwrites the 13 digits of one number in place, claudeAiOauth.expiresAt,
with the time an hour ago. The file keeps its length and every other byte. It
prints "<old> <new>" (ms) and ends 0. At anything it does not expect it writes
nothing, prints "not judged: <why>", in this file's own words, and ends 1; a
write that went wrong is undone, or the why says that it could not be. Nothing
else of the sign-in is printed, logged, copied or saved; the tokens pass
through its memory while it runs.

It takes one file and no other: the store of the test account g2b-mac.sh makes,
by derm's own path, with no link on the way, and only as that account. So never
a person's sign-in, and never an agent account's that is used for work.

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
DIGITS = 13
HOUR_MS = 3_600_000
# The most that one of Claude Code 2.1.322's two readers of this file takes.
MOST = 1 << 20


class No(Exception):
    """Not judged, and why: a text of this file's, with nothing of the store's."""


def need(ok, why):
    if not ok:
        raise No(why)


def me():
    uid = os.getuid()
    return uid, os.geteuid(), pwd.getpwuid(uid).pw_name


def running(uid):
    """The pids of the user's other programs, but for launchd's agents: a chat
    is some of them."""
    p = subprocess.Popen([PS, "-axo", "pid=,ppid=,uid=,ruid=,comm="], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        said = p.communicate(timeout=30)[0].decode("utf-8", "replace")
    finally:
        p.kill()
    pids, theirs = [], []
    for line in said.splitlines():
        pid, parent, euid, ruid, name = (line.split(None, 4) + [""])[:5]
        pids.append(int(pid))
        if uid in (int(euid), int(ruid)) and pids[-1] not in (os.getpid(), p.pid) and not (int(parent) == 1 and name.startswith(APPLES)):
            theirs.append(pids[-1])
    need(p.returncode == 0 and os.getpid() in pids, "the list of processes could not be read")
    return theirs


def caller(account, path):
    """The uid, once this is the test account, on its own store, by itself."""
    uid, euid, name = me()
    need(0 not in (uid, euid), "it was started as root")
    need(account == ACCOUNT, "that is not the test account")
    need(uid == euid and name == "derm-" + ACCOUNT, "whoever started it is not the test account")
    need(path == "/".join((AGENTS, ACCOUNT) + STORE + (FILE,)), "the path is not the test account's store")
    need(not [x for x in CHAT if os.environ.get(x)], "it was started inside a chat")
    need(not running(uid), "a program of the account is running, and that may be a chat")
    return uid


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


def put_back(fd, digits, at):
    """The old digits again, in as many writes as it takes. Whether they are."""
    done = 0
    try:
        while done < DIGITS:
            n = os.pwrite(fd, digits[done:], at + done)
            if n < 1:
                return False
            done += n
        return os.pread(fd, DIGITS, at) == digits
    except OSError:
        return False


def change(fd, uid, path):
    """(the old number, the new one), once the new one is in the open file."""
    data = whole(fd, uid)
    at, old = found(data)
    new = int(time.time() * 1000) - HOUR_MS
    need(new < old, "the sign-in is past its time already")
    was, digits = data[at:at + DIGITS], b"%d" % new
    changed = data[:at] + digits + data[at + DIGITS:]
    need(len(changed) == len(data) and found(changed) == (at, new), "the new number would not be read as the sign-in's")
    need(same(path, fd), "the store's file was replaced while it was open")
    try:
        need(os.pwrite(fd, digits, at) == DIGITS, "the write was cut short")
        need(whole(fd, uid) == changed and same(path, fd), "the store's file is not what was written")
    except BaseException as e:
        why = str(e) if isinstance(e, No) else "stopped by " + type(e).__name__
        raise No("%s; the old number %s put back" % (why, "was" if put_back(fd, was, at) else "could NOT be")) from None
    return old, new


def expire(account, path):
    uid = caller(account, path)
    fd = opened(uid)
    try:
        return change(fd, uid, path)
    finally:
        os.close(fd)


def main(argv):
    try:
        need(len(argv) == 2, "it takes two words, the account and the path")
        print("%d %d" % expire(*argv))
        return 0
    except No as e:
        print("not judged: %s" % e)
    except BaseException as e:
        # An error's own text may quote what it was given; its kind cannot.
        print("not judged: stopped by %s" % type(e).__name__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
