"""auto-agent: the one way an agent may be started on the rig host (Tony, 8 Dec
2026: "enforce, don't just note ... no rm -rf of $HOME, ~ or a parent of
either").

    auto-agent --work <folder> [--env NAME]... -- <command> [argument]...

The command runs in a bubblewrap layer where Tony's files do not exist. No
command text is read or matched: `rm -rf "$HOME"`, `rm -rf ~`, a typo or a
Python rmtree can do what they like there.

    /            an empty tmpfs, read-only once it is laid out
    /usr, ...    the host's programs, read-only
    /etc         a few named files; passwd knows one person, at home in /agent/home
    /agent/home  HOME: empty, in memory, gone at the end
    /work        the task's folder: the only thing of the host's that can be written
    not there    /home, /root, /var, /run, /srv, /mnt, the rest of /etc

Before the command starts, INSIDE looks at all this from within the same layer
and then becomes the command, so what was checked is what the command gets.
A failed check, no bubblewrap, root as the caller: exit 97, nothing started.

What it does not stop: /work can be emptied, so it must be a copy of the task's
own. The network is open, so a token passed with --env can delete things
elsewhere, and services on the host's loopback can be reached. A hard link in
/work to a file outside it can be written through (not removed).
"""

import json
import os
import pwd
import re
import stat
import sys

BWRAP = "/usr/bin/bwrap"
HOME, WORK, USER, UID = "/agent/home", "/work", "agent", 1000
REFUSED = 97
ETC = ("ssl/certs", "ca-certificates", "ssl/openssl.cnf", "alternatives", "ld.so.cache", "resolv.conf", "hosts", "localtime")
FILES = {
    "/etc/passwd": f"{USER}:x:{UID}:{UID}::{HOME}:/bin/bash\n",
    "/etc/group": f"{USER}:x:{UID}:\n",
    "/etc/nsswitch.conf": "passwd: files\ngroup: files\nhosts: files dns\n",
}
# What may be written, by mount point. /dev's own nodes are null, zero and the like.
WRITABLE = [HOME, "/tmp", WORK, "/dev", "/dev/pts", "/dev/shm", "/proc",
            *("/dev/" + x for x in ("null", "zero", "full", "random", "urandom", "tty", "console"))]
# Names that would change this program's or the check's own start.
NOT_ENV = re.compile(r"HOME|USER|LOGNAME|PATH|TMPDIR|SHELL|ENV|BASH.*|LD_.*|PYTHON.*|GCONV_PATH|LOCPATH|NODE_OPTIONS|"
                     r"DERM_TEST_HOME")

INSIDE = r"""
import json, os, pwd, stat, sys
want = json.loads(sys.argv[1])
home, work, bad = want["home"], want["work"], []
def up(p):
    while True:
        yield p
        if p == "/":
            return
        p = os.path.dirname(p)
if os.environ.get("HOME") != home or os.path.expanduser("~") != home:
    bad.append("HOME is not the throwaway")
if pwd.getpwuid(os.getuid()).pw_dir != home or [p.pw_dir for p in pwd.getpwall()] != [home]:
    bad.append("the user record does not name the throwaway home")
for p in up(home):
    s = os.stat(p)
    if [s.st_dev, s.st_ino] in want["host"]:
        bad.append(p + " is the host's")
if os.listdir(home):
    bad.append("the throwaway home is not empty")
for p in ("/home", "/root", "/var", "/run", "/srv", "/mnt", "/media"):
    if os.path.lexists(p):
        bad.append(p + " is there")
seen = {}
with open("/proc/self/mountinfo") as f:
    for line in f:
        a, b = line.split(" - ")
        a = a.split()
        seen.setdefault(a[4], []).append(("rw" in a[5].split(","), b.split()[0]))
for at, mounts in seen.items():
    if any(rw for rw, _ in mounts) and at not in want["writable"]:
        bad.append(at + " can be written")
for at in (home, "/tmp"):
    if [fs for _, fs in seen.get(at, [])] != ["tmpfs"]:
        bad.append(at + " is not a throwaway")
if len(seen.get(work, [])) != 1:
    bad.append("no task folder")
else:
    s = os.stat(work)
    if [s.st_dev, s.st_ino] != want["task"]:
        bad.append("another task folder")
if os.getuid() == 0 or os.geteuid() == 0:
    bad.append("root")
with open("/proc/self/status") as f:
    s = dict(x.split(":\t", 1) for x in f.read().splitlines() if ":\t" in x)
if int(s["CapEff"], 16) or int(s["CapPrm"], 16) or s["NoNewPrivs"] != "1":
    bad.append("privileges")
for fd in range(want["fds"]):
    try:
        m = os.fstat(fd).st_mode
    except OSError:
        continue
    if fd > 2 or stat.S_ISDIR(m) or stat.S_ISBLK(m):
        bad.append("an open file of the host's (%d)" % fd)
if bad:
    print("auto-agent: not started: " + "; ".join(bad), file=sys.stderr, flush=True)
    os._exit(97)
try:
    os.execvp(sys.argv[2], sys.argv[2:])
except OSError as e:
    print("auto-agent: not started: %s: %s" % (sys.argv[2], e.strerror), file=sys.stderr)
    os._exit(97)
"""


class Refused(Exception):
    pass


def parents(p):
    """p and every folder above it, / last."""
    while True:
        yield p
        if p == "/":
            return
        p = os.path.dirname(p)


def homes():
    """Every home on this host: the records', HOME, /home and /root."""
    out = {p.pw_dir for p in pwd.getpwall()} | {os.environ.get("HOME") or "/", "/home", "/root"}
    return {os.path.realpath(x) for x in out if x.startswith("/")}


def people():
    """The homes a person keeps files in."""
    out = {p.pw_dir for p in pwd.getpwall() if 1000 <= p.pw_uid < 65000 and p.pw_uid != os.getuid()} | {"/home", "/root"}
    return {os.path.realpath(x) for x in out if x.startswith("/")} - {"/"}


def task_folder(path):
    """The task's folder, or why not: it holds no home and is in no person's."""
    work = os.path.realpath(path)
    if work != os.path.abspath(path):
        raise Refused("the task folder's path has a link in it")
    st = os.lstat(work)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise Refused("the task folder is not a folder of this user's")
    for h in homes():
        if work in parents(h):
            raise Refused(f"the task folder is a home or holds one ({h})")
    for h in people():
        if h in parents(work):
            raise Refused(f"the task folder is in a person's files ({h})")
    return work, [st.st_dev, st.st_ino]


def layer(work):
    """bubblewrap's arguments. /etc's made-up files come last, from fds."""
    a = ["--unshare-user", "--uid", str(UID), "--gid", str(UID), "--unshare-pid", "--unshare-ipc", "--unshare-uts",
         "--unshare-cgroup-try", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr"]
    for d in ("/bin", "/sbin", "/lib", "/lib32", "/lib64"):
        if os.path.islink(d):
            a += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            a += ["--ro-bind", d, d]
    for f in ETC:
        a += ["--ro-bind-try", "/etc/" + f, "/etc/" + f]
    return a + ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", HOME, "--bind", work, WORK, "--chdir", WORK]


def start(work, names, command):
    """Becomes bubblewrap, or raises."""
    if os.geteuid() == 0 or os.getuid() == 0:
        raise Refused("never as root")
    if any(stat.S_ISDIR(os.fstat(fd).st_mode) for fd in (0, 1, 2)):
        raise Refused("input or output is a folder")
    if not os.access(BWRAP, os.X_OK):
        raise Refused(f"no {BWRAP}")
    for n in names:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n) or NOT_ENV.fullmatch(n):
            raise Refused(f"--env {n[:40]} is not passed on")
    work, task = task_folder(work)
    host = []
    for p in {p for h in homes() for p in parents(h)}:
        try:
            s = os.stat(p)
            host.append([s.st_dev, s.st_ino])
        except OSError:
            continue
    most = os.sysconf("SC_OPEN_MAX")
    top = max(256, *(int(x) + 1 for x in os.listdir("/proc/self/fd")))
    want = {"home": HOME, "work": WORK, "host": host, "task": task, "writable": WRITABLE, "fds": min(most, top)}
    args = layer(work)
    # No open file goes along but the three below and the made-up ones, which
    # bubblewrap reads and closes: a folder left open would lead back out.
    os.closerange(3, top)
    for at, text in FILES.items():
        fd = os.memfd_create("auto-agent", 0)  # stays open over the exec
        os.write(fd, text.encode())
        os.lseek(fd, 0, os.SEEK_SET)
        args += ["--file", str(fd), at]
    env = {n: os.environ[n] for n in names if n in os.environ}
    env.update(HOME=HOME, USER=USER, LOGNAME=USER, SHELL="/bin/bash", LANG="C.UTF-8", TMPDIR="/tmp",
               PATH="/usr/local/bin:/usr/bin:/bin", TERM=os.environ.get("TERM", "dumb"))
    os.execve(BWRAP, [BWRAP, *args, "--remount-ro", "/", "--", "/usr/bin/python3", "-I", "-c", INSIDE, json.dumps(want),
                      *command], env)


def main(argv):
    work, names, i = None, [], 0
    while i + 1 < len(argv) and argv[i] in ("--work", "--env"):
        if argv[i] == "--work":
            work = argv[i + 1]
        else:
            names.append(argv[i + 1])
        i += 2
    command = argv[i + 1:]
    if argv[i:i + 1] != ["--"] or not command or not work:
        print("usage: auto-agent --work <folder> [--env NAME]... -- <command> [argument]...", file=sys.stderr)
        return 2
    try:
        start(work, names, command)
    except (Refused, OSError) as e:
        print(f"auto-agent: not started: {e}", file=sys.stderr)
    return REFUSED
