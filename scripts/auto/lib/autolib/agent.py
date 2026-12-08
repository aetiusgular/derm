"""auto-agent: the one way an agent may be started on the rig host (Tony, 8 Dec
2026: "enforce, don't just note ... no rm -rf of $HOME, ~ or a parent of
either").

    auto-agent --work /var/lib/derm-auto/tasks/<task> -- <command> [argument]...
    auto-agent take --work /var/lib/derm-auto/tasks/<task> --into <host repository> --as <name>

The command runs in a bubblewrap layer where Tony's files do not exist. No
command text is read or matched: `rm -rf "$HOME"`, `rm -rf ~`, a typo or a
Python rmtree can do what they like there.

    /            an empty tmpfs, read-only once it is laid out
    /usr, ...    the host's programs, read-only
    /etc         a few named files; passwd knows one person, at home in /agent/home
    /agent/home  HOME: empty, in memory (1 GiB at most, /tmp the same), gone at the end
    /work        the task's folder: the only thing of the host's that can be written
    not there    /home, /root, /var, /run, /srv, /mnt, the rest of /etc, the network,
                 the host's loopback and its abstract sockets

Before the command starts, INSIDE looks at all this from within the same layer
and then becomes the command, so what was checked is what the command gets.
A failed check, no bubblewrap, root as the caller: exit 97, nothing started.

There is NO NETWORK yet. An agent's program needs one, so it is refused by name
until a way out to named hosts exists (auto-egress's list over a socket). The
names are a convenience; the missing network is the wall.

The host never runs git, a build or a script in a task folder, and follows no
link there: a config or a hook the command left would run outside the layer.
`take` is the way out for its commits: git makes a bundle INSIDE the layer, the
host reads the bytes from a pipe and fetches them into a repository of its own.

What it does not stop: /work can be emptied, so it is a copy of the task's own.
An agent that somebody starts by hand without auto-agent is not covered at all.
"""

import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile

BWRAP = "/usr/bin/bwrap"
HOME, WORK, USER, UID = "/agent/home", "/work", "agent", 1000
REFUSED = 97
ETC = ("ssl/certs", "ca-certificates", "ssl/openssl.cnf", "alternatives", "ld.so.cache", "localtime")
FILES = {
    "/etc/passwd": f"{USER}:x:{UID}:{UID}::{HOME}:/bin/bash\n",
    "/etc/group": f"{USER}:x:{UID}:\n",
    "/etc/nsswitch.conf": "passwd: files\ngroup: files\nhosts: files\n",
}
TASKS = "/var/lib/derm-auto/tasks"
SIZES = {HOME: 1 << 30, "/tmp": 1 << 30, "/dev/shm": 64 << 20}
DEV = ["/dev", "/dev/pts", "/proc", *("/dev/" + x for x in ("null", "zero", "full", "random", "urandom", "tty", "console"))]
WRITABLE = [WORK, *SIZES, *DEV]  # by mount point
AGENTS = {"claude", "codex", "pi", "gemini", "opencode", "amp", "cursor-agent"}
BUNDLE = b"# v2 git bundle\n"
MOST, SECONDS = 512 << 20, 600  # `take`'s limits: derm's whole history is 20 MiB

INSIDE = r"""
import json, os, pwd, socket, stat, sys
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
    if at == "/" or at.startswith("/proc/"):
        ok = not any(rw for rw, _ in mounts)
    elif at in want["same"]:
        s = os.stat(at)
        ok = not any(rw for rw, _ in mounts) and [s.st_dev, s.st_ino] == want["same"][at]
    else:
        ok = at in want["writable"] and len(mounts) == 1
    if not ok:
        bad.append(at + " is not the layer's, or can be written")
for at, size in want["sizes"].items():
    v = os.statvfs(at)
    if [fs for _, fs in seen.get(at, [])] != ["tmpfs"] or v.f_blocks * v.f_frsize > size:
        bad.append(at + " is not a small throwaway")
s = os.stat(work)
if work not in seen or [s.st_dev, s.st_ino] != want["task"]:
    bad.append("another task folder")
if os.readlink("/proc/self/ns/net") == want["net"] or [n for _, n in socket.if_nameindex()] != ["lo"]:
    bad.append("the host's network")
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
    if fd > 2 or not (stat.S_ISFIFO(m) or stat.S_ISSOCK(m) or stat.S_ISCHR(m)):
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
    """The task's folder, or why not: one folder in TASKS, this user's, with
    nothing in it that leads out."""
    work = os.path.abspath(path)
    if os.path.dirname(work) != TASKS or os.path.realpath(work) != work:
        raise Refused(f"the task folder is not {TASKS}/<task>, or has a link in its path")
    for p in (TASKS, work):
        st = os.lstat(p)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise Refused(f"{p} is not a folder of this user's")
    for h in homes():
        if work in parents(h):
            raise Refused(f"the task folder is a home or holds one ({h})")
    for h in people():
        if h in parents(work):
            raise Refused(f"the task folder is in a person's files ({h})")
    links = {}

    def stop(e):
        raise e
    for at, dirs, files in os.walk(work, onerror=stop):
        for n in dirs + files:
            s = os.lstat(os.path.join(at, n))
            if not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode)):
                raise Refused("the task folder holds a socket, a pipe or a device")
            if not stat.S_ISDIR(s.st_mode) and s.st_nlink > 1:
                links.setdefault((s.st_dev, s.st_ino), [s.st_nlink, 0])[1] += 1
    if any(there < all_ for all_, there in links.values()):
        raise Refused("a file in the task folder has a hard link outside it (clone with --no-hardlinks)")
    return work, [st.st_dev, st.st_ino]


def layer(work):
    """bubblewrap's arguments, and the host's paths they show read-only."""
    a = ["--unshare-user", "--uid", str(UID), "--gid", str(UID), "--unshare-pid", "--unshare-ipc", "--unshare-uts",
         "--unshare-net", "--unshare-cgroup-try", "--die-with-parent", "--new-session", "--cap-drop", "ALL"]
    shown = ["/usr"]
    for d in ("/bin", "/sbin", "/lib", "/lib32", "/lib64"):
        if os.path.islink(d):
            a += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            shown.append(d)
    shown += ["/etc/" + f for f in ETC if os.path.exists("/etc/" + f)]
    for p in shown:
        a += ["--ro-bind", p, p]
    a += ["--dev", "/dev", "--proc", "/proc"]
    for at, size in SIZES.items():
        a += ["--size", str(size), "--tmpfs", at]
    return a + ["--bind", work, WORK, "--chdir", WORK], shown


def same(shown):
    """Each shown path, and each mount below one, with the host's number."""
    with open("/proc/self/mountinfo") as f:
        mounts = [x.split()[4] for x in f]
    out = {}
    for p in [*shown, *(m for m in mounts if any(m.startswith(s + "/") for s in shown))]:
        s = os.stat(p)
        out[p] = [s.st_dev, s.st_ino]
    return out


def start(work, command, person=False):
    """Becomes bubblewrap, or raises."""
    if os.geteuid() == 0 or os.getuid() == 0:
        raise Refused("never as root")
    if 1000 <= os.getuid() < 65000 and not person:
        raise Refused("this is a person's login user; the worker's is derm-auto (--as-person: go on all the same)")
    if os.path.basename(command[0]) in AGENTS:
        raise Refused(f"{os.path.basename(command[0])} needs the network, and the layer has none yet")
    for fd in (0, 1, 2):
        m = os.fstat(fd).st_mode
        if not (stat.S_ISFIFO(m) or stat.S_ISSOCK(m) or stat.S_ISCHR(m)):
            raise Refused("input and output must be a pipe, a terminal or /dev/null: an open file could be written through")
    if not os.access(BWRAP, os.X_OK):
        raise Refused(f"no {BWRAP}")
    work, task = task_folder(work)
    host = []
    for p in {p for h in homes() for p in parents(h)}:
        try:
            s = os.stat(p)
            host.append([s.st_dev, s.st_ino])
        except OSError:
            continue
    args, shown = layer(work)
    top = max(256, *(int(x) + 1 for x in os.listdir("/proc/self/fd")))
    want = {"home": HOME, "work": WORK, "host": host, "task": task, "writable": WRITABLE, "sizes": SIZES, "same": same(shown),
            "net": os.readlink("/proc/self/ns/net"), "fds": top}
    # No open file goes along but the three above and the made-up ones, which
    # bubblewrap reads and closes: a folder left open would lead back out.
    os.closerange(3, top)
    for at, text in FILES.items():
        fd = os.memfd_create("auto-agent", 0)  # stays open over the exec
        os.write(fd, text.encode())
        os.lseek(fd, 0, os.SEEK_SET)
        args += ["--file", str(fd), at]
    env = {"HOME": HOME, "USER": USER, "LOGNAME": USER, "SHELL": "/bin/bash", "LANG": "C.UTF-8", "TMPDIR": "/tmp",
           "PATH": "/usr/local/bin:/usr/bin:/bin", "TERM": "dumb"}
    os.execve(BWRAP, [BWRAP, *args, "--remount-ro", "/", "--", "/usr/bin/python3", "-I", "-c", INSIDE, json.dumps(want),
                      *command], env)


def bundle(argv, dest):
    """argv's output, a bundle, as the file dest: SECONDS and MOST at most."""
    argv = ["/usr/bin/timeout", "--kill-after=10", str(SECONDS), *argv]
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, cwd="/")
    head = p.stdout.read(len(BUNDLE))
    size, why = len(head), None if head == BUNDLE else "no bundle"
    with open(dest, "xb") as f:
        f.write(head)
        while why is None and (b := p.stdout.read(1 << 16)):
            size += len(b)
            if size > MOST:
                why = f"more than {MOST} bytes"
            f.write(b)
    p.stdout.close()
    if why:
        p.terminate()
    rc = p.wait()
    if why or rc:
        raise Refused(f"the task folder gave {why or f'no whole bundle (exit {rc})'}")


def git(*argv):
    """git on the host: no config but the repository's own and argv's, no hook,
    and limits on time, memory and what it may write."""
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
    limits = ["/usr/bin/prlimit", f"--fsize={MOST}", f"--as={8 * MOST}", "/usr/bin/timeout", "--kill-after=10", str(SECONDS)]
    # unpackLimit 1: one pack on the disk, never unpacked into files.
    keys = ("core.hooksPath=/dev/null", "core.fsmonitor=false", "fetch.unpackLimit=1", "gc.auto=0")
    conf = [x for k in keys for x in ("-c", k)]
    rc = subprocess.run([*limits, "git", *conf, *argv], env=env, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        check=False).returncode
    if rc:
        raise Refused(f"git {next(x for x in argv if x in ('init', 'fetch', 'fsck'))}: exit {rc}")


def receive(file, into, name):
    """A bundle's HEAD as refs/agent/<name> in `into`. First into an empty
    repository, where every object is checked: a bundle's are not by `fetch`,
    whatever fetch.fsckObjects says (git 2.43)."""
    fetch = ["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head"]
    first = file + ".git"
    git("init", "--quiet", "--bare", "--template=", first)
    git("-C", first, *fetch, file, "+HEAD:refs/heads/task")
    git("-C", first, "fsck", "--strict", "--full", "--no-dangling", "--no-progress")
    git("-C", into, *fetch, first, f"+refs/heads/task:refs/agent/{name}")


def take(work, into, name, person=False):
    """The task's HEAD as refs/agent/<name> in a repository of the host's.
    git reads the task folder only inside the layer; its config and hooks run
    there. The host gets bytes, which must be a bundle: git takes a plain file
    that says `gitdir:` for a repository."""
    into = os.path.abspath(into)
    if os.path.realpath(into) != into or TASKS in parents(into) or into in parents(TASKS):
        raise Refused("--into is not a repository of the host's own")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,60}", name):
        raise Refused("--as takes a short name")
    me = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../bin/auto-agent")
    with tempfile.TemporaryDirectory(prefix="auto-agent-") as d:
        bundle([me, "--work", work, *(["--as-person"] if person else []), "--", "git", "-C", WORK, "bundle", "create", "--quiet",
                "--version=2", "-", "HEAD"], d + "/task.bundle")
        receive(d + "/task.bundle", into, name)
    return 0


def main(argv):
    got, i = {}, 1 if argv[:1] == ["take"] else 0
    takes = {"--work", "--into", "--as"} if i else {"--work"}
    while i < len(argv) and (argv[i] in takes or argv[i] == "--as-person"):
        if argv[i] == "--as-person":
            got[argv[i]] = True
            i += 1
        elif i + 1 < len(argv):
            got[argv[i]] = argv[i + 1]
            i += 2
        else:
            break
    command = argv[i + 1:]
    person = got.pop("--as-person", False)
    bad = i != len(argv) if argv[:1] == ["take"] else argv[i:i + 1] != ["--"] or not command
    if bad or set(got) != takes:
        print("usage: auto-agent --work <task> [--as-person] -- <command> [argument]...\n"
              "       auto-agent take --work <task> --into <repository> --as <name> [--as-person]", file=sys.stderr)
        return 2
    try:
        if argv[0] == "take":
            return take(got["--work"], got["--into"], got["--as"], person)
        start(got["--work"], command, person)
    except (Refused, OSError) as e:
        print(f"auto-agent: not started: {e}", file=sys.stderr)
    return REFUSED
