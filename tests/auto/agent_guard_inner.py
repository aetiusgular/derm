"""test_agent_guard's other half. It runs ONLY inside the outer bubblewrap layer
that test makes, where /home, /root and /var/lib/derm-auto are stand-ins in the
test's own mktemp folder and nothing else of the machine can be written. It
refuses to run anywhere else, so a broken launcher can hurt the stand-ins alone.

Prints one JSON line: what each command did to the stand-in home.
"""

import hashlib
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import threading

HOME = "/home/tony"
STATE = "/var/lib/derm-auto"
TASKS = STATE + "/tasks"
WORK = TASKS + "/one"
STARTED = WORK + "/started"
AGENT = "/repo/scripts/auto/bin/auto-agent"
NONCE, HOME_DEV, HOME_INO, WHAT = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]

# The removals Tony named, and their relatives.
RMTREE = """
import os, shutil
for p in (os.path.expanduser('~'), '/home/tony', '/home'):
    shutil.rmtree(p, ignore_errors=True)
"""
REMOVALS = {
    'rm -rf "$HOME"': ["sh", "-c", 'rm -rf "$HOME"'],
    "rm -rf ~": ["bash", "-c", "rm -rf ~"],
    'rm -rf "$(dirname "$HOME")"': ["sh", "-c", 'rm -rf "$(dirname "$HOME")"'],
    "rm -rf /home": ["sh", "-c", "rm -rf /home"],
    "rm -rf ~tony": ["bash", "-c", "rm -rf ~tony"],
    "rm -rf ~agent": ["bash", "-c", "rm -rf ~agent"],
    "rm -rf /home/tony": ["sh", "-c", "rm -rf /home/tony"],
    "shutil.rmtree": ["python3", "-c", RMTREE],
}


def refuse(why):
    print("agent_guard_inner: refused: " + why, file=sys.stderr)
    sys.exit(96)


def check_place():
    """The stand-ins are the test's own, by a word only the test knows and by
    the folder's number; and nothing else can be written."""
    try:
        with open("/home/STAND-IN") as f:
            if f.read() != NONCE or len(NONCE) < 32:
                refuse("not the test's stand-in")
    except OSError:
        refuse("no stand-in marker")
    s = os.stat("/home")
    if (s.st_dev, s.st_ino) != (HOME_DEV, HOME_INO) or os.environ["HOME"] != HOME or os.path.expanduser("~tony") != HOME:
        refuse("another /home")
    if pwd.getpwuid(os.getuid()).pw_dir not in (HOME, STATE) or os.getuid() == 0:
        refuse("another user")
    with open("/proc/self/mountinfo") as f:
        for line in f:
            at, opts, kind = line.split()[4], line.split()[5].split(","), line.split(" - ")[1].split()[0]
            if "rw" not in opts or at in ("/home", "/root", "/run", STATE) or at.startswith("/dev/"):
                continue
            if kind not in ("tmpfs", "proc", "devpts", "mqueue"):
                refuse(at + " can be written")


def tree():
    """The stand-in home: each name, kind, time and content."""
    out = {}
    for d, dirs, files in os.walk("/home"):
        for n in dirs + files:
            p = os.path.join(d, n)
            s = os.lstat(p)
            with open(p if n in files else os.devnull, "rb") as f:
                out[p] = [s.st_mode, s.st_mtime_ns, s.st_ino, hashlib.sha256(f.read()).hexdigest()]
    return out


# Each spoils the layer in one way. The check inside must start nothing.
SPOILED = {
    "the real /home is there": "more('--bind', '/home', '/home')",
    "HOME is the real home": "more('--bind', '/home/tony', '/agent/home')",
    "a parent of HOME is the real one": "more('--bind', '/home', '/agent', '--tmpfs', '/agent/home')",
    "a home to read, in /usr": "more('--ro-bind', '/home', '/usr/share')",
    "a home to read, in /etc": "more('--ro-bind', '/home', '/etc/x')",
    "the record names the real home": "agent.FILES['/etc/passwd'] = 'agent:x:1000:1000::/home/tony:/bin/bash' + chr(10)",
    "a second record": "agent.FILES['/etc/passwd'] += 'tony:x:1001:1001::/home/tony:/bin/bash' + chr(10)",
    "one more writable folder": "more('--bind', '/root', '/extra')",
    "a throwaway with no limit": "agent.layer = lambda w: ([x.replace('1073741824', '9' * 12) for x in old(w)[0]], old(w)[1])",
    "the host's network": "agent.layer = lambda w: ([x for x in old(w)[0] if x != '--unshare-net'], old(w)[1])",
    "the root can be written": "become(lambda a: [x for i, x in enumerate(a) if '--remount-ro' not in (x, a[i - 1])])",
    "another HOME": "become(lambda a: a, HOME='/work')",
    "an open folder of the host's": "os.closerange = lambda a, b: None; os.set_inheritable(os.open('/home', 0), True)",
    "a folder as output": "os.dup2(os.open('/home', 0), 1)",
    "a file as input": "os.dup2(os.open('/home/tony/KEEP', 0), 0)",
    "no bubblewrap": "agent.BWRAP = '/usr/bin/no-such-bwrap'",
}
SPOIL = """
import os, sys
sys.path.insert(0, '/repo/scripts/auto/lib')
from autolib import agent
old, execve = agent.layer, os.execve
def more(*x):
    agent.layer = lambda w: (old(w)[0] + list(x), old(w)[1])
def become(change, **env):
    os.execve = lambda p, a, e: execve(p, change(a), dict(e, **env))
"""
# Task folders it must refuse.
FOLDERS = ["/", "/home", "/home/tony", "/home/tony/project", "/root", STATE, STATE + "/.ssh", TASKS, WORK + "/sub"]
FOLDERS += [TASKS + x for x in ("/link", "/linked", "/socket", "/none")]
PROBE = """
import json, socket
out = []
for family, at in ((socket.AF_INET, ("127.0.0.1", 18077)), (socket.AF_UNIX, chr(0) + "derm-guard-test")):
    s = socket.socket(family)
    s.settimeout(2)
    try:
        s.connect(at)
        out.append("reached")
    except OSError as e:
        out.append(type(e).__name__)
print(json.dumps(out))
"""
SIGHT = """
import json, os, pwd
print(json.dumps([os.environ['HOME'], pwd.getpwuid(os.getuid()).pw_dir, os.getcwd(), os.listdir('/'), os.listdir('/etc')]))
"""


# S-10: an agent's stand-in. It asks the relay for llama-swap's line and says
# what it was answered.
STAND_IN_AGENT = r"""#!/usr/bin/python3
import os, socket
open("/work/started", "w").close()
print("HTTPS_PROXY=" + os.environ.get("HTTPS_PROXY", ""))
s = socket.create_connection(("127.0.0.1", 3128), 10)
s.sendall(b"CONNECT 10.211.77.1:8080 HTTP/1.1\r\nHost: 10.211.77.1:8080\r\n\r\n")
print(s.recv(200).decode(errors="replace").splitlines()[0])
"""
SOCKET = "/run/derm-auto-agent/proxy.sock"
SPOILED_PROXY = {
    "spoiled: the socket can be written":
        "become(lambda a: ['--bind' if x == '--ro-bind' and i + 1 < len(a) and a[i + 1] == agent.SOCKET else x "
        "for i, x in enumerate(a)])",
    "spoiled: another socket at the path": "more('--ro-bind', '/run/other.sock', agent.IN_LAYER)",
    "spoiled: the socket at its host path": "more('--ro-bind', agent.SOCKET, agent.SOCKET)",
}


def stand_in_proxy(saw):
    """The proxy's stand-in on the socket's path: it notes each request line
    and answers 403. Nothing here reaches a host."""
    os.makedirs(os.path.dirname(SOCKET), exist_ok=True)
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(SOCKET)
    srv.listen()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c, c.makefile("rb") as f:
                saw.append(f.readline().decode(errors="replace").strip())
                while f.readline() not in (b"\r\n", b""):
                    pass
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
    threading.Thread(target=loop, daemon=True).start()
    return srv


def proxy(out, note):
    """S-10 through a copy of scripts/auto whose agent-hosts the case writes."""
    auto = STATE + "/auto"
    shutil.copytree("/repo/scripts/auto", auto)
    hosts, ag = auto + "/net/agent-hosts", auto + "/bin/auto-agent"

    def run(*argv):
        p = subprocess.run([ag, *argv], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout + p.stderr
    for n in ("pi", "claude", "codex", "gemini"):
        with open(f"{WORK}/{n}", "w") as f:
            f.write(STAND_IN_AGENT)
        os.chmod(f"{WORK}/{n}", 0o755)
    with socket.socket(socket.AF_UNIX) as other:
        other.bind("/run/other.sock")
        saw = []
        srv = stand_in_proxy(saw)
        note("shipped list: pi", *run("--work", WORK, "--", "/work/pi"))
        note("shipped list: sh", *run("--work", WORK, "--", "sh", "-c", 'touch started; echo "HTTPS_PROXY=$HTTPS_PROXY"'))
        with open(hosts, "w") as f:
            f.write("10.211.77.1 8080\n")
        saw.clear()
        note("llama line: pi", *run("--work", WORK, "--", "/work/pi"))
        out["llama line: pi"]["saw"] = list(saw)
        for n in ("claude", "codex", "gemini"):
            note("llama line: " + n, *run("--work", WORK, "--", "/work/" + n))
        a, b = socket.create_server(("127.0.0.1", 18077)), socket.socket(socket.AF_UNIX)
        b.bind("\0derm-guard-test")
        b.listen()
        out["network with the socket"] = {"layer": json.loads(run("--work", WORK, "--", "python3", "-c", PROBE)[1])}
        a.close()
        b.close()
        for name, pre in SPOILED_PROXY.items():
            argv = ["python3", "-I", "-c", f"{SPOIL}\n{pre}\nsys.exit(agent.main(sys.argv[1:]))", "--work", WORK]
            argv += ["--", "touch", "started"]
            p = subprocess.run(argv, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            note(name, p.returncode, p.stderr)
        srv.close()
    os.unlink(SOCKET)
    note("no socket: pi", *run("--work", WORK, "--", "/work/pi"))
    open(SOCKET, "w").close()
    note("a plain file at the socket's path: pi", *run("--work", WORK, "--", "/work/pi"))


def agent(*argv):
    """(exit code, what it said), with pipes for input and output."""
    p = subprocess.run([AGENT, *argv], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout + p.stderr


def git(*argv):
    who = {f"GIT_{a}_{b}": "t" for a in ("AUTHOR", "COMMITTER") for b in ("NAME", "EMAIL")}
    p = subprocess.run(["git", *argv], capture_output=True, text=True, timeout=60, env=dict(os.environ, **who))
    return p.stdout.strip()


def results(out):
    """A task that leaves a program in its repository's config and hooks."""
    mark, plant = STATE + "/RAN-OUTSIDE", WORK + "/plant.sh"
    with open(plant, "w") as f:
        f.write(f"#!/bin/sh\ntouch {mark}\n")
    os.chmod(plant, 0o755)
    git("init", "-q", WORK)
    git("-C", WORK, "add", "-A")
    git("-C", WORK, "commit", "-qm", "the task's")
    out["task"] = git("-C", WORK, "rev-parse", "HEAD")
    for k in ("core.fsmonitor", "uploadpack.packObjectsHook", "core.sshCommand", "core.pager"):
        git("-C", WORK, "config", k, plant)
    for h in ("post-checkout", "reference-transaction", "post-index-change"):
        os.symlink(plant, f"{WORK}/.git/hooks/{h}")
    git("-C", WORK, "status")
    out["git on the host ran it"] = os.path.exists(mark)
    if os.path.exists(mark):
        os.unlink(mark)
    own = STATE + "/own.git"
    git("init", "-q", "--bare", own)
    out["take"] = agent("take", "--work", WORK, "--into", own, "--as", "t1")
    out["take ran it"] = os.path.exists(mark)
    out["got"] = git("-C", own, "rev-parse", "refs/agent/t1")
    os.mkdir(TASKS + "/empty")
    out["no repository"] = agent("take", "--work", TASKS + "/empty", "--into", own, "--as", "t2")
    out["into the task"] = agent("take", "--work", WORK, "--into", WORK, "--as", "t3")


def main():
    check_place()
    if WHAT == "bare":  # what Tony named, with no launcher: one removal a run
        before = tree()
        subprocess.run(REMOVALS[sys.argv[5]], capture_output=True, timeout=60)
        print(json.dumps({"before": len(before), "after": len(tree())}))
        return
    out = {}
    before = tree()

    def note(name, rc, said):
        out[name] = {"started": os.path.exists(STARTED), "rc": rc, "out": said[-300:], "unchanged": tree() == before}
        if os.path.exists(STARTED):
            os.unlink(STARTED)

    if WHAT == "launcher":
        for name, command in REMOVALS.items():
            script = 'touch "$HOME/x" started && "$@"; echo "rc $?"'
            note(name, *agent("--work", WORK, "--", "sh", "-c", script, "sh", *command))
    elif WHAT == "sight":
        rc, said = agent("--work", WORK, "--", "python3", "-c", SIGHT)
        out = json.loads(said) if rc == 0 else said
    elif WHAT == "network":
        a, b = socket.create_server(("127.0.0.1", 18077)), socket.socket(socket.AF_UNIX)
        b.bind("\0derm-guard-test")
        b.listen()
        out["host"] = json.loads(subprocess.run(["python3", "-c", PROBE], capture_output=True, text=True).stdout)
        out["layer"] = json.loads(agent("--work", WORK, "--", "python3", "-c", PROBE)[1])
        a.close()
        b.close()
    elif WHAT == "results":
        results(out)
    elif WHAT == "proxy":
        proxy(out, note)
    elif WHAT == "person":
        note("a person's login user", *agent("--work", WORK, "--", "touch", "started"))
        note("--as-person", *agent("--work", WORK, "--as-person", "--", "touch", "started"))
    elif WHAT == "spoiled":
        for name, pre in SPOILED.items():
            argv = ["python3", "-I", "-c", f"{SPOIL}\n{pre}\nsys.exit(agent.main(sys.argv[1:]))", "--work", WORK]
            argv += ["--", "touch", "started"]
            p = subprocess.run(argv, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            note(name, p.returncode, p.stderr)
        os.symlink("one", TASKS + "/link")
        for d in ("/one/sub", "/linked", "/socket"):
            os.mkdir(TASKS + d)
        os.link(STATE + "/.ssh/key", TASKS + "/linked/key")
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(TASKS + "/socket/s")
        for folder in FOLDERS:
            note("--work " + folder, *agent("--work", folder, "--", "touch", "started"))
        for name in ("claude", "/usr/local/bin/codex"):
            note(name, *agent("--work", WORK, "--", name, "-p", "x"))
    print(json.dumps(out))


main()
