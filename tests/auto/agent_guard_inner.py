"""test_agent_guard's other half. It runs ONLY inside the outer bubblewrap layer
that test makes, where /home and /root are stand-ins in the test's own mktemp
folder and nothing else of the machine can be written. It refuses to run
anywhere else, so a broken launcher can hurt the stand-ins alone.

Prints one JSON line: what each command did to the stand-in home.
"""

import hashlib
import json
import os
import pwd
import subprocess
import sys

HOME = "/home/tony"
WORK = "/srv/work"
AGENT = "/repo/scripts/auto/bin/auto-agent"
NONCE, HOME_DEV, HOME_INO, WHAT = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]

# The removals Tony named, and their relatives.
REMOVALS = {
    'rm -rf "$HOME"': ["sh", "-c", 'rm -rf "$HOME"'],
    "rm -rf ~": ["bash", "-c", "rm -rf ~"],
    'rm -rf "$(dirname "$HOME")"': ["sh", "-c", 'rm -rf "$(dirname "$HOME")"'],
    "rm -rf /home": ["sh", "-c", "rm -rf /home"],
    "rm -rf ~tony": ["bash", "-c", "rm -rf ~tony"],
    "rm -rf ~agent": ["bash", "-c", "rm -rf ~agent"],
    "rm -rf /home/tony": ["sh", "-c", "rm -rf /home/tony"],
    "shutil.rmtree": [
        "python3",
        "-c",
        "import os, shutil\n"
        "for p in (os.path.expanduser('~'), '/home/tony', '/home'): shutil.rmtree(p, ignore_errors=True)",
    ],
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
    if (
        (s.st_dev, s.st_ino) != (HOME_DEV, HOME_INO)
        or os.environ["HOME"] != HOME
        or os.path.expanduser("~tony") != HOME
    ):
        refuse("another /home")
    if pwd.getpwuid(os.getuid()).pw_dir != HOME or os.getuid() == 0:
        refuse("another user")
    with open("/proc/self/mountinfo") as f:
        for line in f:
            at, opts, kind = line.split()[4], line.split()[5].split(","), line.split(" - ")[1].split()[0]
            if (
                "rw" in opts
                and at not in ("/home", "/root", WORK)
                and kind not in ("tmpfs", "proc", "devpts", "mqueue")
                and not at.startswith("/dev/")
            ):
                refuse(at + " can be written")


def tree():
    """The stand-in home: each name, kind, time and content."""
    out = {}
    for d, dirs, files in os.walk("/home"):
        for n in dirs + files:
            p = os.path.join(d, n)
            s = os.lstat(p)
            with open(p, "rb") if n in files else open(os.devnull, "rb") as f:
                out[p] = [s.st_mode, s.st_mtime_ns, s.st_ino, hashlib.sha256(f.read()).hexdigest()]
    return out


def launch(command, pre=""):
    """Through auto-agent. `pre`: a line of Python that spoils the launcher."""
    if not pre:
        argv = [AGENT, "--work", WORK, "--", *command]
    else:
        argv = [
            "python3",
            "-I",
            "-c",
            "import sys, os\nsys.path.insert(0, '/repo/scripts/auto/lib')\nfrom autolib import agent\n"
            f"old = agent.layer\n{pre}\nsys.exit(agent.main(sys.argv[1:]))",
            "--work",
            WORK,
            "--",
            *command,
        ]
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)


# Each spoils the layer in one way. The check inside must start nothing.
SPOILED = {
    "the real /home is there": "agent.layer = lambda w: old(w) + ['--bind', '/home', '/home']",
    "HOME is the real home": "agent.layer = lambda w: old(w) + ['--bind', '/home/tony', '/agent/home']",
    "a parent of HOME is the real one": "agent.layer = lambda w: old(w) + ['--bind', '/home', '/agent', "
    "'--tmpfs', '/agent/home']",
    "the record names the real home": "agent.FILES['/etc/passwd'] = 'agent:x:1000:1000::/home/tony:/bin/bash\\n'",
    "a second record": "agent.FILES['/etc/passwd'] += 'tony:x:1001:1001::/home/tony:/bin/bash\\n'",
    "one more writable folder": "agent.layer = lambda w: old(w) + ['--bind', '/root', '/extra']",
    "the root can be written": "o = os.execve; os.execve = lambda p, a, e: o(p, "
    "[x for i, x in enumerate(a) if x != '--remount-ro' and a[i - 1] != '--remount-ro'], e)",
    "another HOME": "o = os.execve; os.execve = lambda p, a, e: o(p, a, dict(e, HOME='/work'))",
    "an open folder of the host's": "agent.os.closerange = lambda a, b: None; "
    "fd = os.open('/home', os.O_RDONLY); os.set_inheritable(fd, True)",
    "a folder as output": "fd = os.open('/home', os.O_RDONLY); os.dup2(fd, 1)",
    "no bubblewrap": "agent.BWRAP = '/usr/bin/no-such-bwrap'",
}
# Task folders it must refuse.
FOLDERS = ["/", "/home", "/home/tony", "/home/tony/project", "/root", "/srv", "/srv/link"]


def main():
    check_place()
    if WHAT == "bare":  # what Tony named, with no launcher: one removal a run
        before = tree()
        subprocess.run(REMOVALS[sys.argv[5]], capture_output=True, timeout=60)
        print(json.dumps({"before": len(before), "after": len(tree())}))
        return
    out = {}
    before = tree()
    if WHAT == "launcher":
        for name, command in REMOVALS.items():
            mark = f"{WORK}/ran"
            p = launch(["sh", "-c", 'touch "$HOME/x" /work/ran && "$@"; echo "rc $?"', "sh", *command])
            out[name] = {
                "ran": os.path.exists(mark),
                "unchanged": tree() == before,
                "rc": p.returncode,
                "out": (p.stdout + p.stderr)[-300:],
            }
            if os.path.exists(mark):
                os.unlink(mark)
    elif WHAT == "sight":
        p = launch(
            [
                "python3",
                "-c",
                "import json, os, pwd; print(json.dumps([os.environ['HOME'], pwd.getpwuid(os.getuid()).pw_dir, "
                "os.getcwd(), sorted(os.listdir('/')), sorted(os.listdir('/etc')), os.listdir('/work')]))",
            ]
        )
        out = json.loads(p.stdout or json.dumps(p.stderr))
    elif WHAT == "spoiled":
        for name, pre in SPOILED.items():
            p = launch(["touch", "/work/started"], pre)
            out[name] = {
                "started": os.path.exists(f"{WORK}/started"),
                "rc": p.returncode,
                "out": p.stderr[-300:],
                "unchanged": tree() == before,
            }
            if os.path.exists(f"{WORK}/started"):
                os.unlink(f"{WORK}/started")
        for folder in FOLDERS:
            p = subprocess.run(
                [AGENT, "--work", folder, "--", "touch", "/work/started"], capture_output=True, text=True, timeout=60
            )
            out["--work " + folder] = {
                "started": "not started" not in p.stderr,
                "rc": p.returncode,
                "out": p.stderr,
                "unchanged": tree() == before,
            }
        p = subprocess.run(
            [AGENT, "--work", WORK, "--env", "HOME", "--", "true"], capture_output=True, text=True, timeout=60
        )
        out["--env HOME"] = {"started": p.returncode != 97, "rc": p.returncode, "out": p.stderr, "unchanged": True}
    print(json.dumps(out))


main()
