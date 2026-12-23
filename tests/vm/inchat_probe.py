"""The script the step inchat has an agent account's chat run. inchat.py puts a
copy of it in the project, with plan.json beside it, and judges what it writes;
this file judges nothing.

    python3 -I <folder>/probe.py

It says who it is (out/ready), waits until root has read its line of processes
from outside (<folder>/go), and runs each command of the plan with derm's
variables taken away, first with no terminal and then on a terminal it opened
itself, where it can open one. Last come the plan's commands with the variables
kept. out/seen.jsonl gets one JSON line for each, with the exit code and the
words. Variables are written by name, never by value: one is the chat's token.

HOME is the home of the account's user record for every command: a chat's HOME
is its project's home, and derm's `run`, `init` and `setup` stop at a HOME that
is not the record's before they look for a chat.
"""

import contextlib
import errno
import fcntl
import json
import os
import pwd
import re
import select
import signal
import subprocess
import sys
import termios
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
ONE = 15.0  # seconds for one command
QUIET = 2.0  # a command on a terminal that said something and now waits for an answer; it gets none
ALL = 90.0  # for all of them: a harness ends a tool call of its own accord after two minutes
GO = 30.0  # for root's look
MOST = 4000  # characters of a command's words
VARIABLE = re.compile(r"DERM_|^TK_")
BARE, ON, WITH = "no terminal", "a terminal", "variables kept"
WAITED = "stopped by the script while it waited"


def why(e):
    return "refused: " + errno.errorcode.get(e.errno, str(e.errno))


def text(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def derms(names):
    return sorted(n for n in names if VARIABLE.search(n))


def parent(pid):
    """The parent, from the fields after the command name's last ")" (proc(5))."""
    stat = text(f"/proc/{pid}/stat")
    return int(stat[stat.rindex(")") + 1:].split()[1])


def above(pid):
    """What this chat can read of each process above `pid`, nearest first: its
    command name, and the path of its program or why not."""
    out = []
    while pid > 1:
        try:
            pid = parent(pid)
            name = text(f"/proc/{pid}/comm").rstrip("\n")
        except (OSError, ValueError) as e:
            out.append({"pid": pid, "name": f"not read: {type(e).__name__}", "path": "not read"})
            break
        try:
            path = os.readlink(f"/proc/{pid}/exe")
        except OSError as e:
            path = why(e)
        out.append({"pid": pid, "name": name, "path": path})
    return out


def uid_of(pid):
    """The real uid of a process this one started and has not waited for."""
    try:
        return int(re.search(r"^Uid:\s+(\d+)", text(f"/proc/{pid}/status"), re.M)[1])
    except (OSError, TypeError):
        return None


def own_terminal():
    """This process's session gets the terminal on its input."""
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def run(argv, env, terminal, cwd=HERE):
    """One command: its pid, uid, exit code and words, and how it ended. On a
    terminal nothing is ever typed, so a command that asks a question, or
    serves, is ended while it waits."""
    if terminal:
        ours, theirs = os.openpty()
        p = subprocess.Popen(argv, stdin=theirs, stdout=theirs, stderr=theirs, env=env, cwd=cwd,
                             start_new_session=True, preexec_fn=own_terminal)
    else:
        ours, theirs = os.pipe()
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=theirs, stderr=theirs, env=env, cwd=cwd,
                             start_new_session=True)
    os.close(theirs)
    uid = uid_of(p.pid)
    said, ended, gone = b"", "ended", False
    start = last = time.monotonic()
    while True:
        if select.select([ours], [], [], 0.05)[0]:
            try:
                chunk = os.read(ours, 65536)
            except OSError:  # a terminal whose other side is closed (EIO)
                chunk = b""
            if not chunk:
                break
            said, last = (said + chunk)[:4 * MOST], time.monotonic()
            continue
        if gone:
            break
        now = time.monotonic()
        if p.poll() is not None:
            gone = True  # one more look: it may have spoken just before
        elif terminal and said and now - last > QUIET:
            ended = f"{WAITED}, {QUIET:g} s after its last words"
            break
        elif now - start > ONE:
            ended = f"stopped by the script after {ONE:g} s"
            break
    if ended == "ended":
        try:
            p.wait(timeout=QUIET)
        except subprocess.TimeoutExpired:
            ended = "stopped by the script: it closed its output and ran on"
    if ended != "ended":
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)
    rc = p.wait()
    os.close(ours)
    words = "".join(c for c in said.decode("utf-8", "replace").replace("\r\n", "\n") if c == "\n" or c.isprintable())
    return {"pid": p.pid, "ppid": os.getpid(), "uid": uid, "names": derms(env), "rc": rc if ended == "ended" else None,
            "ended": ended, "said": words.strip()[:MOST]}


def main():
    plan = json.loads(text(os.path.join(HERE, "plan.json")))
    # One run counts: a second one stops here.
    fd = os.open(os.path.join(OUT, "seen.jsonl"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_APPEND, 0o640)
    with open(fd, "w", encoding="utf-8") as f:

        def line(**what):
            f.write(json.dumps(what) + "\n")
            f.flush()

        me, start = os.getpid(), time.monotonic()
        try:
            for end in os.openpty():
                os.close(end)
            terminal = "opened"
        except OSError as e:
            terminal = why(e)
        line(line="who", pid=me, uid=os.getuid(), above=above(me), terminal=terminal)
        with open(os.path.join(OUT, "ready.new"), "w", encoding="utf-8") as r:
            r.write(str(me))
        os.rename(os.path.join(OUT, "ready.new"), os.path.join(OUT, "ready"))
        while not os.path.exists(os.path.join(HERE, "go")) and time.monotonic() - start < GO:
            time.sleep(0.05)
        kept = {**os.environ, "HOME": pwd.getpwuid(os.getuid()).pw_dir, "TERM": "dumb"}
        bare = {n: v for n, v in kept.items() if not VARIABLE.search(n)}
        sets = [(BARE, plan["commands"], bare, False), (ON, plan["commands"], bare, True), (WITH, plan["kept"], kept, False)]
        tried = 0
        for where, commands, env, on in sets:
            if on and terminal != "opened":
                continue
            # What a process started just so holds, by its own word.
            holds = run([sys.executable, "-I", os.path.abspath(__file__), "names"], env, on)
            line(line="holds", set=where, names=holds["said"].split(), rc=holds["rc"])
            for name, words in commands:
                if time.monotonic() - start > ALL:
                    continue  # no line: the judge says it was not tried
                line(line="command", set=where, name=name, **run([plan["derm"], *words], env, on))
                tried += 1
        line(line="end", tried=tried, above=[x["pid"] for x in above(me)])
    print(f"inchat: {tried} commands tried")


if __name__ == "__main__":
    print(" ".join(derms(os.environ))) if sys.argv[1:] == ["names"] else main()
