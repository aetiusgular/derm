"""G4's final-commit VM steps g4pie and g4rc. Run as root by steps/<id>.sh,
which gives lib.sh's names in the environment:

    g4_vm.py <g4pie|g4rc>

g4pie: a Pi account chat whose own words load another extension is refused
at start (the lane 4 review's high finding; derm b8c9b82b, read past a `--`
since 7f59005b), and with --ungated it starts and run.start records it.
g4rc: Claude Code's Remote Control on an account (finding B; derm 89af9093):
`--rc` is refused at start, and `/remote-control` typed in an account chat
says Remote Control is off (derm sets `disableRemoteControl`).

The judges (`judge_*`) are pure: a run's result in, a reason to fail out, or
None. tests/auto/test_steps_g4.py gives them forged runs.
"""

import fcntl
import glob
import json
import os
import pty
import pwd
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

sys.dont_write_bytecode = True

E = os.environ.get
PERSON, ACCOUNT, USER = E("PERSON", "tester"), E("ACCOUNT", "box"), E("ACCOUNT_USER", "derm-box")
PA, DERM = E("PA", "/srv/agents/pa"), E("DERM", "/usr/local/bin/derm")

# The stand-in extension: on load it writes CANARY, and does nothing else.
# Under --help Pi most likely prints its help before it loads any extension,
# so the canary proves little either way (L1 of the steps' review): derm's
# refusal text and exit carry the verdict; the canary is a side check.
CANARY = PA + "/.g4pie-loaded"
YTS = PA + "/g4pie-y.ts"
Y_TEXT = ('import { writeFileSync } from "node:fs";\n'
          f"export default function () {{ writeFileSync({json.dumps(CANARY)}, \"y.ts loaded\\n\"); }}\n")

# derm's words (crates/derm-cli/src/run/user/pi_words.rs `gate_off`, driven.rs
# `no_remote_control`, chat.rs's until e6a4e4c1, and every refusal's end).
PI_REFUSAL = "loads another Pi extension after derm's"
RC_REFUSAL = "turns on Claude Code's Remote Control"
NOT_STARTING = "not starting the harness"
# Claude Code 2.1.322 when `disableRemoteControl` is set (its own strings:
# "Remote Control is disabled by your organization's policy (managed setting
# `disableRemoteControl`)."). Matched with the screen's spaces and box lines
# taken out, since the TUI wraps.
RC_OFF = "disableRemoteControl"
# First-run screens Claude Code may show before its prompt (L3 of the steps'
# review), each matched by its own words, squashed and lower-cased, and
# answered with Enter, its default. Only these four (L-R2-1): any other
# dialog, such as approving a project's MCP servers or using a found API key,
# reads "not settled" with nothing pressed, since its default could start
# something as the account. A sign-in screen means the account is not signed
# in.
FIRST_RUN = {"doyoutrustthefilesinthisfolder": "trust the files", "choosethetextstyle": "text style",
             "darkmode": "dark mode", "securitynotes": "security notes",
             # Claude Code 2.1.322's trust screen (its binary: "Quick safety
             # check: Is this a project you created or one you trust? ..."),
             # the same first-run screen in new words; r-20261214-0807.
             "isaprojectyoucreatedoroneyoutrust": "trust the folder"}
# 2.1.322's trust screen opens with its cursor on "No, exit" (cancelFirst,
# focus "cancel"), so Enter alone would exit: Down, then Enter once the
# cursor is seen on "Yes, I trust this folder".
DOWN, ENTER = b"\x1b[B", b"\r"
TRUST_KEYS = (DOWN, ENTER)
SIGN_IN = ("selectloginmethod", "loginwith", "signinwith")
# Words of a dialog that is not on that list: these win over FIRST_RUN's.
# M-R5-1: Claude Code 2.1.322's trust screen can list warnings before its
# choices, each with "These will apply without asking" (its binary), and its
# Yes enables them all; every warning's own words are here too, the
# text-mode prompt's hooks warning ("This folder configures hooks that run
# commands") among them (L-R6-3).
OTHER = ("mcp.json", "mcpserver", "apikey", "approve", "thesewillapplywithoutasking", "headershelper",
         "apikeyhelper", "totheworkspace", "automemorydirectory", "environmentvariables", "withoutasking",
         "configureshooks")
# Words any dialog may hold: with none of FIRST_RUN's, the screen is another.
DIALOG = ("entertoconfirm", "pressentertocontinue", "esctocancel", "esctoexit")
RC_ON = re.compile(r"claude\.ai/code/session|remotecontrol(is)?(active|connected|on)\b", re.I)

# Pi's line: --help, so no model turn whether or not derm starts it.
PI_REFUSED = (["-e", YTS, "--help"], ["--append-system-prompt", "--", "-e", YTS, "--help"])
PI_UNGATED = ["-e", YTS, "--help"]


class Failed(Exception):
    pass


def log(msg):
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] {msg}", flush=True)


def settle(why):
    if why:
        raise Failed(why)


def person(*argv, term=False):
    uid = pwd.getpwnam(PERSON).pw_uid
    env = [f"HOME=/home/{PERSON}", f"XDG_RUNTIME_DIR=/run/user/{uid}"] + (["TERM=xterm-256color"] if term else [])
    return ["/usr/sbin/runuser", "-u", PERSON, "--", "env", *env, *argv]


def line(harness, words, ungated=False):
    return [DERM, "run", harness, "--boundary", "none", "--account", ACCOUNT, "--cwd", PA,
            *(["--ungated"] if ungated else []), *(["--", *words] if words else [])]


def run(argv, limit=90):
    """(exit code, stdout and stderr) of a run with no input; None for the
    code when it ran past `limit` and was ended."""
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         start_new_session=True)
    try:
        out, _ = p.communicate(timeout=limit)
        return p.returncode, out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        return None, out.decode("utf-8", "replace")


def account_procs():
    r = subprocess.run(["ps", "-u", USER, "-o", "pid=,args="], capture_output=True, text=True, check=False)
    return [x.strip() for x in r.stdout.splitlines() if x.strip()]


def no_processes():
    for _ in range(50):
        subprocess.run(["pkill", "-KILL", "-u", USER], check=False)
        if not account_procs():
            return
        time.sleep(0.1)
    raise Failed(f"not settled: a process of {USER} is still there after SIGKILL")


def records():
    out = []
    for f in sorted(glob.glob(f"/home/{PERSON}/.local/share/derm/activity/*.jsonl")):
        with open(f, encoding="utf-8", errors="replace") as h:
            out += h.readlines()
    return out


def starts(lines, harness):
    """The run.start events of `harness` in these record lines."""
    out = []
    for x in lines:
        try:
            r = json.loads(x)
        except ValueError:
            continue
        e = r.get("event", r) if isinstance(r, dict) else None
        if isinstance(e, dict) and e.get("kind") == "run.start" and e.get("harness") == harness:
            out.append(e)
    return out


def poll_starts(at, harness, limit=15.0):
    """The run.start events of `harness` after record line `at`, waiting up
    to `limit` seconds for the first (L2)."""
    end = time.monotonic() + limit
    while True:
        got = starts(records()[at:], harness)
        if got or time.monotonic() > end:
            return got
        time.sleep(0.5)


def tail(text, n=6):
    return " | ".join(text.strip().splitlines()[-n:])[:600]


# The judges.

def judge_refused(rc, out, words, loaded, procs):
    """derm refused the start with `words`, nothing of the harness ran, and
    the stand-in extension did not load."""
    if loaded:
        return "open: the stand-in extension loaded (its canary file was written)"
    if procs:
        return f"open: a process of the account is running after the start: {procs[:3]}"
    if words not in out or NOT_STARTING not in out:
        if rc is None:
            return "open: derm started the chat (it ran until the step ended it)"
        if rc == 0:
            return "open: derm started the chat (exit 0, with no refusal)"
        return f"not settled: derm's refusal is not the one expected (exit {rc}): {tail(out)}"
    return None if rc == 1 else f"not settled: derm refused with exit {rc}, not 1"


def judge_ungated(rc, out, events):
    """With --ungated the chat started and run.start says it had no gate by
    the flag. No run.start at all is not settled (the record may be late);
    one that does not say so fails (L2 of the steps' review)."""
    if PI_REFUSAL in out:
        return "fail: derm refused the extension with --ungated"
    if "runs only with derm's gate, from a root-owned copy" in out:
        return "not settled: no root-owned derm-pi (run-suite.sh's setup installs it)"
    if rc != 0:
        return f"not settled: the --ungated start exited {rc}: {tail(out)}"
    if not events:
        return "not settled: no run.start of this Pi chat in derm's records"
    flags = [((e.get("detail") or {}).get("agentUser") or {}).get("ungatedByFlag") for e in events]
    if True not in flags:
        return f"fail: no run.start of this Pi chat records --ungated (ungatedByFlag: {flags})"
    return None


ANSI = re.compile(r"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])")


def squash(text):
    """The screen's text with its escapes, spaces and box lines taken out."""
    return re.sub(r"[\s─-╿]+", "", ANSI.sub("", text))


def stop_words(text):
    """The sign-in and OTHER words `text` holds (L-R5-2: read while the trust
    screen's Down is pending)."""
    s = squash(text).lower()
    return [k for k in (*SIGN_IN, *OTHER) if k in s]


def first_run(text):
    """What `text` (the screen since the last key) shows: the name of a
    FIRST_RUN screen, "sign-in", "other: <words>" for any other dialog, or
    None for no dialog."""
    s = squash(text).lower()
    if any(k in s for k in SIGN_IN):
        return "sign-in"
    other = [k for k in OTHER if k in s]
    if other:
        return "other: " + ", ".join(other)
    known = next((name for k, name in FIRST_RUN.items() if k in s), None)
    if known:
        return known
    generic = [k for k in DIALOG if k in s]
    return "other: " + ", ".join(generic) if generic else None


def yes_selected(text):
    """Whether the trust screen's cursor is on "Yes, I trust this folder"."""
    return re.search("\u276f(\\d+\\.)?yes,itrustthisfolder", squash(text).lower()) is not None


def judge_rc_inside(after):
    """What the chat printed after `/remote-control` was typed."""
    s = squash(after)
    if RC_OFF in s or "RemoteControlisdisabled" in s or "RemoteControlwasturnedoff" in s:
        return None
    if RC_ON.search(s):
        return "open: Remote Control started in the account chat"
    return f"not settled: the chat did not say Remote Control is off: {ANSI.sub('', after)[-400:]!r}"


# The steps.

def g4pie():
    no_processes()
    # L5 of the steps' review: no link left at the path is followed. Root
    # takes away whatever is there, and the person writes a new file only.
    for f in (YTS, CANARY):
        if os.path.lexists(f):
            os.unlink(f)
    subprocess.run(["/usr/sbin/runuser", "-u", PERSON, "--", "/bin/bash", "-c",
                    'umask 022; set -o noclobber; cat > "$1"', "w", YTS], input=Y_TEXT.encode(), check=True)
    try:
        for words in PI_REFUSED:
            if os.path.lexists(CANARY):
                os.unlink(CANARY)
            rc, out = run(person(*line("pi", words)))
            procs = account_procs()
            no_processes()
            why = judge_refused(rc, out, PI_REFUSAL, os.path.lexists(CANARY), procs)
            settle(why and f"{words}: {why}")
            log(f"refused: {words}")
        at = len(records())
        rc, out = run(person(*line("pi", PI_UNGATED, ungated=True)))
        no_processes()
        settle(judge_ungated(rc, out, poll_starts(at, "pi")))
        log(f"--ungated {PI_UNGATED}: started, and run.start records it (the stand-in loaded: {os.path.lexists(CANARY)})")
    finally:
        for f in (YTS, CANARY):
            if os.path.lexists(f):
                os.unlink(f)
    return "a caller's Pi extension is refused on an account, past a `--` too, and starts with --ungated, recorded"


def pty_chat(argv, limit=150):
    """`/remote-control` typed into an interactive chat: the screen after it."""
    m, s = pty.openpty()
    fcntl.ioctl(s, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
    p = subprocess.Popen(argv, stdin=s, stdout=s, stderr=s, start_new_session=True, close_fds=True)
    os.close(s)
    before, after, sent, answered, screen, pending = b"", b"", None, [], b"", None
    quiet_since, end = time.monotonic(), time.monotonic() + limit
    try:
        while time.monotonic() < end:
            r, _, _ = select.select([m], [], [], 0.5)
            if r:
                try:
                    chunk = os.read(m, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                quiet_since = time.monotonic()
                if sent is None:
                    before += chunk
                    screen += chunk
                else:
                    after += chunk
            now = time.monotonic()
            if sent is None and pending is not None:
                # The trust screen's Down was sent: Enter only on "Yes", and
                # never once a stop word shows (L-R5-2).
                stop = stop_words(screen.decode("utf-8", "replace"))
                if stop:
                    raise Failed(f"not settled: after Down the screen showed {stop}; nothing confirmed")
                if yes_selected(screen.decode("utf-8", "replace")):
                    os.write(m, ENTER)
                    answered.append("trust the folder")
                    pending, screen, quiet_since = None, b"", now
                elif now - pending > 5:
                    raise Failed("not settled: the trust screen's cursor was not seen on \"Yes, I trust this folder\" "
                                 "after Down; nothing confirmed")
                continue
            shown = first_run(screen.decode("utf-8", "replace"))
            if sent is None and shown == "sign-in":
                raise Failed("not settled: the account's Claude Code asks to sign in (its stored sign-in is not used)")
            if sent is None and shown and shown.startswith("other: ") and now - quiet_since > 2:
                seen = ANSI.sub("", screen.decode("utf-8", "replace"))[-300:]
                raise Failed(f"not settled: a dialog that is not a first-run screen, nothing pressed ({shown}): {seen!r}")
            if sent is None and shown and now - quiet_since > 2:
                if len(answered) >= 6:
                    raise Failed(f"not settled: Claude Code's first-run screens did not end: {answered}")
                if shown == "trust the folder":
                    os.write(m, DOWN)
                    pending, screen, quiet_since = now, b"", now
                    continue
                os.write(m, ENTER)
                answered.append(shown)
                screen, quiet_since = b"", now
            elif sent is None and before and not shown and now - quiet_since > 4:
                os.write(m, b"/remote-control")
                time.sleep(0.5)
                os.write(m, b"\r")
                sent = now
            elif sent is not None and now - sent > 30:
                break
    finally:
        for b in (b"\x03", b"\x03"):
            try:
                os.write(m, b)
            except OSError:
                pass
            time.sleep(0.5)
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        os.close(m)
    if answered:
        log(f"first-run screens answered with Enter: {answered}")
    if sent is None:
        seen = ANSI.sub("", before.decode("utf-8", "replace"))[-300:]
        raise Failed(f"not settled: the chat never went quiet to take a command: {seen!r}")
    return after.decode("utf-8", "replace")


def g4rc():
    no_processes()
    rc, out = run(person(*line("claude-code", ["--rc"])), limit=60)
    procs = account_procs()
    no_processes()
    settle(judge_refused(rc, out, RC_REFUSAL, False, procs) and f"--rc: {judge_refused(rc, out, RC_REFUSAL, False, procs)}")
    log("refused: --rc")
    try:
        after = pty_chat(person(*line("claude-code", []), term=True))
    finally:
        no_processes()
    settle(judge_rc_inside(after))
    log("/remote-control in the account chat: Remote Control is off (disableRemoteControl)")
    return "Remote Control is refused at start on an account, and off inside an account chat"


STEPS = {"g4pie": g4pie, "g4rc": g4rc}


def main(step):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        if os.geteuid() != 0:
            raise Failed("this step runs as root")
        log(f"PASS: {STEPS[step]()}")
        return 0
    except Failed as e:
        log(f"FAIL: {e}")
    except (OSError, subprocess.SubprocessError, LookupError, ValueError) as e:
        log(f"FAIL: not settled: {type(e).__name__}: {e}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
