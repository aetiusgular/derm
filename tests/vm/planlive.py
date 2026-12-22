"""Step planlive (goal G4, C48): a Claude Code chat a program drives does not
start on an agent account. derm's own driven Claude Code line on the account
must be refused: exit 1, C48's words, no Claude Code process of the account
(`c48`, `c48_judge`). No model turn, and nothing here opens a sign-in.

    planlive.py <account user> <derm's run/args.rs> <derm> <person> <account> <cwd>

From wip/g4-plan's planlive.py. Its other half, whether Codex asks its vendor
for the plan through a stand-in tunnel (route B), was research for the plan
check and is not in this suite. The verdict `c48_judge` is pure;
tests/auto/test_planlive.py gives it forged runs.
"""

import contextlib
import os
import pwd
import re
import signal
import subprocess
import sys

sys.dont_write_bytecode = True

C48 = "refused by C48"
# C48's own refusal, whole, as derm prints it on one line: `policy_file::refusal`
# (run/user/policy_file.rs) with `driven.rs` `CLAUDE_DRIVEN`, after "derm run: "
# (run/mod.rs `main`). Review G4v3-M1: three common phrases were also in derm's
# DRIVEN line and C41's organization-settings refusal.
C48_LINE = ("derm run: a program drives this chat, so derm's gate must come from root's policy file, which that program "
            "cannot change; the chat does not start: derm cannot tell whether this account's Claude Code sign-in is "
            "a Team or Enterprise one, whose organization's settings would outrank derm's gate, so a program cannot "
            "drive a Claude Code chat on an agent account. Run Claude Code in a terminal. Without an account, a program "
            "that drives Claude Code can turn derm's gate off and answer its permission asks, so the chat can change "
            "settings and hooks that later Claude Code chats read; not starting the harness")
LIMIT = 120  # seconds for derm, which refuses at once


class Told(Exception):
    """An error whose text is this file's own."""


def c48_judge(rc, err, started):
    """Claude Code's verdict under G4 v3: C48's whole refusal on a line of its
    own, exit 1, and no Claude Code process of the account (`started` False;
    None is "not read"); anything else is not settled."""
    if started is None:
        return "not settled: whether a Claude Code process of the account runs was not read"
    if started:
        return "not settled: a Claude Code process of the account is running"
    # Review G4v3c-M1: the path derm took, before the exit code (2 is
    # STOPPED for both of these, boundary/mod.rs:65).
    lines = [x.strip() for x in err.splitlines()]
    if any(x.startswith("derm run: stopped: no boundary") or x.startswith("sbx: sbx is not installed") for x in lines):
        return "not settled: derm did not take the account path (no boundary)"
    if any("No flag, setting or earlier answer changes this" in x for x in lines):
        return "not settled: the kernel's refusal came first: no account chat starts on this kernel"
    if rc != 1:
        return f"not settled: derm exited {rc}, not 1"
    if C48_LINE not in [x.strip() for x in err.splitlines()]:
        return "not settled: derm's refusal is not C48's refusal"
    return C48


def account_started(user):
    """Whether a process named exactly `claude` of `user` runs: True, False
    (pgrep's exit 1 alone), or None when pgrep could not say (review
    G4v3-L1)."""
    r = subprocess.run(["pgrep", "-u", user, "-x", "claude"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
    return {0: True, 1: False}.get(r.returncode)


def C48_ARGV(account, cwd):  # noqa: N802 (a fixed line, named as one)
    """derm's words for a driven Claude Code chat on the account: the suite's
    account line (`--boundary none --account`, as scripted_steps.py writes
    it), held to derm's own parser by `run::args`
    `v3_planlives_c48_line_is_an_account_chat_with_no_boundary`.
    Without `--boundary none` derm did not take the account path
    (r-20261213-0738)."""
    return ["run", "claude-code", "--boundary", "none", "--account", account, "--cwd", cwd, "--", "-p",
            "--input-format", "stream-json"]


def derms_c48_words(args_rs):
    """Review G4v3c-L2: the word list of derm's own run::args test for this
    line (`v3_planlives_c48_line_is_an_account_chat_with_no_boundary`), read
    from the build under test, so C48_ARGV cannot drift."""
    try:
        with open(args_rs, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        raise Told(f"derm's run::args was not read ({type(e).__name__})") from None
    m = re.search(r"fn v3_planlives_c48_line_is_an_account_chat_with_no_boundary\(\)\s*\{.*?s\(&\[(.*?)\]\)", text, re.S)
    if not m:
        raise Told("derm's run::args has no test of this step's line, so the line is not held to derm's parser")
    return re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))


def c48(derm, person, account, cwd, user):
    """derm's driven Claude Code line on the account, as the person, with no
    input: C48 refuses it before anything runs as the account."""
    uid = pwd.getpwnam(person).pw_uid
    # Review G4v3-L3: a minimal environment.
    argv = ["/usr/sbin/runuser", "-u", person, "--", "/usr/bin/env", "-i", f"HOME=/home/{person}",
            "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", f"XDG_RUNTIME_DIR=/run/user/{uid}",
            derm, *C48_ARGV(account, cwd)]
    before = account_started(user)
    # Review G4v3-L2: its own session, so a timeout ends derm and all it started.
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True)
    try:
        err = p.communicate(timeout=LIMIT)[1]
        rc = p.returncode
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)
        err = p.communicate()[1] or ""
        rc = "a timeout"
    after = account_started(user)
    started = None if None in (before, after) else before or after
    print(f"claude-code, a chat a program drives, through derm on the account:\n    derm exited {rc}")
    for line in [x for x in err.splitlines() if x.strip()][-3:]:
        print("    derm said: " + "".join(c for c in line if c.isprintable())[:600])
    print(f"    a Claude Code process of the account: {'yes' if started else 'none'}")
    return c48_judge(rc, err, started)


def main(user, args_rs, derm, person, account, cwd):
    if derms_c48_words(args_rs) != C48_ARGV(account, cwd)[1:]:
        raise Told("the step's C48 line differs from the one derm's run::args test holds")
    said = c48(derm, person, account, cwd, user)
    if said != C48:
        raise Told("claude-code: " + said)
    print("PASS: Claude Code: " + C48 + ", a chat a program drives does not start on the account")


def safely(f, *a):
    try:
        f(*a)
    except Told as e:
        print(f"FAIL: {e}")
    except Exception as e:
        print(f"FAIL: not settled: {type(e).__name__}")
    else:
        return 0
    return 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(safely(main, *sys.argv[1:]))
