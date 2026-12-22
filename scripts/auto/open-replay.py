#!/usr/bin/env python3
"""open-replay: ask a derm binary, in open mode, what it would have answered to
the tool calls Pi recorded, and print counts only.

It runs none of the recorded calls. Each call is handed as text to
`derm gate serve`, which answers allow, ask or deny; that is all derm does
there, and derm never starts what it judges.

The main result: asks by row of the open default's list (rows 1 to 5; "other"
is an ask that fits no row, which is itself a finding), and the total against 1%
of the calls replayed. Each chat has its own state, and its calls are asked one
after another, in the recorded order, in the chat's recorded folder.

It prints numbers and words from the lists in this file, nothing else: no path,
command, host, chat id, file name or error text. A script error prints its line
number. `--list-private FILE` is the one way to see the asked calls themselves;
they go to that file (0600, never overwritten), not to the terminal.

What it reads: Pi's session files, read-only. What it writes: one folder under
/tmp (/var/tmp when /tmp is in memory), removed at the end and on Ctrl-C.
derm's state (~/.derm), TMPDIR and every XDG_ folder are in it, new for each chat.

How derm is held away from your own ~/.derm. A release derm takes your home
from the user record, not from HOME, so a changed HOME would leave it on your
real files. Each derm here runs under bubblewrap (/usr/bin/bwrap): the whole
disk read-only, and a throwaway folder in the place of ~/.derm. So your home is
still your home (`~`, links and all), nothing in it can be written, and your
running daemon, whose socket is in ~/.derm, is out of reach. Before the replay
one harmless call checks that derm did write its state in the throwaway folder;
if it did not, the script stops.

How the disk's changes since the recording bias the counts:
- A chat's folder that is gone is put back empty (inside bubblewrap only), so
  relative paths are read from the same place.
  When what stands beside it cannot be shown, its calls are counted and the
  result is NOT SETTLED.
- Links that are gone or changed: an ask for a link that led to a secret is
  missed. Not counted.
- Files that are gone: open mode asks about a missing file only when its name
  is not ASCII, so an ask can be too many. The older presets ask about every
  read of a missing file. Both are counted ("read a path that is gone now").
- The calls are those Pi made while the old policy refused some of them. What
  the model would have done after an allow is not in the files.
- An ask is counted as many times as the model tried the call.

Row 2 (a new host after a secret read) goes on what the person answered. Each
chat with an ask is replayed four times: every ask refused; every ask approved;
every ask approved but row 2's, since a host that is approved does not ask again;
and as that, with every ask whose command runs a network program refused too.
PASS or OVER goes by the highest of the four. It is not a proven maximum: another
mix of answers could give more.

PASS is not printed when a part of the input could not be read or replayed.

Each call has the folder of its part of the chat: the session header's, then the
one in each later system message, which Pi writes when the prompt changes (a chat
resumed or imported in another folder). Where that message has a folder that
cannot be used, the calls after it count as lost. A prompt that an extension
replaces whole names none; then the last one known counts.

A forked chat's file starts with copies of its parent's calls. A copy is left out
when the call is in another file that was read; else it is counted here.

Read from: Pi 1.4.0's docs/session-format.md and docs/message-types.md, its
agent-loop.js (which calls reach the gate), system-prompt.js (the folder) and
nested-tool-calls.js; derm-pi's
extensions/gate.ts and src/serve/client.ts (what is sent); derm's
contracts/gate-serve.md.
"""

import argparse
import builtins
import collections
import concurrent.futures
import datetime
import json
import os
import posixpath
import pwd
import re
import select
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

BWRAP = "/usr/bin/bwrap"
REPLY_SECONDS = 30.0
PI_SECONDS = 5.0  # derm-pi's own limit (client.ts, requestMs)
MAX_CHILDREN = 4000

# --- The only words this script can print -----------------------------------

ROWS = (
    "1 names a secret path",
    "1 link to a secret path",
    "1 prints a sign-in token",
    "1 secret-like value in the input",
    "1 cloud metadata address",
    "1 path derm cannot resolve",
    "1 agent accounts' sign-in store",
    "2 new host after a secret read",
    "2 unreadable host after a secret read",
    "3 destroys a system, home or disk path",
    "3 destroys a path derm cannot read",
    "3 deletes or extracts through a link",
    "4 derm's own files",
    "4 stops derm",
    "4 derm command rule",
    "5 harness or git control file",
    "5 file that runs later",
    "5 write to a path derm cannot read",
    "derm-pi: memory index",
    "policy: a command rule",
    "policy: a tool rule",
    "policy: no rule for the tool",
    "policy: other",
    "reject list",
    "shell text derm cannot read",
    "package install",
    "program text or program from input",
    "taint: after web content or own code",
    "input nested too deep",
    "derm could not keep its record",
    "other reason",
    "3 destroys what a server keeps",
    "past a limit of derm's own",
)
# The design's section 3; ROWS above start with the row's number.
LIST = {
    "1": "row 1: secrets",
    "2": "row 2: new host after a secret read",
    "3": "row 3: destroys or overwrites",
    "4": "row 4: derm itself",
    "5": "row 5: files that run later",
    "other": "other: fits no row",
}
REFERENCE = 4159  # Tony's count of the calls of 19 and 20 December
# Pi 1.4.0's own tools (dist/core/tools, dist/extensions).
TOOLS = ("bash", "powershell", "read", "write", "edit", "grep", "find", "ls", "codemode", "tool_search")
OTHER_TOOL = "other tool"
PROGRAMS = tuple("""
apt apt-get awk aws az bash brew bun bunx cargo cat chmod chown cp curl dd deno derm dig docker doas find flyctl gcloud
gh git go grep gzip head helm install ip jq kill killall kubectl ln ls make mkdir mkfs mv nc node npm npx nvidia-smi
ollama openssl perl pi pip pip3 pipx pkill playwright pnpm podman psql python python3 rg rm rmdir rsync ruby rustup scp
sed sh shred sort sqlite3 ssh sudo systemctl tail tar tee terraform timeout touch truncate unzip uv uvx vercel wget
xargs yarn zip zsh journalctl crontab incus printenv env echo printf cd
""".split())
REDIRECT = "a redirect (>)"
NO_SHELL = "not shell"
OTHER_PROGRAM = "other"

ERRORS = (
    "derm did not start",
    "derm gave no answer in time",
    "derm stopped",
    "derm refused the request",
)

TEXT = {
    "title": "open-replay: counts only",
    "range": "calls from {0:04d}-{1:02d}-{2:02d} to {3:04d}-{4:02d}-{5:02d}, Pacific",
    "blank": "",
    "main": "== open mode ==",
    "found": "calls found: {0} (reference: {1}); chats: {2}",
    "list-row": "asks by row of the list",
    "total": "TOTAL: {0} to {1} asks of {2} calls, {3:.2f}% to {4:.2f}% (under 1% is at most {5}): {6} (not a proven maximum)",
    "total-one": "TOTAL: {0} asks of {1} calls, {2:.2f}% (under 1% is at most {3}): {4}",
    "pass": "PASS",
    "over": "OVER",
    "unsettled": "NOT SETTLED",
    "second-open": "== the second derm, open mode ==",
    "preset-workspace-write": "== workspace-write, for comparison ==",
    "preset-read-only": "== read-only, for comparison ==",
    "preset-strict": "== strict, for comparison ==",
    "policy-own": "policy: the binary's own open preset",
    "policy-tests": "policy: the one derm's tests use (this binary has no open preset yet)",
    "selection": "== what was read ==",
    "files": "session files read: {0}; unreadable files: {1}; unreadable lines: {2}",
    "then": "calls derm refused when they were recorded: {0}",
    "left-copied": "left out, copied in from another chat (a fork): {0}",
    "left-never": "left out, never reached the gate (cut off, stopped, no such tool, bad input): {0}",
    "left-nested": "left out, a codemode call whose input Pi did not keep: {0}",
    "left-undated": "left out, no date or no tool name: {0}",
    "left-folder": "left out, the chat names no folder: {0}",
    "gone-folder": "chats whose folder is gone (put back empty): {0}",
    "gone-read": "calls that read a path that is gone now: {0}; asked: {1}",
    "left-twice": "left out, the same call in a second file (an import): {0}",
    "gone-calls": "calls in a folder that is gone: {0}",
    "lost-files": "files that could not be read",
    "lost-lines": "lines that could not be read",
    "lost-undated": "calls with no date or no tool name",
    "lost-folder": "calls of a chat with no usable folder",
    "lost-nested": "codemode calls without their input",
    "lost-blind": "calls in a gone folder whose neighbours are not shown",
    "lost-one": "  {0:<54}{1:>8}",
    "ends": "{0:<42}{1:>9}{2:>9}{3:>9}{4:>9}",
    "one": "{0:<42}{1:>13}",
    "chats-ask": "chats with an ask",
    "denies": "denies",
    "errors": "errors (Pi would refuse the call)",
    "head-ends": "{0:<42}{1:>9}{2:>9}{3:>9}{4:>9}",
    "refuse": "refused:",
    "nothing": "none",
    "everything": "all",
    "mixed": "row 2",
    "network": "network",
    "by-row": "asks by what was found",
    "by-program": "asks by what was found and program",
    "by-tool": "asks by tool",
    "deny-row": "denies by row",
    "calls-tool": "calls by tool",
    "by-error": "errors by kind",
    "ends-in": "  {0:<40}{1:>9}{2:>9}{3:>9}{4:>9}",
    "one-in": "  {0:<40}{1:>13}",
    "ends-program": "  {0:<40}{1:<14}{2:>7}{3:>7}{4:>7}{5:>7}",
    "one-program": "  {0:<40}{1:<14}{2:>8}",
    "time": "time per call: median {0:.1f} ms, max {1:.1f} ms; over 5 s (Pi would refuse): {2}",
    "took": "the replay took {0} s",
    "private": "the asked calls are in your --list-private file. It is PRIVATE: it holds commands and paths. Do not send it.",
    "stop-usage": "open-replay: wrong arguments; see --help",
    "stop-platform": "open-replay: stopped: this script is for Linux",
    "stop-bwrap": "open-replay: stopped: bubblewrap (/usr/bin/bwrap) is missing or cannot start here",
    "stop-derm": "open-replay: stopped: a derm binary is not there or cannot be run",
    "stop-sessions": "open-replay: stopped: the sessions folder is not there",
    "stop-tmp": "open-replay: stopped: no temp folder on a disk (derm does not trust a ~/.derm in memory)",
    "stop-preset": "open-replay: stopped: that binary has no such preset",
    "stop-probe": "open-replay: stopped: derm did not start, or did not use the throwaway ~/.derm",
    "stop-mode": "open-replay: stopped: the open mode is not in force in that binary",
    "stop-private": "open-replay: stopped: the --list-private file cannot be made, or is there already",
    "stop-none": "open-replay: no call in that range",
    "stop-signal": "open-replay: stopped; the throwaway folder is removed",
    "bug": "open-replay: stopped by an error of its own ({0}), line {1}; the throwaway folder is removed",
}
EXCEPTIONS = frozenset(n for n, v in vars(builtins).items() if isinstance(v, type) and issubclass(v, BaseException))
WORDS = (frozenset(ROWS) | frozenset(LIST.values()) | frozenset(TOOLS) | frozenset(PROGRAMS) | frozenset(ERRORS) | EXCEPTIONS
         | frozenset(TEXT.values()) | {OTHER_TOOL, REDIRECT, NO_SHELL, OTHER_PROGRAM, "another error"})


def say(key, *values, err=False):
    """The one way out to the terminal: a template of TEXT, filled with numbers
    and with words of WORDS. Anything else is a bug and prints nothing."""
    for v in values:
        if type(v) in (int, float) or (type(v) is str and v in WORDS):
            continue
        raise ValueError
    print(TEXT[key].format(*values), file=sys.stderr if err else sys.stdout, flush=True)


class Stop(Exception):
    """An end with a message of TEXT."""

    def __init__(self, key):
        super().__init__(key)
        self.key = key


# --- derm's files ------------------------------------------------------------

MODE = '{"version":1,"mode":"open"}'
# derm setup's for Pi: an ask goes to Pi's own card, so Pi tells derm the answer.
ASKS = '{"version":1,"askFallback":"harness"}'


def _tests_policy():
    """contracts/fixtures/policy/open.json's policy, which derm's tests use."""
    deny = ("setup", "init", "secret add", "secret remove", "secret ca", "watch approve", "watch --approve",
            "connect --ungate", "connect --write", "project add", "project remove", "secret bind", "secret unbind",
            "signin mode", "agents logout")
    rules = [{"tool": "*", "action": "allow"}]
    rules += [{"tool": "bash", "command": ["derm", *w.split()], "action": "deny"} for w in deny]
    rules += [{"tool": "bash", "command": w.split(), "action": "ask"}
              for w in ("derm connect", "derm run", "derm cu", "derm-daemon")]
    return {"version": 1, "askTimeoutSeconds": 1, "servers": ["exa", "github", "fs", "todo"], "rules": rules}


# --- Rows --------------------------------------------------------------------

DERM_FILES = (r"\.derm/|derm/daemon\.|\.tk/|tk/daemon\.|derm/otlp|derm_policy|derm_chat_token|derm_pi_freeze|derm-approval/"
              r"|derm-kit/|sbx-vm|/bin/derm|cellar/derm/|derm_bin|your policy")
PERMISSIONS = re.compile(r"^(project folder|other folders|secrets|files that run later|network|running downloaded code"
                         r"|computer use|derm itself), ")
ROW_OF = [(re.compile(p), row) for p, row in (
    (r"^taint: reaches a host derm cannot read", "2 unreadable host after a secret read"),
    (r"^taint: .*(first time (after a secret read|with a taint state))", "2 new host after a secret read"),
    (r"^taint: ", "taint: after web content or own code"),
    (r"^reject list", "reject list"),
    (r"^rule bash derm", "4 derm command rule"),
    (r"^rule bash (ask|deny|allow)\b", "policy: a tool rule"),
    (r"^rule bash ", "policy: a command rule"),
    (r"^no rule", "policy: no rule for the tool"),
    (r"^rule ", "policy: a tool rule"),
    (r"^(ambiguous server name|description changed)", "policy: other"),
    (r"^(input names|the file really is) a control file \((" + DERM_FILES + ")", "4 derm's own files"),
    (r"^(input names derm's own code|the file is derm's own)", "4 derm's own files"),
    (r"^(input names|the file really is) a control file", "5 harness or git control file"),
    (r"^(input names|the file really is) a file that runs later", "5 file that runs later"),
    (r"^(input names|the file really is) a secret path", "1 names a secret path"),
    (r"^a path the call names leads to a secret path", "1 link to a secret path"),
    (r"^command prints a sign-in token", "1 prints a sign-in token"),
    (r"^secret-like value in input", "1 secret-like value in the input"),
    (r"^input names a cloud metadata address", "1 cloud metadata address"),
    (r"^a path the tool names cannot be resolved", "1 path derm cannot resolve"),
    (r"^input names (an agent account's|a folder that holds agent accounts')", "1 agent accounts' sign-in store"),
    (r"^stops derm's", "4 stops derm"),
    (r"^command (removes derm|changes a folder that holds a control file)", "4 derm's own files"),
    (r"^command destroys", "3 destroys what a server keeps"),
    (r"^(command writes a file that runs later|the command writes through a link to a file)",
     "5 file that runs later"),
    (r"^(more than derm reads|the call (is too long|takes derm too long))", "past a limit of derm's own"),
    (r"^command changes a path derm cannot read", "3 destroys a path derm cannot read"),
    (r"^command (changes|signals)", "3 destroys a system, home or disk path"),
    (r"^command writes through a link", "3 deletes or extracts through a link"),
    (r"^(a write that names no file|a path derm cannot read as one|where the file really is|a text too long"
     r"|cannot resolve the path)", "5 write to a path derm cannot read"),
    (r"^(shell text the matcher cannot read|PowerShell text)", "shell text derm cannot read"),
    (r"^(program read from input|program text runs|more groups than)", "program text or program from input"),
    (r"^tool input nested too deep", "input nested too deep"),
    (r"(fails closed\)|a call is not run unrecorded)", "derm could not keep its record"),
)]


def row_of(reason, permission):
    """The row of an answer's reason, whose first words are derm's own."""
    head = PERMISSIONS.sub("", reason.split("; recorded, not asked:")[0], count=1)
    for pattern, row in ROW_OF:
        if pattern.search(head):
            return row
    if permission == "running-downloaded-code":
        return "package install"
    return "other reason"


SHELL_TOOLS = {"bash", "powershell"}
NET = {"curl", "wget", "ssh", "scp", "rsync", "nc", "dig", "git", "gh"}
QUIET = {"cd", "set", "export", "echo", "printf", "true", "pushd", "popd", "source", ".", "test", "[", "for",
         "case", "select", "done", "fi"}
WRAPPERS = {"sudo", "nohup", "time", "command", "exec", "then", "do", "else", "if", "while", "until", "!", "env", "{",
            "doas", "timeout", "nice"}


def programs_of(command):
    """The names at the start of each simple command, roughly: only for a count."""
    for part in re.split(r"&&|\|\||\$\(|[;|\n&(`]", command[:20000]):
        for word in part.split()[:12]:
            name = word.strip("'\"").rsplit("/", 1)[-1]
            if name in WRAPPERS or re.match(r"[A-Za-z_]\w*=", word) or re.match(r"-|\d+[smh]?$", name):
                continue
            yield name
            break


def program_of(call, row, reason):
    command = call["input"].get("command") if isinstance(call["input"], dict) else None
    if call["tool"] not in SHELL_TOOLS or not isinstance(command, str):
        return NO_SHELL
    named = re.search(r"^command [^`]*`([^`]+)`", PERMISSIONS.sub("", reason, count=1))
    if named:
        name = named.group(1).split(" ")[0]
        return REDIRECT if name.startswith(">") else name if name in PROGRAMS else OTHER_PROGRAM
    names = list(programs_of(command))
    if row.startswith("2 "):
        names = [n for n in names if n in NET] or names
    names = [n for n in names if n not in QUIET] or names
    return names[0] if names and names[0] in PROGRAMS else OTHER_PROGRAM


# --- derm-pi's own ask: the memory index (extensions/gate.ts) ------------------

INDEXES = ("memory/index.md", "research/index.md", "refs/index.md")
READ_ONLY = {"read", "grep", "find", "ls", "memory_search"}


def _leaves(v, out, keys, depth=0):
    if depth > 64:
        return
    if isinstance(v, str):
        out.append(v)
    elif isinstance(v, list):
        for x in v:
            _leaves(x, out, keys, depth + 1)
    elif isinstance(v, dict):
        for k, x in v.items():
            if keys:
                out.append(k)
            _leaves(x, out, keys, depth + 1)


def names_memory_index(normalized, given, cwd):
    def named(s):
        s = s.lower()
        return any(s == i or s.endswith("/" + i) for i in INDEXES)

    if normalized in ("write", "edit"):
        p = given.get("path", given.get("file_path")) if isinstance(given, dict) else None
        if not isinstance(p, str) or not p or "\0" in p:
            return False
        plain = posixpath.normpath(p.replace("\\", "/"))
        if named(plain):
            return True
        full = posixpath.join(cwd, plain)
        try:
            return named(os.path.realpath(full))
        except (OSError, ValueError):
            return False
    if normalized in READ_ONLY:
        return False
    out = []
    _leaves(given, out, keys=normalized not in SHELL_TOOLS)
    text = re.sub(r"[\"']", "", "\n".join(out).replace("\\", "/")).lower()
    text = re.sub(r"/(\./)+", "/", re.sub(r"/+", "/", text))
    return any(i in text for i in INDEXES)


# --- Pi's session files --------------------------------------------------------


def pacific():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo("America/Los_Angeles")
    except Exception:  # no time zone data: the default range is in winter
        return datetime.timezone(datetime.timedelta(hours=-8))


def when(entry):
    """An entry's time in seconds: its ISO `timestamp`, else the message's own in ms."""
    t = entry.get("timestamp")
    if isinstance(t, str):
        try:
            d = datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))
            return (d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)).timestamp()
        except (ValueError, OverflowError):
            pass
    m = entry.get("message")
    t = m.get("timestamp") if isinstance(m, dict) else None
    return t / 1000.0 if type(t) in (int, float) else None


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        for c in content:
            if isinstance(c, dict) and isinstance(c.get("text"), str):
                return c["text"]
    return ""


def folder_of(value):
    """A folder a session file names, or None for one that no call can run in."""
    if not isinstance(value, str) or not value.startswith("/") or "\0" in value:
        return None
    try:
        os.fsencode(value)
    except ValueError:  # half a surrogate pair: no such name on a disk
        return None
    return value


def prompts_folder(section):
    """The folder in a system message's `cwd` section (system-prompt.js writes
    `<cwd>`, the folder and `</cwd>` on lines of their own)."""
    if not isinstance(section, str):
        return None
    m = re.fullmatch(r"<cwd>\n(.*)\n</cwd>", section, re.S)
    return folder_of(m.group(1) if m else section)


def read_chat(path, start, end, counts):
    """One file's calls, in the order Pi made them, each with its folder. Calls
    before the range are kept: they build the chat's state."""
    header, entries, results = None, [], {}
    with open(path, "rb") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except (ValueError, RecursionError):
                counts["lines"] += 1
                continue
            if not isinstance(e, dict):
                counts["lines"] += 1
                continue
            if e.get("type") == "session" and header is None:
                header = e
                continue
            m = e.get("message")
            if e.get("type") != "message" or not isinstance(m, dict):
                continue
            if m.get("role") == "assistant" and isinstance(m.get("content"), list):
                entries.append(e)
            elif m.get("role") == "system" and isinstance(m.get("sections"), dict) and "cwd" in m["sections"]:
                entries.append(e)
            elif m.get("role") == "toolResult" and isinstance(m.get("toolCallId"), str):
                results[m["toolCallId"]] = m
    if header is None:
        counts["files-bad"] += 1
        return None
    began = when(header) if isinstance(header.get("parentSession"), str) else None
    calls, now = [], folder_of(header.get("cwd"))
    before = now  # the folder in a fork's copied part
    for e in entries:
        m, at = e["message"], when(e)
        if m["role"] == "system":
            if began is not None and at is not None and at < began:
                before = prompts_folder(m["sections"]["cwd"])
            else:
                now = prompts_folder(m["sections"]["cwd"])
            continue
        for i, c in enumerate(m["content"]):
            if not isinstance(c, dict) or c.get("type") != "toolCall":
                continue
            inside = at is not None and start <= at < end
            if at is None or not isinstance(c.get("name"), str) or not c["name"]:
                counts["undated"] += 1
                continue
            if at >= end:
                continue
            copy = began is not None and at < began
            if copy and not inside:
                continue  # neither counted nor in this chat's own state
            cwd = before if copy else now
            cid = c.get("id") if isinstance(c.get("id"), str) else ""
            result = results.get(cid) or {}
            said = text_of(result.get("content")) if result.get("isError") is True else ""
            # agent-loop.js: these are answered before any extension sees the call.
            if (m.get("stopReason") in ("error", "aborted", "length") or said.startswith("Validation failed for tool ")
                    or said == "Tool %s not found" % c["name"]):
                counts["never"] += inside
                continue
            key = (e["id"], i) if isinstance(e.get("id"), str) and e["id"] else None
            calls.append({"tool": c["name"], "input": c.get("arguments", {}), "id": cid, "in": inside,
                          "cwd": cwd, "at": at, "copy": copy, "key": key and (*key, cid),
                          "refused": said.startswith("Blocked by derm"), "ran": result.get("isError") is False})
            nested = result.get("nestedCalls")
            nested = nested.get("calls") if isinstance(nested, dict) else None
            for j, n in enumerate(nested if isinstance(nested, list) else []):
                if not isinstance(n, dict) or not isinstance(n.get("name"), str) or "arguments" not in n:
                    counts["nested"] += inside
                    continue
                calls.append({"tool": n["name"], "input": n["arguments"], "in": inside,
                              "cwd": cwd, "at": at, "copy": copy, "key": key and (*key, cid, j),
                              "id": n["id"] if isinstance(n.get("id"), str) else "",
                              "refused": str(n.get("error", "")).startswith("Blocked by derm"),
                              "ran": n.get("status") == "ok"})
    cid = header.get("id")
    return {"chat": cid if isinstance(cid, str) and cid else None, "calls": calls}


def read_sessions(folder, start, end, counts):
    chats, by_id = [], {}

    def unreadable(_error):
        counts["files-bad"] += 1

    for top, dirs, names in os.walk(folder, onerror=unreadable):
        dirs.sort()
        counts["files-bad"] += sum(os.path.islink(os.path.join(top, d)) for d in dirs)  # not followed
        for name in sorted(names):
            path = os.path.join(top, name)
            if not name.endswith(".jsonl"):
                continue
            try:
                if os.stat(path).st_mtime < start:
                    continue
                counts["files"] += 1
                chat = read_chat(path, start, end, counts)
            except (OSError, RecursionError):
                counts["files-bad"] += 1
                continue
            if chat is None:
                continue
            known = by_id.get(chat["chat"]) if chat["chat"] else None
            if known is None:
                by_id[chat["chat"]] = chat
                chats.append(chat)
                continue
            # The same chat in a second file: Pi's /import copies one whole.
            seen = {c["key"] for c in known["calls"]} - {None}
            for c in chat["calls"]:
                if c["key"] in seen:
                    counts["twice"] += c["in"]
                else:
                    known["calls"].append(c)
            known["calls"].sort(key=lambda c: c["at"])
    read = {c["key"] for chat in chats for c in chat["calls"] if not c["copy"]} - {None}
    for chat in chats:
        kept = []
        for c in chat["calls"]:
            if c["copy"] and c["key"] in read:
                counts["copied"] += c["in"]
                continue
            if c["copy"] and c["key"]:
                read.add(c["key"])  # two forks of a parent that is gone: once
            kept.append(c)
        chat["calls"] = kept
        counts["folder"] += sum(c["in"] for c in chat["calls"] if c["cwd"] is None)
        chat["calls"] = [c for c in chat["calls"] if c["cwd"] is not None]
        chat["chat"] = chat["chat"] or "replay"
    return [chat for chat in chats if any(c["in"] for c in chat["calls"])]


# --- derm, under bubblewrap ------------------------------------------------------


def on_disk(folder):
    """Whether `folder` is on a file system derm takes a ~/.derm from: no tmpfs."""
    best, kind = "", ""
    real = os.path.realpath(folder)
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            left, _, right = line.partition(" - ")
            at = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), left.split(" ")[4])
            if (real == at or real.startswith(at.rstrip("/") + "/")) and len(at) >= len(best):
                best, kind = at, right.split(" ")[0]
    return kind not in ("tmpfs", "ramfs", "")


def _children(folder):
    """bubblewrap's arguments for all that is in `folder`, read-only, and
    whether that is everything."""
    out, all_of_it = [], True
    try:
        entries = list(os.scandir(folder))
    except OSError:
        return [], False
    if len(entries) > MAX_CHILDREN:
        return [], False
    for e in entries:
        at = os.path.join(folder, e.name)
        try:
            out += ["--symlink", os.readlink(at), at] if e.is_symlink() else ["--ro-bind-try", at, at]
        except OSError:
            all_of_it = False
    return out, all_of_it


def view(missing, whole=True):
    """bubblewrap's arguments for the disk as it is, read-only, with each
    folder of `missing` there and empty: nothing is made on the disk. And
    whether all that stands beside those folders is shown."""
    parents = set()
    for m in missing:
        p = os.path.dirname(m)
        while not os.path.isdir(p):
            p = os.path.dirname(p)
        parents.add(p)
    args, shown = _children("/") if "/" in parents else (["--ro-bind", "/", "/"], True)
    for p in sorted(parents - {"/"}, key=len):
        beside, all_of_it = _children(p) if whole else ([], False)
        args += ["--tmpfs", p] + beside
        shown = shown and all_of_it
    for m in missing:
        args += ["--dir", m]
    return args + ["--dev-bind", "/dev", "/dev"], shown


class Fail(Exception):
    """One call without an answer; the kind is one of ERRORS."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


class Machine:
    """The throwaway folder, and every derm started here."""

    def __init__(self, root, home, test_home):
        self.root, self.home, self.test_home = root, home, test_home
        self.lock = threading.Lock()
        self.live = set()
        self.stopping = False
        self.n = 0

    def folder(self, files):
        """A ~/.derm of its own for one chat."""
        with self.lock:
            self.n += 1
            top = os.path.join(self.root, str(self.n))
        os.mkdir(top, 0o700)
        os.mkdir(os.path.join(top, "run"), 0o700)
        os.mkdir(os.path.join(top, "derm"), 0o700)
        for name, text in files.items():
            fd = os.open(os.path.join(top, "derm", name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text)
        return top

    def start(self, derm, args, state, cwd, missing, whole=True):
        ours, scratch_run = os.path.join(os.path.realpath(self.home), ".derm"), os.path.join(state, "run")
        hide = [ours]
        theirs = os.path.join(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir), ".derm")
        if theirs != ours and os.path.isdir(theirs):
            hide.append(theirs)  # a test's home: the person's own is covered too
        there = [h for h in hide if not os.path.isdir(h)]
        words, shown = view(sorted(set(missing) | set(there)), whole)
        run = "/run/user/%d" % os.getuid()
        if os.path.isdir(run):
            words += ["--tmpfs", run]
        for h in hide:
            words += ["--bind", os.path.join(state, "derm"), h]
        words += ["--bind", scratch_run, scratch_run]
        words += ["--ro-bind", derm, derm]  # it may stand in a folder that is not shown
        words += ["--chdir", cwd, "--die-with-parent"]
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": self.home,
               **{k: scratch_run for k in ("TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                                           "XDG_STATE_HOME", "XDG_CACHE_HOME")},
               # Read by debug builds alone: the home of the user record, or a test's.
               "DERM_TEST_HOME": "env" if self.test_home else "record"}
        fd = os.memfd_create("args")
        try:
            os.write(fd, b"".join(os.fsencode(w) + b"\0" for w in words))
            os.lseek(fd, 0, os.SEEK_SET)
            with self.lock:
                if self.stopping:
                    raise Fail("derm stopped")
                p = subprocess.Popen([BWRAP, "--args", str(fd), "--", derm, *args], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd="/", pass_fds=(fd,),
                                     start_new_session=True, bufsize=0)
                self.live.add(p)
            return p, shown
        except (OSError, ValueError):
            raise Fail("derm did not start") from None
        finally:
            os.close(fd)

    def end(self, p):
        for f in (p.stdin, p.stdout):
            try:
                f.close()
            except OSError:
                pass
        try:
            p.wait(timeout=0.5 if not self.stopping else 0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.wait()
        with self.lock:
            self.live.discard(p)

    def stop_all(self):
        with self.lock:
            self.stopping = True
            live = list(self.live)
        for p in live:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass

    def output(self, derm, args, files):
        """What a derm command prints (`setup preset`), under the same cover."""
        p, _ = self.start(derm, args, self.folder(files), "/", [])
        try:
            return p.communicate(timeout=REPLY_SECONDS)[0]
        except subprocess.TimeoutExpired:
            return b""
        finally:
            self.end(p)


class Serve:
    """`derm gate serve` for one chat, driven as derm-pi drives it."""

    def __init__(self, machine, derm, files, cwd):
        self.m, self.derm, self.cwd = machine, derm, None
        self.state = machine.folder(files)
        self.p, self.buf, self.id = None, b"", 0
        self.go(cwd)

    def go(self, cwd):
        """To the chat's next folder: a derm of its own there, as derm-pi starts
        one, over the same state."""
        if cwd == self.cwd:
            return
        self.close()
        self.cwd, self.failed, self.shown = cwd, 0, True
        real = os.path.realpath(cwd)
        self.gone = [] if os.path.isdir(real) else [real]

    def up(self):
        if self.p is not None:
            return
        if self.failed >= 3:
            raise Fail("derm did not start")
        for whole in (True, False) if self.gone else (True,):
            self.p, self.shown = self.m.start(self.derm, ["gate", "serve", "--agent", "pi"], self.state, self.cwd,
                                              self.gone, whole)
            self.buf = b""
            try:
                if self.send({"op": "hello", "agent": "pi", "protocol": 1}).get("ok") is True:
                    self.failed = 0
                    return
            except Fail:
                pass
            self.close()
        self.failed += 1
        raise Fail("derm did not start")

    def send(self, request):
        self.id += 1
        data = json.dumps({**request, "id": self.id}).encode("ascii") + b"\n"
        out, end = self.p.stdout.fileno(), time.monotonic() + REPLY_SECONDS
        fd = self.p.stdin.fileno()
        os.set_blocking(fd, False)
        try:
            while b"\n" not in self.buf:
                left = end - time.monotonic()
                if left <= 0:
                    raise Fail("derm gave no answer in time")
                r, w, _ = select.select([out], [fd] if data else [], [], min(left, 1.0))
                if w:
                    data = data[os.write(fd, data[:65536]):]
                if r:
                    chunk = os.read(out, 1 << 16)
                    if not chunk:
                        raise Fail("derm stopped")
                    self.buf += chunk
        except (OSError, ValueError):
            raise Fail("derm stopped") from None
        line, _, self.buf = self.buf.partition(b"\n")
        try:
            reply = json.loads(line)
        except ValueError:
            raise Fail("derm stopped") from None
        if not isinstance(reply, dict) or reply.get("id") != self.id:
            raise Fail("derm stopped")
        return reply

    def request(self, request):
        """One request; a derm that fails is ended, and the next call starts it again."""
        self.up()
        try:
            return self.send(request)
        except Fail:
            self.close()
            raise

    def close(self):
        if self.p is not None:
            self.m.end(self.p)
            self.p = None


# derm's own list (NET, crates/derm-cli/src/gate/taint/open.rs), as the open
# mode's second fix round has it; an older build's is a part of it.
NETWORK = frozenset("""
curl wget wget2 aria2c http https httpie xh lynx w3m links elinks nc ncat netcat socat telnet ftp lftp tftp ssh autossh
scp sftp rsync dig nslookup host openssl psql pg_dump pg_restore mysql mysqldump mariadb redis-cli mongosh mongo docker
podman aws gcloud gsutil az gh glab npm pnpm yarn twine cargo mail mailx mutt sendmail msmtp swaks rclone git iwr irm
invoke-webrequest invoke-restmethod start-bitstransfer
ssh-copy-id mosh grpcurl ping ping6 nmap sqlcmd clickhouse-client heroku vercel vc fly flyctl netlify wrangler firebase supabase kubectl helm terraform tofu
terragrunt bq pulumi cdk serverless sls doctl hcloud linode-cli railway gem
""".split())
# Of those, the ones that are seldom anything but the program.
PLAIN_NETWORK = frozenset("curl wget wget2 aria2c nc ncat netcat socat telnet lftp ssh scp sftp rsync nslookup".split())


def runs_network(call):
    """Whether a network program is started, or a plain one named anywhere."""
    command = call["input"].get("command") if isinstance(call["input"], dict) else None
    if call["tool"] not in SHELL_TOOLS or not isinstance(command, str):
        return False
    command = command.lower()
    return bool(PLAIN_NETWORK & set(re.split(r"[^a-z0-9_.-]+", command)) or NETWORK & set(programs_of(command)))


# Whether the person says yes, by the ask's row and its call: the four ends.
ENDS = (
    lambda row, call: False,
    lambda row, call: True,
    lambda row, call: not row.startswith("2 "),
    lambda row, call: not row.startswith("2 ") and not runs_network(call),
)


def replay(machine, setup, chat, approve):
    """Every call of one chat, in order; one answer for each."""
    derm, files = setup["derm"], setup["files"]
    out = []
    s = Serve(machine, derm, files, chat["calls"][0]["cwd"])
    try:
        for c in chat["calls"]:
            if machine.stopping:
                break
            call = {"tool": c["tool"], "input": c["input"], "chat": chat["chat"]}
            if c["id"]:
                call["toolUseId"] = c["id"]
            try:
                s.go(c["cwd"])
                s.up()
                t = time.perf_counter()
                d = s.request({"op": "decide", "call": call, "record": False})
                took = time.perf_counter() - t
                if d.get("ok") is not True or d.get("action") not in ("allow", "ask", "deny"):
                    raise Fail("derm refused the request")
                reason = d["reason"] if isinstance(d.get("reason"), str) else ""
                action, row = d["action"], None
                if action != "allow":
                    row = row_of(reason, d.get("permission"))
                elif names_memory_index(d.get("normalizedTool"), c["input"], c["cwd"]):
                    action, row, reason = "ask", "derm-pi: memory index", ""
                if d["action"] == "ask":
                    a = s.request({"op": "approve", "call": call, "answer": d, "canAsk": True, "terminal": True, "record": False})
                    told = a.get("ok") is True and a.get("kind") == "harness" and a.get("tell") is True
                    if setup["open"] and not told:
                        raise Fail("derm refused the request")
                    if told:
                        s.request({"op": "record", "call": call, "answer": d, "record": False,
                                   "decision": "allow" if approve(row, c) else "deny"})
                out.append({"action": action, "row": row, "ms": took * 1000.0, "reason": reason, "blind": not s.shown,
                            "program": program_of(c, row, reason) if row else None})
            except Fail as e:
                out.append({"action": "error", "row": None, "kind": e.kind, "ms": None, "reason": "", "program": None,
                            "blind": not s.shown})
    finally:
        s.close()
    return out


def run_all(machine, setup, chats, jobs, both):
    """Each chat's answers, every ask refused and, with `both`, the other
    ends. Without an ask they are the same run."""
    def one(chat):
        first = replay(machine, setup, chat, ENDS[0])
        again = both and any(a["action"] == "ask" for a in first)
        return (first, *(replay(machine, setup, chat, end) if again else first for end in ENDS[1:]))

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=jobs)
    try:
        futures = [pool.submit(one, c) for c in chats]
        while concurrent.futures.wait(futures, timeout=0.2).not_done:
            pass
        return [f.result() for f in futures]
    except BaseException:
        machine.stop_all()
        raise
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


def lists_open(machine, derm):
    """Whether the binary has an open preset: then no other policy stands in for it."""
    try:
        return re.search(rb"(?m)^open\b", machine.output(derm, ["setup", "presets"], {})) is not None
    except Fail:
        return False


def prepare(machine, derm, preset):
    """The files of one replay, checked with one harmless call."""
    try:
        policy = json.loads(machine.output(derm, ["setup", "preset", preset], {}))
        own = isinstance(policy, dict) and isinstance(policy.get("rules"), list)
    except (ValueError, Fail):
        own = False
    if not own and (preset != "open" or lists_open(machine, derm)):
        raise Stop("stop-preset")
    files = {"policy.json": json.dumps(policy if own else _tests_policy()), "asks.json": ASKS}
    if preset == "open":
        files["mode.json"] = MODE
    setup = {"derm": derm, "files": files, "open": preset == "open", "own": own}
    s = Serve(machine, derm, files, "/usr")
    try:
        # `ls` is allowed and kept in ~/.derm/local; the other asks in every older preset.
        for command in ("ls", 'echo "$(date)"'):
            d = s.request({"op": "decide", "record": False,
                           "call": {"tool": "bash", "input": {"command": command}, "chat": "probe"}})
            if d.get("ok") is not True:
                raise Stop("stop-probe")
    except Fail:
        raise Stop("stop-probe") from None
    finally:
        s.close()
    if not os.path.isdir(os.path.join(s.state, "derm", "local")):
        raise Stop("stop-probe")
    if preset == "open" and d.get("action") != "allow":
        raise Stop("stop-mode")
    return setup


# --- The report ----------------------------------------------------------------


def gone_now(call, home):
    """A call that read a path then, by Pi's own result, which is not there now."""
    if not call["ran"] or call["tool"] not in ("read", "grep", "find", "ls") or not isinstance(call["input"], dict):
        return False
    p = call["input"].get("path")
    if not isinstance(p, str) or not p or "\0" in p:
        return False
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    try:
        return not os.path.exists(os.path.join(call["cwd"], p))
    except (OSError, ValueError):
        return False


def tool_label(name):
    return name if name in TOOLS else OTHER_TOOL


def tally(chats, answers, end):
    t = {k: collections.Counter() for k in ("action", "row", "deny", "tool", "program", "error")}
    t["chats"], t["ms"], t["gone"], t["blind"] = 0, [], 0, 0
    for chat, both in zip(chats, answers, strict=True):
        asked = False
        for c, a in zip(chat["calls"], both[end], strict=True):
            if not c["in"]:
                continue
            t["action"][a["action"]] += 1
            t["blind"] += a["blind"]
            if a["ms"] is not None:
                t["ms"].append(a["ms"])
            if a["action"] == "ask":
                asked = True
                t["row"][a["row"]] += 1
                t["tool"][tool_label(c["tool"])] += 1
                t["program"][(a["row"], a["program"])] += 1
                t["gone"] += c["gone"]
            elif a["action"] == "deny":
                t["deny"][a["row"]] += 1
            elif a["action"] == "error":
                t["error"][a["kind"]] += 1
        t["chats"] += asked
    return t


def table(title, counters, order):
    keys = [k for k in order if any(c[k] for c in counters)]
    if keys:
        say("blank")
        say(title)
        for k in keys:
            say("one-in" if len(counters) == 1 else "ends-in", k, *(c[k] for c in counters))


def report(chats, answers, both, counts):
    ends = [tally(chats, answers, i) for i in (range(len(ENDS)) if both else (0,))]
    total = sum(ends[0]["action"].values())
    line = "ends" if both else "one"
    say("list-row")
    if both:
        say("head-ends", TEXT["refuse"], *(TEXT[k] for k in ("everything", "nothing", "mixed", "network")))
    for key, label in LIST.items():
        say(line, label, *(sum(n for row, n in e["row"].items() if (row[0] if row[0] in LIST else "other") == key)
                           for e in ends))
    asks = [e["action"]["ask"] for e in ends]
    most = (total - 1) // 100
    errors = max(e["action"]["error"] for e in ends)
    lost = {"files": counts["files-bad"], "blind": max(e["blind"] for e in ends),
            **{k: counts[k] for k in ("lines", "undated", "folder", "nested")}}
    settled = max(asks) + errors <= most and not any(lost.values())
    verdict = TEXT["over" if max(asks) > most else "pass" if settled else "unsettled"]
    low, high = min(asks), max(asks)
    if both:
        say("total", low, high, total, 100.0 * low / total, 100.0 * high / total, most, verdict)
    else:
        say("total-one", high, total, 100.0 * high / total, most, verdict)
    for k, n in lost.items():
        if n:
            say("lost-one", TEXT["lost-" + k], n)
    say("blank")
    say(line, TEXT["chats-ask"], *(e["chats"] for e in ends))
    say(line, TEXT["denies"], *(e["action"]["deny"] for e in ends))
    say(line, TEXT["errors"], *(e["action"]["error"] for e in ends))
    table("by-row", [e["row"] for e in ends], ROWS)
    keys = [(r, p) for r in ROWS for p in (*PROGRAMS, REDIRECT, OTHER_PROGRAM, NO_SHELL)
            if any(e["program"][(r, p)] for e in ends)]
    if keys:
        say("blank")
        say("by-program")
        for k in keys:
            say("ends-program" if both else "one-program", *k, *(e["program"][k] for e in ends))
    table("by-tool", [e["tool"] for e in ends], (*TOOLS, OTHER_TOOL))
    table("deny-row", [e["deny"] for e in ends], ROWS)
    table("by-error", [e["error"] for e in ends], ERRORS)
    say("blank")
    say("gone-read", sum(c["gone"] for chat in chats for c in chat["calls"] if c["in"]), ends[0]["gone"])
    ms = [m for e in ends for m in e["ms"]]
    if ms:
        say("time", float(statistics.median(ms)), float(max(ms)), sum(m > PI_SECONDS * 1000 for m in ms))


def write_private(fd, chats, answers):
    with os.fdopen(fd, "w", encoding="ascii") as f:
        for chat, both in zip(chats, answers, strict=True):
            for i, c in enumerate(chat["calls"]):
                rows = [end[i] for end in both]
                if not c["in"] or all(a["action"] != "ask" for a in rows):
                    continue
                f.write(json.dumps({"rows": [a["row"] for a in rows], "tool": c["tool"], "cwd": c["cwd"],
                                    "chat": chat["chat"], "input": c["input"],
                                    "reason": next((a["reason"] for a in rows if a["reason"]), "")}) + "\n")


# --- The run ---------------------------------------------------------------------


class Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse's own names what was typed
        raise Stop("stop-usage")


def day(text):
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        raise Stop("stop-usage") from None


def arguments(argv):
    p = Parser(prog="open-replay.py", description="Replays Pi's recorded tool calls through derm's gate in open mode. "
               "Runs none of them. Prints counts only.")
    p.add_argument("derm", help="the derm binary to ask")
    p.add_argument("--sessions", help="Pi's sessions folder (default: ~/.pi/agent/sessions)")
    p.add_argument("--from", dest="first", type=day, default=datetime.date(2026, 12, 19), help="first day, Pacific")
    p.add_argument("--to", dest="last", type=day, default=datetime.date(2026, 12, 20), help="last day, Pacific")
    p.add_argument("--compare-preset", choices=("workspace-write", "read-only", "strict"),
                   help="replay under this older preset too (with --compare-derm: in that binary)")
    p.add_argument("--compare-derm", help="a second derm binary; without --compare-preset, in open mode")
    p.add_argument("--jobs", type=int, default=3, choices=range(1, 7), help="chats at once (default 3)")
    p.add_argument("--list-private", metavar="FILE", help="write the asked calls themselves to FILE, for your eyes only")
    p.add_argument("--test-home", help=argparse.SUPPRESS)  # derm's tests; debug builds alone
    return p.parse_args(argv)


def runnable(path):
    path = os.path.realpath(path)
    if not (os.path.isfile(path) and os.access(path, os.X_OK)):
        raise Stop("stop-derm")
    return path


def work(a, machine):
    began = time.monotonic()
    zone = pacific()
    start = datetime.datetime.combine(a.first, datetime.time(), zone).timestamp()
    end = datetime.datetime.combine(a.last + datetime.timedelta(days=1), datetime.time(), zone).timestamp()
    folder = a.sessions or os.path.join(machine.home, ".pi", "agent", "sessions")
    if not os.path.isdir(folder):
        raise Stop("stop-sessions")
    derm = runnable(a.derm)
    second = runnable(a.compare_derm) if a.compare_derm else derm
    setup = prepare(machine, derm, "open")
    other = prepare(machine, second, a.compare_preset or "open") if a.compare_preset or a.compare_derm else None

    counts = collections.Counter()
    chats = read_sessions(folder, start, end, counts)
    if not chats:
        say("files", counts["files"], counts["files-bad"], counts["lines"])
        raise Stop("stop-none")
    for chat in chats:
        for c in chat["calls"]:
            c["gone"] = gone_now(c, machine.home)
    private = None
    if a.list_private:
        try:
            private = os.open(a.list_private, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError:
            raise Stop("stop-private") from None

    say("title")
    say("range", a.first.year, a.first.month, a.first.day, a.last.year, a.last.month, a.last.day)
    inside = [c for chat in chats for c in chat["calls"] if c["in"]]
    say("found", len(inside), REFERENCE, len(chats))
    say("blank")
    say("main")
    say("policy-own" if setup["own"] else "policy-tests")
    answers = run_all(machine, setup, chats, a.jobs, both=True)
    report(chats, answers, True, counts)
    if private is not None:
        write_private(private, chats, answers)
        say("private")
    if other:
        say("blank")
        say("preset-" + a.compare_preset if a.compare_preset else "second-open")
        report(chats, run_all(machine, other, chats, a.jobs, both=other["open"]), other["open"], counts)
    say("blank")
    say("selection")
    say("files", counts["files"], counts["files-bad"], counts["lines"])
    say("then", sum(c["refused"] for c in inside))
    for k in ("copied", "twice", "never", "nested", "undated", "folder"):
        say("left-" + k, counts[k])
    there = {f: os.path.isdir(f) for f in {c["cwd"] for c in inside}}
    say("gone-folder", sum(any(c["in"] and not there[c["cwd"]] for c in chat["calls"]) for chat in chats))
    say("gone-calls", sum(not there[c["cwd"]] for c in inside))
    tools = collections.Counter(tool_label(c["tool"]) for c in inside)
    table("calls-tool", [tools], (*TOOLS, OTHER_TOOL))
    say("blank")
    say("took", int(time.monotonic() - began))


def scratch():
    for folder in ("/tmp", "/var/tmp"):
        if os.path.isdir(folder) and on_disk(folder):
            return tempfile.mkdtemp(prefix="open-replay-", dir=folder)
    raise Stop("stop-tmp")


def on_signal(_number, _frame):
    raise KeyboardInterrupt


def main(argv):
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    sys.unraisablehook = lambda _: None  # Python's own would print the object
    root = machine = None
    code = 1
    try:
        a = arguments(argv)
        if not sys.platform.startswith("linux"):
            raise Stop("stop-platform")
        if not os.access(BWRAP, os.X_OK) or subprocess.run(
                [BWRAP, "--ro-bind", "/", "/", "/bin/true"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL).returncode:
            raise Stop("stop-bwrap")
        os.nice(10)
        os.umask(0o077)
        for s in signals:
            signal.signal(s, on_signal)
        root = scratch()
        home = a.test_home or pwd.getpwuid(os.getuid()).pw_dir
        machine = Machine(root, os.path.abspath(home), bool(a.test_home))
        work(a, machine)
        code = 0
    except Stop as e:
        say(e.key, err=True)
    except KeyboardInterrupt:
        for s in signals:
            signal.signal(s, signal.SIG_IGN)
        say("stop-signal", err=True)
        code = 130
    except Exception as e:  # its text may hold data: the kind and the line only
        name, tb, line = type(e).__name__, e.__traceback__, 0
        while tb is not None:
            line = tb.tb_lineno if tb.tb_frame.f_code.co_filename == __file__ else line
            tb = tb.tb_next
        say("bug", name if name in EXCEPTIONS else "another error", line, err=True)
    finally:
        for s in signals:
            signal.signal(s, signal.SIG_IGN)
        if machine is not None:
            machine.stop_all()
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
