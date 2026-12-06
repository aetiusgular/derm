"""What a tool call would write, and whether the gate lets it.

A shell command is read as text. That sees the plain forms listed in COMMANDS
and redirections; it cannot see what a program, a script or a heredoc fed to a
shell writes. `rgate.py commits` is the check that does not depend on text."""

import os
import re
from pathlib import Path

import core
from core import Refused

GIT_WRITES = {"commit", "commit-tree", "apply", "am", "cherry-pick", "revert", "rm", "mv", "restore"}
ALL_ARGS, LAST_ARG, FILES = {"rm", "mv", "touch", "truncate", "tee"}, {"cp", "ln", "install"}, {"sed", "perl"}
COMMANDS = ALL_ARGS | LAST_ARG | FILES | {"git", "patch"}
PREFIX = {"sudo", "env", "time", "nohup", "command", "exec", "xargs", "timeout", "nice", "stdbuf", "builtin"}
KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{"}
OPS = (
    "&>>",
    "<<<",
    "<<-",
    "&>",
    ">>",
    ">|",
    ">&",
    "<<",
    "<>",
    "<&",
    "&&",
    "||",
    ";;",
    "|&",
    ">",
    "<",
    "|",
    ";",
    "&",
    "(",
    ")",
    "\n",
)
TO_FILE = {"&>>", "&>", ">>", ">|", ">&", "<>", ">"}
DRIVER_ONLY = {"approve", "refuse-exemption", "close"}
OPEN_FILES = re.compile(r"research/(\.task|[A-Za-z0-9][A-Za-z0-9_-]{0,63}(\.exempt)?\.json)\Z")


def lex(cmd):
    """(kind, text, dynamic) for each word and operator. Raises Refused on an open quote."""
    out, i, n, pending = [], 0, len(cmd), []
    while i < n:
        c = cmd[i]
        if c in " \t\r":
            i += 1
        elif cmd.startswith("\\\n", i):
            i += 2
        elif c == "#":
            while i < n and cmd[i] != "\n":
                i += 1
        elif any(cmd.startswith(o, i) for o in OPS):
            op = next(o for o in OPS if cmd.startswith(o, i))
            i += len(op)
            out.append(("op", op, False))
            if op == "\n":
                for word in pending:  # skip each heredoc's body
                    while i < n:
                        end = cmd.find("\n", i)
                        end = n if end < 0 else end
                        line, i = cmd[i:end], end + 1
                        if line.lstrip("\t") == word:
                            break
                pending = []
        else:
            word, dyn, start = "", False, i
            while i < n and (c := cmd[i]) not in " \t\r\n;&|<>()":
                if c == "\\":
                    word += cmd[i + 1 : i + 2].replace("\n", "")
                    i += 2
                elif c == "'":
                    end = cmd.find("'", i + 1)
                    if end < 0:
                        raise Refused("the command has an open quote")
                    word, i = word + cmd[i + 1 : end], end + 1
                elif c == '"':
                    i += 1
                    while i < n and cmd[i] != '"':
                        if cmd[i] == "\\" and cmd[i + 1 : i + 2] in ('"', "\\", "$", "`", "\n"):
                            i += 1
                        elif cmd[i] in "$`":
                            dyn = True
                        word += cmd[i : i + 1]
                        i += 1
                    if i >= n:
                        raise Refused("the command has an open quote")
                    i += 1
                elif cmd.startswith("$((", i):
                    end = cmd.find("))", i)
                    if end < 0:
                        raise Refused("the command has open arithmetic")
                    dyn, i = True, end + 2
                else:
                    dyn = dyn or c in "$`"
                    word += c
                    i += 1
            if cmd[start:i].isdigit() and cmd[i : i + 1] in ("<", ">"):
                continue  # 2>file
            if out and out[-1][1] in ("<<", "<<-") and out[-1][0] == "op":
                pending.append(word)
            out.append(("word", word, dyn))
    return out


def resolve(word, dyn, dirs):
    """The paths a word can mean from these folders; None where the text does not say."""
    word = os.path.expanduser(word)
    if dyn:
        return [None]
    return [word] if os.path.isabs(word) else [d and os.path.join(d, word) for d in dirs]


def git_op(words, dirs):
    i = 0
    while i < len(words):
        w, dyn = words[i]
        if w == "-C" and i + 1 < len(words):
            dirs = resolve(*words[i + 1], dirs)
            i += 2
        elif w in ("-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            i += 2
        elif w.startswith("-"):
            i += 1
        else:
            rest = {x for x, _ in words[i + 1 :]}
            if w in GIT_WRITES and not (w == "apply" and rest & {"--check", "--stat", "--numstat", "--summary"}):
                return [("git " + w, d) for d in dirs]
            return []
    return []


def writes(cmd, cwd, depth=0):
    """[(what, path or None)]: the files and repositories the text says it changes."""
    found, dirs, seg, redirect = [], [cwd], [], None

    def flush():
        words = list(seg)
        seg.clear()
        for i, (w, _) in enumerate(words[:-1]):
            if os.path.basename(w) == "rgate.py" and any(x in DRIVER_ONLY for x, _ in words[i + 1 :]):
                found.append(("approve", None))
        prefixed = False
        while words and (
            words[0][0] in KEYWORDS
            or re.match(r"\w+=", words[0][0])
            or os.path.basename(words[0][0]) in PREFIX
            or (prefixed and re.match(r"-|\d", words[0][0]))
        ):
            prefixed = prefixed or os.path.basename(words[0][0]) in PREFIX
            words.pop(0)
        if not words:
            return
        name, args = os.path.basename(words[0][0]), words[1:]
        plain = [a for a in args if not a[0].startswith("-") or a[1]]
        if name in ("cd", "pushd") and plain:
            dirs.extend(p for p in resolve(*plain[0], dirs) if p not in dirs)
        elif name == "git":
            found.extend(git_op(args, dirs))
        elif name == "patch":
            found.extend(("patch", d) for d in dirs)
        elif name == "eval" or (name in ("sh", "bash", "zsh", "dash") and any(re.match(r"-\w*c\Z", a) for a, _ in args)):
            if depth < 3 and plain:
                script = " ".join(a for a, _ in plain) if name == "eval" else plain[0][0]
                for d in [d for d in dirs if d]:
                    found.extend(writes(script, d, depth + 1))
        elif name in ALL_ARGS | LAST_ARG | FILES:
            if name in FILES:
                if not any(re.match(r"-[A-Za-z]*i|--in-place", a) for a, _ in args):
                    return
                hit = [a for a in plain if a[1] or any(p is None or os.path.isfile(p) for p in resolve(*a, dirs))]
            else:
                hit = plain if name in ALL_ARGS or any(a.startswith(("-t", "--target")) for a, _ in args) else plain[-1:]
            found.extend((name, p) for a in hit for p in resolve(*a, dirs))

    for kind, t, dyn in lex(cmd):
        if kind == "op":
            redirect = None
            if t in TO_FILE or t in ("<", "<<", "<<-", "<<<", "<&"):
                redirect = t
            else:
                flush()
        elif redirect:
            if redirect in TO_FILE and not (redirect == ">&" and re.match(r"(\d+|-)\Z", t)):
                found.extend(("redirect", p) for p in resolve(t, dyn, dirs))
            redirect = None
        else:
            seg.append((t, dyn))
    flush()
    return found


def places(path):
    """(repository, path in it) for a path as written and as the links lead."""
    out = []
    for p in {os.path.normpath(path), os.path.realpath(path)}:
        root = core.repo_of(p)
        if root and (root, os.path.relpath(p, root)) not in out:
            out.append((root, os.path.relpath(p, root)))
    return out


def judge(what, path, inp):
    """None, or why this write waits for research."""
    for root, rel in places(path):
        if not core.gated(root):
            continue
        whole = what.startswith("git ") or what == "patch"
        if not whole and rel.casefold().startswith("research/"):
            if OPEN_FILES.match(rel) and os.path.realpath(path) == os.path.join(os.path.realpath(root), rel):
                continue
            return f"{rel} is written by rgate.py only"
        try:
            core.check_worktree(root)
        except Refused as no:
            why = exempt(root, rel, what, inp)
            if why:
                return f"{no}{why if isinstance(why, str) else ''}"
    return None


def exempt(root, rel, what, inp):
    """None when a declared exemption covers it; True when none is declared; else why it does not."""
    try:
        task = core.current_task(root)
        raw = core.read(root, f"research/{task}.exempt.json")
    except (Refused, FileNotFoundError):
        return True
    if os.path.lexists(Path(root, f"research/{task}.exempt-refused")):
        return ". Its exemption was refused by the reviewer"
    try:
        ex = core.exemption(task, raw)
    except Refused as e:
        return f". {e}"
    if what == "git commit":
        return None  # rgate.py commits holds the commit to the class
    if rel not in ex["paths"]:
        return f". The exemption does not name {rel}"
    if ex["class"] == "status-doc" and what in ("Edit", "Write", "redirect"):
        return None
    if what != "Edit":
        return f". A {ex['class']} exemption covers the Edit tool only"
    why = core.exempt_change(ex, rel, inp["old_string"], inp["new_string"])
    return f". {why}" if why else None


def decide(call):
    tool, inp, cwd = call.get("tool_name"), call.get("tool_input"), call.get("cwd")
    if not isinstance(inp, dict) or not isinstance(cwd, str) or not os.path.isabs(cwd):
        raise Refused("the hook input is not a PreToolUse call")
    if tool in ("Edit", "Write", "NotebookEdit"):
        path = inp.get("notebook_path" if tool == "NotebookEdit" else "file_path")
        if not isinstance(path, str) or not path:
            raise Refused(f"the {tool} call names no file")
        return judge(tool, os.path.join(cwd, path), inp)
    if tool != "Bash" or not isinstance(inp.get("command"), str):
        raise Refused(f"the hook was given a call it does not know ({tool!r})")
    cmd = inp["command"]
    try:
        found = writes(cmd, cwd)
    except Refused:
        found = [("a command that cannot be read", None)]
    for what, path in found:
        if what == "approve":
            if call.get("agent_id"):
                return "only the driver's own session runs rgate.py approve, refuse-exemption or close, never a subagent"
            continue
        # A target the text does not give: every folder the command names counts.
        for p in [path] if path else [cwd, *re.findall(r"/[^\s'\";&|<>()$`]+", cmd)]:
            why = judge(what if path else "git " + what, p, inp)
            if why:
                return f"{what}: {why}"
    return None
