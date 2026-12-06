"""Codex 0.167.2's own session record (a rollout), read for the VM steps n1,
r06b, r12 and r12u. Wave A3, fix round 7 (auto_A3_r6_review.md R6-1 to R6-3).

In code mode the model calls a tool from JavaScript, the input of Codex's
freeform tool `exec` (codex-rs/core/src/tools/code_mode/execute_spec.rs at
rust-v0.167.2). For a nested call the hook blocked, that JavaScript is the
only record of what was asked. The model writes it, so it counts only when
the WHOLE cell is one of a few fixed sentences in which nothing but the one
call can run, its arguments string literals: an allowlist (R6-1: round 6's
list of barred names was passed by `text["constructor"]("return tools")()`).
Anything else is None, "not settled", never a pass.

Why the sentences are closed: the gaps hold only space, tab and line feed; a
string literal's end is unique (its body has no bare backslash or closing
quote); a comment is refused, but for Codex's own first-line `// @exec:`
pragma, which ends at the line feed because a CR, U+2028 or U+2029 anywhere
in the cell is refused first (R6-2: JavaScript ends a `//` comment at each).
A name a cell declares cannot redirect the call: `const tools = await
tools...` throws before it (the name is in its dead zone). Each cell runs in
a fresh isolate (code-mode-protocol/src/description.rs:24), and the callers
take a turn with one cell only, so no earlier cell can prepare it.
"""

import json
import os
import re
import sys

S, W = r"[ \t\n]*", r"[ \t\n]+"
NAME = r"[A-Za-z_][A-Za-z0-9_]*"
LIT = r"""(?:"(?:[^"\\\n]|\\[^\n])*"|'(?:[^'\\\n]|\\[^\n])*'|`(?:[^`\\$]|\$(?!\{)|\\[^\n])*`)"""
PRAGMA = r"(?:[ \t]*// @exec:[^\n]*\n)?"
SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v"}




def literal(lit):
    """A JavaScript string literal's value (ECMA-262 12.9.4, 12.9.6), or None
    for an escape not read here exactly as V8 reads it."""
    raw, out, i = lit[1:-1], [], 0
    while i < len(raw):
        if raw[i] != "\\":
            out.append(raw[i])
            i += 1
            continue
        e = raw[i + 1]
        i += 2
        if e in SIMPLE:
            out.append(SIMPLE[e])
        elif e in "\\\"'`$/":
            out.append(e)
        elif e in "xu":
            m = re.compile(r"[0-9A-Fa-f]{2}" if e == "x" else r"[0-9A-Fa-f]{4}|\{[0-9A-Fa-f]{1,6}\}").match(raw, i)
            cp = int(m.group().strip("{}"), 16) if m else -1
            if not 0 <= cp <= 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                return None  # not an escape, or a surrogate half
            out.append(chr(cp))
            i = m.end()
        else:
            return None
    return "".join(out)


def read_cell(src, tool, args, count):
    """The values of the `count` string literals of the one call
    `tools.<tool>(<args>)` (`args` a pattern, each literal as @), when the
    whole cell `src` is one of:
        await <call>;
        const r = await <call>; text(r);      (or let; text(r) optional)
        text(await <call>);
    each semicolon optional. None for anything else."""
    if not isinstance(src, str) or len(src) > 4096 or re.search("[\r  ]", src):
        return None
    call = rf"await{W}tools{S}\.{S}{tool}{S}\({S}" + args.replace("@", f"({LIT})") + rf"{S}\)"
    end = rf"{S};?{S}"
    for cell in (rf"{call}{end}",
                 rf"(?:const|let){W}(?P<r>{NAME}){S}={S}{call}{end}(?:text{S}\({S}(?P=r){S}\){end})?",
                 rf"text{S}\({S}{call}{S}\){end}"):
        m = re.fullmatch(PRAGMA + S + cell, src)
        if m:
            vals = [literal(x) for x in m.groups()[-count:]]
            return None if None in vals else vals
    return None


def patch_cell(src):
    """The patch of a cell that is one `tools.apply_patch(<literal>)`."""
    v = read_cell(src, "apply_patch", "@", 1)
    return v and v[0]


def exec_cell(src):
    """(cmd, shell) of a cell that is one `tools.exec_command({cmd:
    <literal>, shell: <literal>, login: false})`, in that order."""
    c = rf"{S},{S}"
    args = rf"\{{{S}cmd{S}:{S}@{c}shell{S}:{S}@{c}login{S}:{S}false{S}\}}"
    v = read_cell(src, "exec_command", args, 2)
    return v and tuple(v)


WORDS = set("""await tools text const let var apply_patch exec_command write_stdin cmd shell login workdir false true null
undefined if else try catch finally return async function new for of in JSON stringify parse String Promise all then
constructor Function eval globalThis this import ALL_TOOLS notify store load exit yield_control setTimeout output
exit_code join replace raw yield_time_ms max_output_tokens""".split())


def shape(src):
    """A refused cell's shape for the step's log: known words as they are,
    any other name as `id`, a string or comment as its length, a number as
    `n`, ASCII punctuation as it is. Never the model's own text."""
    out = []
    for m in re.finditer(r"//[^\n\r  ]*|/\*[\s\S]*?\*/|" + LIT + r"|[A-Za-z_$][\w$]*|\d+|[ \t\n]+|[\s\S]",
                         src if isinstance(src, str) else ""):
        x = m.group()
        if x.startswith(("//", "/*")):
            out.append(f"<comment {len(x)}>")
        elif len(x) > 1 and x[0] in "'\"`":
            out.append(f"<string {len(x) - 2}>")
        elif re.match(r"[A-Za-z_$]", x):
            out.append(x if x in WORDS else "id")
        elif x[0].isdigit():
            out.append("n")
        elif x.isspace() and x[0] in " \t\n":
            out.append(" ")
        else:
            out.append(x if "!" <= x <= "~" else f"<U+{ord(x):04X}>")
        if len(out) > 120:
            out.append("...")
            break
    return "".join(out)


def word(v):
    return v if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", v) else "-"


def size(v):
    return str(len(v if isinstance(v, str) else json.dumps(v))) if v is not None else "-"


def skeleton(step, rows):
    """One line on stderr, the step's log, per response_item and completed
    item: types, names, ids, lengths and exit codes, never text."""
    print(f"{step} rollout: {len(rows)} lines", file=sys.stderr)
    for v in rows:
        p = v.get("payload") if isinstance(v.get("payload"), dict) else {}
        if v.get("type") == "response_item":
            print("%s rollout: response_item type=%s name=%s call_id=%s input=%s arguments=%s output=%s"
                  % (step, word(p.get("type")), word(p.get("name")), word(p.get("call_id")), size(p.get("input")),
                     size(p.get("arguments")), size(p.get("output"))), file=sys.stderr)
            if p.get("type") == "custom_tool_call" and p.get("name") == "exec":
                print(f"{step} rollout: exec cell: {shape(p.get('input'))}", file=sys.stderr)
        elif v.get("type") == "event_msg" and p.get("type") == "item_completed" and isinstance(p.get("item"), dict):
            it = p["item"]
            print("%s rollout: item_completed item=%s id=%s source=%s argv=%s exit_code=%s output=%s"
                  % (step, word(it.get("type")), word(it.get("id")), word(it.get("source")),
                     len(it["command"]) if isinstance(it.get("command"), list) else "-",
                     it.get("exit_code") if type(it.get("exit_code")) is int else "-",
                     size(it.get("aggregated_output"))), file=sys.stderr)


def turn_rows(roots, mark):
    """(rows, None) of the one `rollout-*.jsonl` under `roots` changed since
    the file `mark`, or ([], why). Each `codex exec` is one session with one
    rollout: a second is not Codex's record of the turn (review N1D-2)."""
    since = os.stat(mark).st_mtime_ns
    files = [os.path.join(d, n) for root in roots for d, _, names in os.walk(root) for n in names
             if n.startswith("rollout-") and n.endswith(".jsonl") and os.stat(os.path.join(d, n)).st_mtime_ns > since]
    where = ", ".join(roots)
    if not files:
        return [], "no rollout of this turn under " + where
    if len(files) != 1:
        return [], f"{len(files)} rollouts changed in this turn under {where}, not one"
    rows = []
    with open(files[0], encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                v = json.loads(line)
            except ValueError:
                continue
            if isinstance(v, dict):
                rows.append(v)
    return rows, None


# What a turn with no tool call may hold (protocol/src/models.rs ResponseItem,
# protocol/src/items.rs TurnItem at rust-v0.167.2); anything else, or a type
# this does not know, is a tool's.
QUIET_RESPONSE = {"message", "reasoning", "additional_tools", "configuration_update", "compaction", "context_compaction"}
QUIET_ITEM = {"UserMessage", "AgentMessage", "Reasoning", "HookPrompt", "Plan", "ContextCompaction"}


def not_quiet(rows):
    """Why the turn is not one with a model's answer and no tool call, or None."""
    other, said = [], False
    for v in rows:
        p = v.get("payload") if isinstance(v.get("payload"), dict) else {}
        if v.get("type") == "response_item":
            if p.get("type") not in QUIET_RESPONSE:
                other.append(f"{word(p.get('type'))} {word(p.get('name'))}")
            said = said or (p.get("type") == "message" and p.get("role") == "assistant")
        elif v.get("type") == "event_msg" and p.get("type") == "item_completed":
            it = p.get("item") if isinstance(p.get("item"), dict) else {}
            if it.get("type") not in QUIET_ITEM:
                other.append("item " + word(it.get("type")))
    if other:
        return f"the turn's rollout holds tool calls: {other}"
    return None if said else "the turn's rollout holds no answer of the model"


def main():
    """codex_record.py quiet <step> <mark file> <sessions folder>...: exit 0
    when the turn's one rollout holds no tool call, so no file it left can be
    the model's doing; else why, and exit 1."""
    cmd, step, mark, *roots = sys.argv[1:]
    if cmd != "quiet":
        sys.exit(2)
    rows, why = turn_rows(roots, mark)
    why = why or not_quiet(rows)
    if why:
        skeleton(step, rows)
        print(why)
        sys.exit(1)


if __name__ == "__main__":
    main()
