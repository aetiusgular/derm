"""auto-scrub (plan 3.7 row 5): the second layer before logs and screens leave
the VM. A port of derm's own redactor (packages/derm-claude-plugin/src/core/
redact.ts at e29ce27, held to contracts/fixtures/redact/hook-cases.json by
tests/auto/test_scrub.py), plus this loop's own token shapes and the exact
values of the secrets it holds. Best effort, as derm's redactor says of
itself: it cannot find an arbitrary secret in text. Tests never print a token;
this is the second layer."""

import os
import re
import stat
from pathlib import Path

REDACTED = "[redacted by derm]"

# JavaScript's \s (ECMA-262 WhiteSpace and LineTerminator), as derm's Rust
# port reads it (crates/derm-core/src/redact/hook.rs `js_space`).
_WS = "\t\n\x0b\x0c\r \xa0  -     　﻿"
_KEY_WORD = re.compile(r"token|secret|password|passwd|apikey|api_key|private_key", re.I)
_RUN = re.compile(r"[A-Za-z0-9_.-]+")
_QUOTED_SEP = re.compile("[%s]*:[%s]*" % (_WS, _WS))
_BARE_SEP = re.compile("[%s]*[=:][%s]*" % (_WS, _WS))
_BARE_VALUE = re.compile("[^%s&;\"',}]+" % _WS)
_WORD = re.compile(r"[A-Za-z0-9_]")

# redact.ts TOKEN_SHAPES, in its order.
TOKEN_SHAPES = [
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", re.A),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b", re.A),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", re.A),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b", re.A),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b", re.A),
    re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}", re.A),
]

# This loop's own shapes (note CI F1, F13, F16; Codex refresh tokens as the
# P2 box test grepped for them).
LOOP_SHAPES = [
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{32,}\b", re.A),       # OpenRouter keys
    re.compile(r"\btk_[A-Za-z0-9]{20,}\b", re.A),              # ntfy access tokens
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", re.A),  # JWTs
    re.compile(r"\brt_[A-Za-z0-9._-]{20,}", re.A),             # Codex refresh tokens
    re.compile(r"\bsk-[A-Za-z0-9]{32,}\b", re.A),              # other sk- keys
]


def _quoted(text):
    count = 0
    out = []
    copied = 0
    pos = 0
    i = 0
    n = len(text)
    while True:
        m = _RUN.search(text, i)
        if not m:
            break
        s, e = m.start(), m.end()
        i = e
        if s - 1 < pos or s == 0 or text[s - 1] not in "\"'" or e >= n or text[e] not in "\"'" \
                or not _KEY_WORD.search(m.group(0)):
            continue
        sm = _QUOTED_SEP.match(text, e + 1)
        if not sm:
            continue
        sep_end = sm.end()
        if sep_end >= n or text[sep_end] not in "\"'":
            continue
        q = text[sep_end]
        j = sep_end + 1
        closed = -1
        while j < n:
            c = text[j]
            if c == "\\":
                nxt = text[j + 1] if j + 1 < n else None
                if nxt is None or nxt in "\n\r  ":
                    break
                j += 2
                continue
            if c == q:
                closed = j
                break
            j += 1
        if closed < 0:
            continue
        value = text[sep_end + 1:closed]
        if value != "" and value != REDACTED:
            out.append(text[copied:sep_end + 1] + REDACTED)
            copied = closed
            count += 1
        pos = closed + 1
        i = pos
    out.append(text[copied:])
    return "".join(out), count


def _bare(text):
    count = 0
    out = []
    copied = 0
    i = 0
    while True:
        m = _RUN.search(text, i)
        if not m:
            break
        e = m.end()
        i = e
        run = m.group(0)
        if not _WORD.search(run) or not _KEY_WORD.search(run):
            continue
        sm = _BARE_SEP.match(text, e)
        if not sm:
            continue
        sep_end = sm.end()
        if text[sep_end:sep_end + 9].lower() == "[redacted":
            continue
        vm = _BARE_VALUE.match(text, sep_end)
        if not vm:
            continue
        value_end = vm.end()
        if not re.fullmatch(r"[0-9]+", text[sep_end:value_end]):
            out.append(text[copied:sep_end] + REDACTED)
            copied = value_end
            count += 1
        i = value_end
    out.append(text[copied:])
    return "".join(out), count


_PEM_RUN = re.compile(r"[A-Z0-9 ]*")


def _pem_label_end(text, at, label):
    start = at + len(label)
    run_end = _PEM_RUN.match(text, start).end()
    tail = "PRIVATE KEY"
    if run_end - start < len(tail) or not text.startswith(tail, run_end - len(tail)):
        return -1
    return run_end + 5 if text.startswith("-----", run_end) else -1


def _pem(text):
    begin, end = "-----BEGIN ", "-----END "
    out = []
    count = 0
    frm = 0
    b = text.find(begin)
    while b >= 0:
        if b >= frm:
            header_end = _pem_label_end(text, b, begin)
            if header_end >= 0:
                footer_end = -1
                e = text.find(end, header_end)
                while e >= 0:
                    footer_end = _pem_label_end(text, e, end)
                    if footer_end >= 0:
                        break
                    e = text.find(end, e + 1)
                if footer_end < 0:
                    out.append(text[frm:b] + REDACTED)
                    count += 1
                    frm = len(text)
                    break
                out.append(text[frm:b] + REDACTED)
                count += 1
                frm = footer_end
                b = footer_end - 1
        b = text.find(begin, b + 1)
    if count == 0:
        return text, 0
    out.append(text[frm:])
    return "".join(out), count


def redact_text(text):
    """derm's redactor (redact.ts `redactText`), in the same order."""
    out, count = _quoted(text)
    out, n = _bare(out)
    count += n
    for shape in TOKEN_SHAPES:
        out, n = shape.subn(REDACTED, out)
        count += n
    out, n = _pem(out)
    return out, count + n


def scrub_text(text, secrets):
    """derm's redactor, then this loop's shapes, then every known secret value."""
    out, count = redact_text(text)
    for shape in LOOP_SHAPES:
        out, n = shape.subn(REDACTED, out)
        count += n
    for s in secrets:
        if s and len(s) >= 8 and s in out:
            count += out.count(s)
            out = out.replace(s, REDACTED)
    return out, count


def _is_text(data):
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


TOKEN_CHARS = re.compile(r"^[A-Za-z0-9_\-./+=:~]+")


def _cut_head(text, secrets):
    """The tail of a log after a cut. Its first line may start inside a token
    the patterns no longer match, so that line is dropped when another line
    follows it; otherwise the leading run of token characters is. Any end of
    a known secret (8 or more characters) at the start of what is kept is
    removed too (the re-review's RR-9)."""
    first, nl, rest = text.partition("\n")
    if nl and rest.strip():
        out = rest
    else:
        out = TOKEN_CHARS.sub("", first) + nl + rest
    for sec in secrets or []:
        for k in range(len(sec) - 1, 7, -1):
            if out.startswith(sec[-k:]):
                out = "[cut]" + out[k:]
                break
    return out


def scrub_tree(root, secrets, max_bytes=8 * 1024 * 1024):
    """Scrubs every text file under root in place. Links, special files,
    binary files and files over max_bytes are removed, never followed or kept."""
    root = Path(root)
    report = {"files": 0, "redactions": 0, "dropped": []}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in list(dirnames):
            p = Path(dirpath) / name
            if p.is_symlink():
                p.unlink()
                report["dropped"].append(str(p.relative_to(root)))
                dirnames.remove(name)
        for name in filenames:
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                p.unlink()
                report["dropped"].append(rel)
                continue
            # A log keeps its last max_bytes, and a bad byte is replaced, so
            # triage still sees how a step ended (the review's finding 19).
            is_log = name.endswith((".log", ".txt", ".json", ".jsonl"))
            if st.st_size > max_bytes and not is_log:
                p.unlink()
                report["dropped"].append(rel)
                continue
            with open(p, "rb") as f:
                if st.st_size > max_bytes:
                    f.seek(st.st_size - max_bytes)
                data = f.read(max_bytes)
            cut = st.st_size > max_bytes
            if is_log:
                text = data.replace(b"\0", b"").decode("utf-8", errors="replace")
                if cut:
                    text = "[cut: the first %d bytes were dropped]\n" % (st.st_size - max_bytes) + _cut_head(text, secrets)
            elif not _is_text(data):
                p.unlink()
                report["dropped"].append(rel)
                continue
            else:
                text = data.decode("utf-8")
            out, n = scrub_text(text, secrets)
            if n or cut or is_log:
                p.write_text(out)
            report["files"] += 1
            report["redactions"] += n
    report["dropped"].sort()
    return report
