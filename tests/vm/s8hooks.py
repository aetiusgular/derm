"""Step s8hooks: does a hook, a unit or a link in this VM lead to a derm in a
Cargo build folder? derm's test-home guard (S-8) stops such a debug derm, and a
hook that stops blocks every call (Tony, 8 Dec 2026).

Reads the harnesses' settings, hooks and plugins of every user, every account
and every project home, /etc's, the systemd units, and the links named derm* on
PATH. Prints the file's path and the derm path it names, nothing else of it.
No sign-in file is opened, and nothing is written. Not seen: a
relative path, one with a space or another odd letter in it, one glued to an
option's letter (-c/srv/...), or one put together when the hook runs.
"""

import glob
import os
import pwd
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from store_watch import plain  # noqa: E402

IN_HOME = (".claude", ".claude.json", ".mcp.json", ".codex", ".pi", ".gemini", ".cursor", ".copilot", ".config/opencode",
           ".config/goose", ".config/crush", ".config/systemd")
IN_ETC = ("etc/claude-code", "etc/codex", "etc/derm", "etc/systemd", "usr/lib/systemd/system", "usr/lib/systemd/user",
          "usr/local/lib/derm")
KINDS = {"", ".json", ".jsonc", ".toml", ".yaml", ".yml", ".sh", ".bash", ".zsh", ".fish", ".py", ".js", ".mjs", ".cjs", ".ts",
         ".service", ".timer", ".socket", ".path", ".conf"}
# Straight below a harness's own folder: histories, not settings. Nothing
# deeper, since plugins keep their hooks in folders of any name (F-2).
SKIP = {"sessions", "file-history", "shell-snapshots", "log", "logs"}
SECRET = {".credentials.json", "auth.json", "oauth_creds.json", "secrets.yaml"}
NAME = re.compile(r"/derm[a-z-]*(?![\w./-])")
HOME = r"(~|\$HOME|\$\{HOME\}|%h)"
LETTER = re.compile(r"[\w.@+/-]")
MOST, LONGEST = 64 << 20, 4096


def named(text):
    """The paths that end in derm*. Plain path letters only, so no text beside
    the path is printed with it. A relative path is none (F-7): derm's own
    tests name `target/debug/derm`. One after a variable, `~name` or
    a systemd specifier (`%h`, F-8) counts."""
    for m in NAME.finditer(text):
        i, least = m.start(), max(0, m.start() - LONGEST)
        while i > least and LETTER.match(text[i - 1]):
            i -= 1
        start, i = i, text.index("/", i)
        lead, before = text[start:i], text[max(0, start - 1):start]
        if re.search(r"[\w.]$", lead) and before not in ("$", "~") and not (least and start == least):
            # "\n/srv/..." in JSON, and "%h/..." in a unit.
            if not re.fullmatch(r"\\([nrt]|u[0-9a-fA-F]{4})|%[A-Za-z]", before + lead):
                continue
        home = re.search(HOME + "$", text[max(0, i - 7):i])
        yield (home[0] if home else "") + text[i:m.end()]


def in_build(path):
    """Cargo keeps `.cargo-lock` in the profile's folder: beside derm, or one up
    (deps). A path that is gone is judged by its text."""
    real = os.path.realpath(path)
    up = [os.path.dirname(real), os.path.dirname(os.path.dirname(real))]
    gone = re.search(r"/(debug|release)/(deps/)?derm", path + "\n" + real)
    return gone is not None or any(os.path.lexists(d + "/.cargo-lock") for d in up)


def sign_in(path):
    """In a sign-in store, or a sign-in file, also through a link."""
    real = os.path.realpath(path)
    return "signin" in real.split("/") or bool({os.path.basename(path), os.path.basename(real)} & SECRET)


def files(top, unread):
    """The settings and scripts at or below `top`. A linked folder is followed,
    each real folder once; one that leads to / or the kernel's is not read."""
    if sign_in(top):
        return
    if os.path.isfile(top):
        yield top
    been = set()
    for at, dirs, names in os.walk(top, followlinks=True, onerror=lambda e: os.path.isdir(e.filename) and unread.add(e.filename)):
        real = os.path.realpath(at)
        if real in been or real == "/" or real.split("/")[1] in ("proc", "sys", "dev"):
            if real not in been:
                unread.add(at)
            dirs[:] = []
            continue
        been.add(real)
        dirs[:] = sorted(d for d in dirs if not (at == top and d in SKIP) and not sign_in(f"{at}/{d}"))
        for n in names:
            f = f"{at}/{n}"
            if os.path.splitext(n)[1] in KINDS and os.path.isfile(f) and not sign_in(f):
                yield f


def text(path, unread):
    """A program (ELF) is no settings file; a longer file counts as not read."""
    try:
        with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
            data = f.read(MOST + 1) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else b""
    except OSError:
        data = None
    if data is None or len(data) > MOST and not data.startswith(b"\x7fELF"):
        unread.add(path)
    return "" if data is None or data.startswith(b"\x7fELF") else data.decode("utf-8", "replace")


def homes(root="/"):
    """The homes of users, accounts and projects."""
    out = {p.pw_dir for p in pwd.getpwall() if p.pw_dir.startswith("/") and p.pw_dir != "/"}
    out = {root + h.lstrip("/") for h in out} | set(glob.glob(root + "home/*")) | {root + "root"}
    agents = root + "var/lib/derm/agents/*"
    return sorted(h for h in out | set(glob.glob(agents)) | set(glob.glob(agents + "/projects/*/home")) if os.path.isdir(h))


def find(root="/", path=None):
    """[(file, derm path)], how many files and links, and those not read."""
    found, seen, unread = set(), 0, set()
    all_homes = homes(root)
    tops = [(h, f"{h}/{x}") for h in all_homes for x in IN_HOME] + [("", root + x) for x in IN_ETC]
    for home, top in tops:
        for f in files(top, unread):
            seen += 1
            for m in named(text(f, unread)):
                if in_build(re.sub("^" + HOME, lambda _, h=home: h, m)):
                    found.add((f, m))
    dirs = (path or "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(":")
    for d in {*dirs, *(h + x for h in all_homes for x in ("/.local/bin", "/bin", "/.cargo/bin"))}:
        for f in glob.glob(d + "/derm*"):
            seen += 1
            if os.path.islink(f) and in_build(f):
                found.add((f, os.path.realpath(f)))
    return sorted(found), seen, sorted(unread)


def main():
    found, seen, unread = find()
    for f, derm in found:
        print(f"  {plain(f, 200)} -> {plain(derm, 200)}")
    for f in unread[:40]:
        print(f"  not read: {plain(f, 200)}")
    if found or unread or not seen:
        print(f"FAIL: {len(found)} of {seen} files and links lead to a derm in a build folder; {len(unread)} not read")
        return 1
    print(f"PASS: none of {seen} files and links leads to a derm in a build folder")
    return 0


if __name__ == "__main__":
    sys.exit(main())
