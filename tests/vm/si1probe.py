"""The parsers of the VM step si1probe (docs si1_signin_research.md section 6,
review rounds 1 to 4), run as root by steps/si1probe.sh:

    si1probe.py extract <status.strace> <out> <cfg>
    si1probe.py trace <file.strace> <verb|->
    si1probe.py verdict <status> <logout> <login> <flag_ran> <project_ran> <f2live_ran> <f2_ran> <f2_project>
    si1probe.py cleanup <inv.before> <inv.after> <account home> <uid> <start>

Each verb is `<helper_ran>,<execve_with_helper>,<started>`. The strace files
are in the form `strace -f -qq -o` writes them: each line starts with its
pid. tests/auto/test_steps_si1.py gives these functions sample lines.
"""

import json
import os
import re
import shutil
import sys

sys.dont_write_bytecode = True

MARKER = "si1probe"
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
PID = re.compile(r"^(\d+) ")


def unquote(text):
    return text.encode("latin1").decode("unicode_escape")


def started(lines, verb):
    """R4-L1: whether a program named claude (or claude.exe) was exec'd with
    an argv ending `"auth", "<verb>"`, and the exec succeeded: `= 0` on the
    same line, or, when strace split the call (`<unfinished ...>`), on the
    same pid's `<... execve resumed>` line."""
    call = re.compile(rf'execve\("[^"]*/claude(\.exe)?", \[.*"auth", "{re.escape(verb)}"\]')
    waiting = set()
    for line in lines:
        line = line.rstrip("\n")
        pid = PID.match(line)
        who = pid[1] if pid else ""
        if call.search(line):
            if line.endswith(") = 0"):
                return True
            if line.endswith("<unfinished ...>"):
                waiting.add(who)
            continue
        if who in waiting and "<... execve resumed>" in line:
            if line.endswith(") = 0"):
                return True
            waiting.discard(who)
    return False


def trace(lines, verb):
    """The counts the step logs for one strace file: execve lines naming
    the marker, and for a verb whether claude started, successful chdir
    calls away from /tmp, and fchdir calls (shown, not judged: R3-N1)."""
    lines = list(lines)
    out = {"execve_with_helper": sum(1 for x in lines if MARKER in x and "execve(" in x),
           "started": "-", "away": "-", "fchdir": "-"}
    if verb:
        out["started"] = "yes" if started(lines, verb) else "no"
        out["away"] = sum(1 for x in lines if re.search(r' chdir\("', x) and ' chdir("/tmp")' not in x
                          and x.rstrip("\n").endswith(" = 0"))
        out["fchdir"] = sum(1 for x in lines if " fchdir(" in x)
    return out


def extract(src, out, cfg):
    """From the status trace (strace -v): derm's own sign-in line for Claude
    Code and its Landlock spec, written as the three domain controls' argv
    (NUL-separated), `spec` and `claude.path` in `out`. False when the
    trace holds no such line."""
    with open(src, encoding="latin1") as f:
        lines = f.readlines()
    for line in lines:
        if "execve(" not in line or '"landlock"' not in line:
            continue
        head, _, rest = line.split("execve(", 1)[1].partition("], [")
        argv = [unquote(x) for x in QUOTED.findall(head)][1:]
        env = [unquote(x) for x in QUOTED.findall(rest)]
        spec = [e.split("=", 1)[1] for e in env if e.startswith("DERM_LANDLOCK_SPEC=")]
        if len(argv) < 6 or argv[1] != "landlock" or argv[-2:] != ["auth", "status"] or not spec \
                or "/usr/bin/env" not in argv:
            continue
        i = argv.index("/usr/bin/env") + 1
        while i < len(argv) and "=" in argv[i] and not argv[i].startswith("/"):
            i += 1
        if i >= len(argv) or not argv[i].split("/")[-1].startswith("claude") or "--settings" not in argv:
            continue
        base = argv[:i] + ["ANTHROPIC_BASE_URL=http://127.0.0.1:9", "CLAUDE_CONFIG_DIR=" + cfg] + argv[i:-2]
        p = i + 2  # the program's place in base
        f2 = base[: p + 1] + ["--setting-sources="] + base[p + 1:]
        live = list(f2)
        k = live.index("--settings") + 1
        block = json.loads(live[k])
        block["apiKeyHelper"] = "id -u >> /tmp/si1probe.live; echo si1probe-not-a-key"
        live[k] = json.dumps(block)
        runs = {"project": base + ["-p", "x"], "f2": f2 + ["-p", "x"], "f2live": live + ["-p", "x"]}
        for name, a in runs.items():
            with open(os.path.join(out, name + ".argv"), "wb") as fh:
                fh.write(b"\0".join(x.encode() for x in a) + b"\0")
        with open(os.path.join(out, "spec"), "w") as fh:
            fh.write(spec[0])
        with open(os.path.join(out, "claude.path"), "w") as fh:
            fh.write(argv[i])
        return True
    return False


def verdict(verbs, flag_ran, project_ran, f2live_ran, f2_ran, f2_project):
    """(exit code, message): the verbs first, then the controls."""
    if any(n or x for n, x, _ in verbs.values()):
        return 1, "a sign-in verb ran the planted project apiKeyHelper (M1 reachable)"
    never = [v for v, (_, _, s) in verbs.items() if s != "yes"]
    if never:
        return 1, f"NOT SETTLED: {' '.join(never)} never started claude"
    if flag_ran != "yes":
        return 1, "NOT SETTLED: a helper given by --settings did not run"
    if not project_ran:
        return 1, "NOT SETTLED: claude in the sign-in's domain did not run the planted /tmp helper, so the verbs' " \
                  "result says nothing"
    if not f2live_ran:
        return 1, "NOT SETTLED: with --setting-sources= claude did not reach a --settings helper, so control-f2 says nothing"
    if f2_ran or f2_project:
        return 1, "--setting-sources= did not stop the planted helper (F2 does not hold)"
    return 0, "no sign-in verb ran the planted helper and each started claude; in the sign-in's domain it runs " \
              "without F2 and not with it"


def select(added, home, uid, start, stat):
    """R4-L2: the new paths to remove. Under the account home, every one; in
    /tmp, one the account owns whose ctime is at or after the step's start
    (`stat(path)` gives (uid, ctime), or None when it is gone). Only the
    top-most: a path inside one already chosen is skipped."""
    chosen = []
    for p in sorted(set(added)):
        if not p:
            continue
        if not p.startswith(home.rstrip("/") + "/"):
            st = stat(p)
            if st is None or st[0] != uid or st[1] < start:
                continue
        if any(p.startswith(c.rstrip("/") + "/") for c in chosen):
            continue
        chosen.append(p)
    return chosen


def remove(paths):
    """Removes each path that is there, a folder with what it holds; a link
    is removed, not followed. Counts only the paths that were there."""
    n = 0
    for p in paths:
        if not os.path.lexists(p):
            continue
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.unlink(p)
            n += 1
        except OSError:
            pass
    return n


def lstat(p):
    try:
        st = os.lstat(p)
    except OSError:
        return None
    return st.st_uid, st.st_ctime


def main(argv):
    what = argv[0]
    if what == "extract":
        return 0 if extract(*argv[1:4]) else 1
    if what == "trace":
        with open(argv[1], encoding="latin1") as f:
            t = trace(f, None if argv[2] == "-" else argv[2])
        print(t["execve_with_helper"], t["started"], t["away"], t["fchdir"])
        return 0
    if what == "verdict":
        verbs = {}
        for name, v in zip(("status", "logout", "login"), argv[1:4], strict=True):
            n, x, s = v.split(",")
            verbs[name] = (int(n), int(x), s)
        flag, project, live, f2, f2p = argv[4:9]
        code, msg = verdict(verbs, flag, int(project), int(live), int(f2), int(f2p))
        print(msg)
        return code
    if what == "cleanup":
        before, after, home, uid, start = argv[1:6]
        with open(before) as f:
            old = set(f.read().splitlines())
        with open(after) as f:
            new = [p for p in f.read().splitlines() if p not in old]
        print(remove(select(new, home, int(uid), float(start), lstat)))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
