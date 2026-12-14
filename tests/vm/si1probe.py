"""The parsers of the VM step si1probe (docs si1_signin_research.md section 6,
review rounds 1 to 4), run as root by steps/si1probe.sh:

    si1probe.py extract <status.strace> <out> <cfg>
    si1probe.py trace <file.strace> <verb|->
    si1probe.py verdict <status> <logout> <login> <flag_ran> <project_ran> <f2live_ran> <f2_ran> <f2_project> <l1>
    si1probe.py harness <file.strace> <tmp> <program> <words>...
    si1probe.py optwords                    (a count of stdin's option errors)
    si1probe.py tmp <path> <uid>
    si1probe.py store <codex store> <uid>
    si1probe.py cleanup <inv.before> <inv.after> <account home> <uid> <start>
    si1probe.py hashes <root>...            (JSON {path: sha256} on stdout)
    si1probe.py changed <hashes.json> <root>...

Each verb is `<helper_ran>,<execve_with_helper>,<started>`. The strace files
are in the form `strace -f -qq -o` writes them: each line starts with its
pid. tests/auto/test_steps_si1.py gives these functions sample lines.
"""

import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import stat
import sys

sys.dont_write_bytecode = True

MARKER = "si1probe"
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
PID = re.compile(r"^(\d+) ")
OK = re.compile(r"\)\s+= 0$")
CHANGED = re.compile(r"<pid changed to (\d+) \.\.\.>$")
SUPERSEDED = re.compile(r"\+\+\+ superseded by execve in pid (\d+) \+\+\+$")


def unquote(text):
    return text.encode("latin1").decode("unicode_escape")


def harness_start(lines, program, words):
    """R4-L1, L-R7-1: (line index, pid, call line) of the first successful
    exec of a program named `program` (or `program`.exe) whose argv ends
    with `words`, or None. The forms strace 6.8 writes
    (test_steps_si1.py RealStrace): the result on the call's own line,
    padded to its column (`)  = 0`); the call split (`<unfinished ...>`)
    and its pid's `<... execve resumed>` line; a non-leader thread's call
    marked `<pid changed to N ...>`, resumed under N; and a thread's split
    call resumed under the leader N that strace names in `N +++ superseded
    by execve in pid <thread> +++`. The pid is the one that called."""
    tail = ", ".join(f'"{re.escape(w)}"' for w in words)
    call = re.compile(rf'execve\("[^"]*/{re.escape(program)}(\.exe)?", \[.*{tail}\]')
    waiting = {}
    for i, line in enumerate(lines):
        line = line.rstrip("\n")
        pid = PID.match(line)
        who = pid[1] if pid else ""
        if call.search(line):
            here = (i, who, line)
            if OK.search(line):
                return here
            changed = CHANGED.search(line)
            if changed:
                waiting[changed[1]] = here
            elif line.endswith("<unfinished ...>"):
                waiting[who] = here
            continue
        gone = SUPERSEDED.search(line)
        if gone and gone[1] in waiting:
            waiting[who] = waiting[gone[1]]
            continue
        if who in waiting and "<... execve resumed>" in line:
            if OK.search(line):
                return waiting[who]
            del waiting[who]
    return None


def started(lines, verb):
    """Whether claude started for `auth <verb>` (R4-L1, L-R7-1)."""
    return harness_start(lines, "claude", ["auth", verb]) is not None


CHDIR = re.compile(r'^(\d+)\s+chdir\("((?:[^"\\]|\\.)*)"\)\s+= 0$')
FCHDIR = re.compile(r"^(\d+)\s+fchdir\(\d+\)\s+= 0$")


def start_dir(lines, index, pid):
    """The folder pid `pid` last changed to with success before line
    `index`: a chdir's path, "(fchdir)", or None when it made none."""
    for line in reversed(lines[:index]):
        line = line.rstrip("\n")
        m = CHDIR.match(line)
        if m and m[1] == pid:
            return unquote(m[2])
        m = FCHDIR.match(line)
        if m and m[1] == pid:
            return "(fchdir)"
    return None


def env_of(line):
    """The environment of an execve line strace wrote with -v."""
    rest = line.split("execve(", 1)[1].partition("], [")[2]
    return dict(e.split("=", 1) for e in (unquote(x) for x in QUOTED.findall(rest)) if "=" in e)


def harness_check(lines, program, words, tmp):
    """L1 of the SI-1 build review (eff60a77): the harness derm started
    (the first exec: npm's wrapper starts its own child) started in `/` by
    a chdir in its own process, with TMPDIR and CLAUDE_CODE_TMPDIR at
    `tmp`. "ok: ...", "finding: ..." or "not settled: ...". Needs -v."""
    name = f"{program} {' '.join(words)}"
    st = harness_start(lines, program, words)
    if st is None:
        return f"not settled: {name}: {program} never started"
    i, pid, line = st
    problems = []
    d = start_dir(lines, i, pid)
    if d != "/":
        problems.append(f"started in {d or 'a folder its process never changed to'}, not /")
    env = env_of(line)
    for k in ("TMPDIR", "CLAUDE_CODE_TMPDIR"):
        if env.get(k) != tmp:
            problems.append(f"{k} is {env[k] if k in env else 'not set'}, not {tmp}")
    if problems:
        return f"finding: {name}: " + "; ".join(problems)
    return f"ok: {name} started in / with TMPDIR and CLAUDE_CODE_TMPDIR at {tmp}"


OPTION_ERROR = re.compile(r"unknown option|unexpected argument|unrecognized (option|argument)|^\s*usage:",
                          re.IGNORECASE | re.MULTILINE)


def option_errors(text):
    """L1: the lines of a verb's output with an unknown-option or usage
    error (Commander's, clap's, a usage line)."""
    return sum(1 for x in text.splitlines() if OPTION_ERROR.search(x))


def tmp_check(path, uid):
    """L1: <home>/signin/.tmp is a folder, not a link, 0700, uid's."""
    try:
        st = os.lstat(path)
    except OSError as e:
        return f"finding: {path} is not there ({e.strerror})"
    mode = stat.S_IMODE(st.st_mode)
    problems = []
    if not stat.S_ISDIR(st.st_mode):
        problems.append("not a folder" + (" (a link)" if stat.S_ISLNK(st.st_mode) else ""))
    if st.st_uid != uid:
        problems.append(f"owner uid {st.st_uid}, not the account's")
    if mode != 0o700:
        problems.append(f"mode {mode:04o}, not 0700")
    if problems:
        return f"finding: {path}: " + "; ".join(problems)
    return f"ok: {path} is a folder, 0700, the account's"


def owner(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def store_check(path, uid, os_name):
    """L1, F1 of eff60a77 (setup.rs:696-751): the Codex store's listing,
    `<kind> <mode> <owner> <name>` with no size or content, one level into
    log and tmp, and a finding for each name off the allow-list, a link, a
    wrong kind or another owner. (["no store"], []) when there is none."""
    if not os.path.lexists(path):
        return ["no store"], []
    allowed = {"": ({"auth.json", "auth.lock", "auth.json.lock"}, {"log", "tmp"}),
               "log": ({"codex-login.log"}, set()), "tmp": (set(), {f"arg0-{os_name}"})}
    listing, findings, inner = [], [], []
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        return [], [f"{path} is not a folder"]
    for level in ("", "log", "tmp"):
        if level and level not in inner:
            continue
        files, dirs = allowed[level]
        folder = os.path.join(path, level) if level else path
        for name in sorted(os.listdir(folder)):
            rel = f"{level}/{name}" if level else name
            st = os.lstat(os.path.join(folder, name))
            kind = "l" if stat.S_ISLNK(st.st_mode) else "d" if stat.S_ISDIR(st.st_mode) else \
                "-" if stat.S_ISREG(st.st_mode) else "?"
            listing.append(f"{kind} {stat.S_IMODE(st.st_mode):04o} {owner(st.st_uid)} {rel}")
            if name not in files and name not in dirs:
                findings.append(f"{rel} is off F1's allow-list")
            elif kind == "l":
                findings.append(f"{rel} is a link")
            elif kind != ("-" if name in files else "d"):
                findings.append(f"{rel} is not a {'regular file' if name in files else 'folder'}")
            elif st.st_uid != uid:
                findings.append(f"{rel} has owner {owner(st.st_uid)}, not the account")
            elif not level and name in dirs:
                inner.append(name)
    return listing, findings


def combine(m1, l1):
    """The step's answer: M1's verdict first, then L1's findings, then an
    L1 check that could not be made. `l1` is the lines "ok: ...",
    "finding: ..." and "not settled: ..."; none at all settles nothing."""
    code, msg = m1
    findings = [x[len("finding: "):] for x in l1 if x.startswith("finding: ")]
    unsettled = [x[len("not settled: "):] for x in l1 if x.startswith("not settled: ")]
    if code:
        return 1, msg + ("; L1: " + "; ".join(findings) if findings else "")
    if not l1:
        return 1, "NOT SETTLED (L1): no L1 check ran"
    if findings:
        return 1, "L1: " + "; ".join(findings)
    if unsettled:
        return 1, "NOT SETTLED (L1): " + "; ".join(unsettled)
    return 0, msg + f"; L1: {len(l1)} checks held (each harness started in / with its private temp folder, no " \
                    "option error, .tmp 0700 the account's, the Codex store within F1's list)"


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


def hashes(roots):
    """L-R7-3: {path: sha256} of each regular file under `roots`, on each
    root's own file system (find -xdev's), no link followed: what the
    clean-up cannot restore is at least seen."""
    out = {}
    for root in roots:
        dev = os.lstat(root).st_dev
        for top, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if os.lstat(os.path.join(top, d)).st_dev == dev]
            for name in files:
                p = os.path.join(top, name)
                try:
                    st = os.lstat(p)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as f:
                        out[p] = hashlib.file_digest(f, "sha256").hexdigest()
                except OSError:
                    continue
    return out


def changed(before, after):
    """(rewritten, gone): the paths of `before` whose sha256 differs in
    `after`, and those missing from it. Paths new in `after` are not here."""
    rewritten = sorted(p for p in before if p in after and after[p] != before[p])
    return rewritten, sorted(p for p in before if p not in after)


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
        flag, project, live, f2, f2p, l1 = argv[4:10]
        m1 = verdict(verbs, flag, int(project), int(live), int(f2), int(f2p))
        try:
            with open(l1) as f:
                lines = [x for x in f.read().splitlines() if x]
        except OSError:
            lines = []
        code, msg = combine(m1, lines)
        print(msg)
        return code
    if what == "harness":
        path, tmp, program, words = argv[1], argv[2], argv[3], argv[4:]
        try:
            with open(path, encoding="latin1") as f:
                lines = f.read().splitlines()
        except OSError:
            print(f"not settled: {program} {' '.join(words)}: no trace")
            return 0
        print(harness_check(lines, program, words, tmp))
        return 0
    if what == "optwords":
        # The verb's output, read as it comes and never kept: a cut-off
        # device login prints a sign-in code. Stopped (SIGTERM), it still
        # prints its count.
        n = [0]

        def stop(*_):
            print(n[0], flush=True)
            os._exit(0)

        signal.signal(signal.SIGTERM, stop)
        for raw in sys.stdin.buffer:
            n[0] += option_errors(raw.decode("utf-8", "replace"))
        stop()
    if what == "tmp":
        print(tmp_check(argv[1], int(argv[2])))
        return 0
    if what == "store":
        os_name = "linux" if sys.platform.startswith("linux") else sys.platform
        listing, findings = store_check(argv[1], int(argv[2]), os_name)
        for x in listing:
            print(x)
        for x in findings:
            print("finding: " + x)
        return 0
    if what == "hashes":
        json.dump(hashes(argv[1:]), sys.stdout, indent=0, sort_keys=True)
        return 0
    if what == "changed":
        with open(argv[1]) as f:
            before = json.load(f)
        after = hashes(argv[2:])
        rewritten, gone = changed(before, after)
        for p in rewritten:
            print(f"rewritten {p} sha256 {before[p]} -> {after[p]}")
        for p in gone:
            print(f"gone {p} sha256 {before[p]}")
        print(f"of {len(before)} files there before: rewritten={len(rewritten)} gone={len(gone)}; none restored")
        return 0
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
