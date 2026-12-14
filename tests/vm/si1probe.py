"""The parsers of the VM step si1probe (docs si1_signin_research.md section 6,
review rounds 1 to 4), run as root by steps/si1probe.sh:

    si1probe.py extract <status.strace> <out> <cfg>
    si1probe.py trace <file.strace> <verb|->
    si1probe.py verdict <status> <logout> <login> <flag_ran> <project_ran> <f2live_ran> <f2_ran> <f2_project> <l1>
    si1probe.py harness <file.strace> <tmp> <program> <words>...
    si1probe.py verbout <said.json>         (stdin: a verb's output; only its summary is written)
    si1probe.py judge <name> <status|logout|login> <exit> <said.json>
    si1probe.py hits <file.strace> <file.hits>
    si1probe.py ctlout <said.json>          (stdin: a control's output; only its class counts are written)
    si1probe.py ctlline <ctl.strace> <claude.path> <name.argv> <spec.signin_tmp> <said.json>
    si1probe.py tmp <path> <uid>
    si1probe.py store <codex store> <uid> <when>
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
            moved = CHANGED.search(line)
            if moved:
                waiting[moved[1]] = here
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


CHDIR = re.compile(r'^(\d+)\s+chdir\("((?:[^"\\]|\\.)*)"(?:\)\s+= (-?\d+).*| <unfinished \.\.\.>)$')
FCHDIR = re.compile(r"^(\d+)\s+fchdir\(\d+(?:\)\s+= (-?\d+).*| <unfinished \.\.\.>)$")
DIR_RESUMED = re.compile(r"^(\d+)\s+<\.\.\. f?chdir resumed>\)\s+= (-?\d+)")


def start_dir(lines, index, pid):
    """The folder pid `pid` last changed to with success before line
    `index`: a chdir's path, "(fchdir)", or None when it made none. A call
    strace split (`<unfinished ...>`) counts when the same pid's
    `<... chdir resumed>` line says 0 (L-R8-1)."""
    now, pending = None, None
    for line in lines[:index]:
        line = line.rstrip("\n")
        m = CHDIR.match(line)
        if m and m[1] == pid:
            if m[3] is None:
                pending = unquote(m[2])
            elif m[3] == "0":
                now = unquote(m[2])
            continue
        m = FCHDIR.match(line)
        if m and m[1] == pid:
            if m[2] is None:
                pending = "(fchdir)"
            elif m[2] == "0":
                now = "(fchdir)"
            continue
        m = DIR_RESUMED.match(line)
        if m and m[1] == pid and pending is not None:
            if m[2] == "0":
                now = pending
            pending = None
    return now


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
            # No value is shown: the environment is never kept (L-R8-3).
            problems.append(f"{k} is {'not ' + tmp if k in env else 'not set'}")
    if problems:
        return f"finding: {name}: " + "; ".join(problems)
    return f"ok: {name} started in / with TMPDIR and CLAUDE_CODE_TMPDIR at {tmp}"


OPTION_ERROR = re.compile(r"unknown option|unexpected argument|unrecognized (option|argument)|^\s*usage:",
                          re.IGNORECASE | re.MULTILINE)


def option_errors(text):
    """L1: the lines of a verb's output with an unknown-option or usage
    error (Commander's, clap's, a usage line)."""
    return sum(1 for x in text.splitlines() if OPTION_ERROR.search(x))


EXEC_END = re.compile(r"(\)\s+= -?\d+(?: [A-Z0-9]+ \([^()]*\))?| <unfinished \.\.\.>)$")


def hits(lines):
    """L-R8-3: the trace lines the step keeps (`*.hits`): those naming the
    marker and the chdir lines. With -v an execve line holds the
    environment, and with it the sign-in tunnel's proxy credential
    (agents/mod.rs:1836-1846), so each one is cut before its environment
    (`[...]`); one with no environment shown (`/* N vars */`) is kept as it
    is, and one that cannot be cut is not kept."""
    out = []
    for line in lines:
        line = line.rstrip("\n")
        if "execve(" in line:
            if MARKER not in line:
                continue
            head, sep, _ = line.partition("], [")
            end = EXEC_END.search(line)
            if sep and end:
                out.append(f"{head}], [...]{end[1]}")
            elif not sep and NO_ENV.search(line):
                out.append(line)
            continue
        if MARKER in line or "chdir(" in line or "chdir resumed>" in line:
            out.append(line)
    return out


NO_ENV = re.compile(r"\], 0x[0-9a-f]+ /\* \d+ vars? \*/")
CURSOR_RIGHT = re.compile(r"\x1b\[\d*C")
ANSI = re.compile(r"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])")
# M-R8-1: the line a login draws when its prompt is reached: Codex
# 0.167.2's device prompt (login/src/device_code_auth.rs:148-163) and
# Claude Code 2.1.322's paste prompt (its binary). Counted, never kept.
PROMPTS = ("Enter this one-time code", "Paste code here")
# L-R9-1: a login whose request to the sign-in host failed: Codex 0.167.2's
# own lines (cli/src/login.rs:196-206 `finish_login`, with reqwest's "error
# sending request" or device_code_auth.rs's "device code request failed")
# and derm's tunnel lines after a sign-in (agents/mod.rs at eff60a77).
# Counted, never kept.
NETWORK = re.compile(r"Error logging in: (error sending request|device code request failed)|^the tunnel could "
                     r"not reach |^the tunnel refused: |the sign-in's tunnel did not open")
# derm's status line for each harness (agents/mod.rs:1288-1297 at eff60a77)
# and the words status_words gives it (:1536-1600).
STATUS_LINE = re.compile(r"^\s+(claude-code|codex) mode .*; (?:claude auth status|codex login status): (.*)$")
STATUS_WORD = re.compile(r"^(not signed in|signed in( \((claude\.ai|api_key|oauth_token|api_key_helper|third_party|"
                         r"ChatGPT|personal access token|access token|Amazon Bedrock|API key|workload identity)\))?|"
                         r"unknown \(exit (-?\d+|none)\)|no answer in \d+ s)$")


def word(text):
    """derm's own status word, or "not run" or "other": nothing else of
    what follows the colon is kept."""
    text = text.strip()
    if STATUS_WORD.match(text):
        return text
    return "not run" if text.startswith("not run (") else "other"


def summary(lines):
    """M-R8-1: all the step keeps of a verb's output: its option-error and
    prompt-line counts, and derm's status word for each harness."""
    out = {"errors": 0, "prompts": 0, "network": 0, "claude-code": None, "codex": None}
    for raw in lines:
        # A cursor move right is a gap between words, as Ink draws them.
        text = ANSI.sub("", CURSOR_RIGHT.sub(" ", raw))
        for line in text.replace("\r", "\n").split("\n"):
            out["errors"] += option_errors(line)
            flat = "".join(line.split())
            out["prompts"] += any("".join(p.split()) in flat for p in PROMPTS)
            out["network"] += bool(NETWORK.search(line.strip()))
            m = STATUS_LINE.match(line)
            if m:
                out[m[1]] = word(m[2])
    return out


def judge(name, kind, rc, said):
    """M-R8-1: the L1 lines for one verb from its summary and exit. status:
    derm's "not signed in" for both harnesses; logout: exit 0; login: its
    prompt drawn. Each one also printed no option error."""
    if said is None:
        out = [f"not settled: {name}: its output was not counted"]
        said = {"errors": 0, "prompts": 0, "network": 0, "claude-code": None, "codex": None}
    elif said["errors"]:
        out = [f"finding: {name} printed {said['errors']} unknown-option or usage error lines"]
    else:
        out = [f"ok: {name} printed no unknown-option or usage error"]
    if kind == "status":
        for h in ("claude-code", "codex"):
            w = said.get(h)
            if w == "not signed in":
                out.append(f"ok: {name}: derm says {h} not signed in, so the harness ran and answered")
            elif w == "unknown (exit 126)":
                # L-R9-2: derm landlock's own refusal, before the harness
                # ran; the store's and .tmp's checks give its findings.
                out.append(f"not settled: {name}: derm refused to start {h} (exit 126), before the harness ran")
            else:
                out.append(f"finding: {name}: derm says {h} {w or 'nothing'}, not 'not signed in'")
    elif kind == "logout":
        out.append(f"ok: {name} exited 0" if rc == 0 else f"finding: {name} exited {rc}, not 0")
    elif kind == "login":
        if said["prompts"]:
            out.append(f"ok: {name} reached its prompt")
        elif said.get("network"):
            # L-R9-1: the request to the sign-in host failed first.
            out.append(f"not settled: {name}: the request to the sign-in host did not get through (network or "
                       "tunnel), so the prompt says nothing")
        else:
            out.append(f"finding: {name} never reached its prompt")
    return out


# r-20261214-1519: what a control printed, by class only. "auth" is Claude
# Code 2.1.322's no-key words (its binary: "Not logged in", "Please run
# /login", "Invalid API key"); "helper" its apiKeyHelper failure words.
CONTROL_CLASSES = (
    ("option", OPTION_ERROR),
    ("helper", re.compile(r"apiKeyHelper failed|Error getting API key from apiKeyHelper")),
    ("auth", re.compile(r"Not logged in|Please run /login|Invalid API key")),
    ("network", re.compile(r"ECONNREFUSED|Connection refused|Unable to connect|Connection error|fetch failed",
                           re.IGNORECASE)),
)


def control_summary(lines):
    """A control's output as counts per class, and its non-empty lines:
    nothing it printed is kept."""
    out = {name: 0 for name, _ in CONTROL_CLASSES}
    out["lines"] = 0
    for raw in lines:
        for line in ANSI.sub("", raw).replace("\r", "\n").split("\n"):
            if not line.strip():
                continue
            out["lines"] += 1
            for name, pattern in CONTROL_CLASSES:
                out[name] += bool(pattern.search(line))
    return out


def exit_class(said):
    """The first class the control printed, "other" for output of no class,
    "none" for no output."""
    for name, _ in CONTROL_CLASSES:
        if said.get(name):
            return name
    return "other" if said.get("lines") else "none"


def control_line(lines, claude_path, argv_path, had_signin_tmp, said):
    """The count-only line for one control: where its claude started (its
    trace: a chdir's path, "inherited" with none, "-" when it never
    started), its `--setting-sources` words, whether derm's spec held
    signinTmp and so which spec the control used, and its exit class."""
    program = os.path.basename(claude_path).removesuffix(".exe")
    st = harness_start(lines, program, ["-p", "x"])
    # Review round 11's L2: "-" when claude never started, "inherited" when
    # it started with no chdir in its own process before.
    where = "-" if st is None else (start_dir(lines, st[0], st[1]) or "inherited")
    try:
        with open(argv_path, "rb") as f:
            argv = [x.decode("utf-8", "replace") for x in f.read().split(b"\0")]
    except OSError:
        argv = []
    sources = sum(1 for x in argv if x.startswith("--setting-sources"))
    # R12-N2: "unknown" when spec.signin_tmp could not be read.
    used = {"yes": "without_signin_tmp", "no": "as_derms"}.get(had_signin_tmp, "unknown")
    cls = exit_class(said) if said is not None else "uncounted"
    return (f"start_dir={where} setting_sources={sources} spec_had_signin_tmp={had_signin_tmp} spec_used={used} "
            f"exit_class={cls}")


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
            try:
                st = os.lstat(os.path.join(folder, name))
            except FileNotFoundError:
                continue  # gone since the listing: derm skips ENOENT too (L-R8-2)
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
        # r-20261214-1519: at eff60a77 derm's own line holds
        # `--setting-sources=` (F2, agents/mod.rs:1820-1824); control-project
        # must run without it, and f2 and f2live get exactly one.
        words = [x for x in argv[i + 1:-2] if not x.startswith("--setting-sources")]
        base = argv[:i] + ["ANTHROPIC_BASE_URL=http://127.0.0.1:9", "CLAUDE_CONFIG_DIR=" + cfg, argv[i]] + words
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
        # r-20261214-1519: derm's sign-in spec sets signinTmp, so derm
        # landlock starts the harness in `/` (run/landlock/mod.rs:708-709),
        # not in the /tmp the controls plant in. signinTmp changes only that
        # and the .tmp check and TMPDIR / CLAUDE_CODE_TMPDIR (:684-692); no
        # Landlock rule reads it. The controls run the spec without it.
        parsed = json.loads(spec[0])
        had = "signinTmp" in parsed
        parsed.pop("signinTmp", None)
        with open(os.path.join(out, "spec"), "w") as fh:
            fh.write(json.dumps(parsed, separators=(",", ":")) if had else spec[0])
        with open(os.path.join(out, "spec.signin_tmp"), "w") as fh:
            fh.write("yes" if had else "no")
        with open(os.path.join(out, "claude.path"), "w") as fh:
            fh.write(argv[i])
        return True
    return False


def verdict(verbs, flag_ran, project_ran, f2live_ran, f2_ran, f2_project):
    """(exit code, message): the verbs first, then the controls."""
    if any(n or x for n, x, _ in verbs.values()):
        return 1, "a sign-in verb ran the planted project apiKeyHelper (M1 reachable)"
    uncounted = [v for v, (n, _, _) in verbs.items() if n is None]
    if uncounted:
        # R13-L1: a helper count that was not made says nothing either way.
        return 1, "NOT SETTLED: " + "; ".join(f"{v}: helper_ran was not counted" for v in uncounted)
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


def select(added, home, uid, start, stat_of):
    """R4-L2: the new paths to remove. Under the account home, every one; in
    /tmp, one the account owns whose ctime is at or after the step's start
    (`stat_of(path)` gives (uid, ctime), or None when it is gone). Only the
    top-most: a path inside one already chosen is skipped."""
    chosen = []
    for p in sorted(set(added)):
        if not p:
            continue
        if not p.startswith(home.rstrip("/") + "/"):
            st = stat_of(p)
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
            # R12-N1: a count not made ("-", or "" as in r-20261214-1544)
            # is no count: such a verb has no "yes", so it reads as never
            # started, NOT SETTLED.
            n, x, s = v.split(",")
            # R13-L1: a helper_ran not counted is None, never 0.
            verbs[name] = (int(n) if n.isdigit() else None, int(x) if x.isdigit() else 0, s or "-")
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
    if what == "verbout":
        # M-R8-1: the verb's output, read as it comes; only its summary is
        # written. Stopped (SIGTERM), it still writes it.
        said = {"errors": 0, "prompts": 0, "network": 0, "claude-code": None, "codex": None}

        def stop(*_):
            with open(argv[1], "w") as f:
                json.dump(said, f)
            os._exit(0)

        signal.signal(signal.SIGTERM, stop)
        for raw in sys.stdin.buffer:
            one = summary([raw.decode("utf-8", "replace")])
            said["errors"] += one["errors"]
            said["prompts"] += one["prompts"]
            said["network"] += one["network"]
            for h in ("claude-code", "codex"):
                said[h] = one[h] or said[h]
        stop()
    if what == "ctlout":
        # r-20261214-1519: a control's output, counted by class, never kept.
        said = control_summary([])

        def done(*_):
            with open(argv[1], "w") as f:
                json.dump(said, f)
            os._exit(0)

        signal.signal(signal.SIGTERM, done)
        for raw in sys.stdin.buffer:
            one = control_summary([raw.decode("utf-8", "replace")])
            for k in said:
                said[k] += one[k]
        done()
    if what == "ctlline":
        # r-20261214-1544: no name here may shadow a function of this
        # module (`trace` did, so every `trace` call died).
        trace_path, claude_path, argv_path, had_path, said_path = argv[1:6]
        try:
            with open(trace_path, encoding="latin1") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
        try:
            with open(had_path) as f:
                had = f.read().strip()
        except OSError:
            had = "-"
        try:
            with open(said_path) as f:
                said = json.load(f)
        except (OSError, ValueError):
            said = None
        print(control_line(lines, claude_path, argv_path, had, said))
        return 0
    if what == "judge":
        name, kind, rc, path = argv[1:5]
        try:
            with open(path) as f:
                said = json.load(f)
        except (OSError, ValueError):
            said = None
        for line in judge(name, kind, int(rc), said):
            print(line)
        return 0
    if what == "hits":
        with open(argv[1], encoding="latin1") as f:
            kept = hits(f.read().splitlines())
        with open(argv[2], "w", encoding="latin1") as f:
            f.writelines(x + "\n" for x in kept)
        return 0
    if what == "tmp":
        print(tmp_check(argv[1], int(argv[2])))
        return 0
    if what == "store":
        # L-R8-2: the listing, then one L1 line at least: ok, the findings,
        # or not settled.
        os_name = "linux" if sys.platform.startswith("linux") else sys.platform
        path, uid, when = argv[1], int(argv[2]), argv[3]
        try:
            listing, findings = store_check(path, uid, os_name)
        except OSError as e:
            print(f"not settled: codex store {when}: {e.strerror}")
            return 0
        if listing == ["no store"]:
            print(f"not settled: codex store {when}: no store")
            return 0
        for x in listing:
            print("list: " + x)
        for x in findings:
            print(f"finding: codex store {when}: {x}")
        if not findings:
            print(f"ok: codex store {when}: {len(listing)} names, all within F1's allow-list")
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
