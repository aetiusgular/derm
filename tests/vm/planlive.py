"""Step planlive (goal G4, the plan check's route B): does each harness ask its
vendor for the plan when it may reach the hosts an account chat's tunnel
admits, and does the vendor confirm it? No model turn.

G4 v3 (Tony's C52 ruling): with derm's line given (the step gives it), Claude
Code's part is instead derm's own driven Claude Code line on the account, which
C48 must refuse: exit 1, C48's words, no Claude Code process of the account
(`c48`, `c48_judge`). The last line is then V3_LINE. Without derm's line,
Claude Code's route is probed as below, which the tests keep.

Claude Code's plan fetch goes to api.anthropic.com, which derm's account tunnel
does not admit. So as derm stands, Claude Code's verdict cannot be "route B":
at most "route B needs api.anthropic.com", which is Tony's call. This is read
at 2.1.308 (the token refresh takes no plan from platform.claude.com), and the
output says it only while the host list read lacks api.anthropic.com.

A pass shows whether each harness asks its vendor, and which hosts. It shows
nothing about derm's own tunnel: the tunnel here is a stand-in, since derm opens
its own only inside its own commands, which a step cannot add. It keeps derm's
rules as `crates/derm-cli/src/agents/tunnel.rs` writes them: a CONNECT to one of
the hosts an account chat's tunnel admits (`run/harness.rs`
`account_sign_in_hosts`, read from the build under test) on 443 alone, with this
run's proxy credential, to a public address, the bytes passed on unread.

The step must run alone, with no other process using the test store: another
renewal on it would look like this step's.

Each harness gets one verdict (reviews R3-H1, R4-M1, R4-L3):
- "route B": the vendor confirmed the plan, and derm refused no host;
- "route B needs <hosts>": derm refused those hosts (adding them is Tony's call);
- "not settled": anything else, such as a refusal for another reason (not a
  public address, not port 443), named with its reason, or a refusal beside a
  confirm line. No sign is no information.

"Asked the vendor" means a vendor host sent bytes back through the tunnel. It
does not show that the plan was what the harness requested. The vendor's sign:
- Claude Code: its debug file says "profile re-read confirms the stored login
  plan" or "recorded the stored login plan", and never "Failed to fetch oauth
  profile". The reading is V by read at 2.1.308 (the readable copy of its code in
  the Python SDK's bundled binary), V by strings at 2.1.346, and inferred at any
  other version: the output prints which. Byte offsets in 2.1.308:
  `BASE_API_URL` "https://api.anthropic.com" at 239196003; the profile fetch
  `iy`, `GET ${BASE_API_URL}/api/oauth/profile`, at 242036664; a "Failed to
  fetch oauth profile" site at 242036327; "recorded the stored login plan" at
  242050299; "profile re-read confirms the stored login plan" at 242050397. They
  are written by `t`, the debug logger (`function t(e,n={level:"debug"})` at
  239018381); that it reaches the --debug-file file is inferred, not traced.
  Its silent paths (2.1.308, the review's reading):
  - no fetch while the cached profile is under 24 h old (`IWo` at byte
    242048205; `ly=86400000` at byte 242039361);
  - no line once the stored plan's source is sign_in (`VM` at byte 242049908;
    `gJs`, which sets it, at byte 242286499);
  - "Failed to fetch" only when up(r) holds; other errors write no line;
  - `IWo` is not awaited in `init()` (byte 255681017), and `auth status` ends in
    process.exit, so the fetch can be cut off.
- Codex: its stored `auth.json` changed size or time (lstat, no content), which
  Codex 0.167.2 does only after a refresh answer from the server
  (`login/src/auth/manager.rs:1726-1775, 3612-3680`). Not told apart, and said in
  the output: a refresh answer with no new id_token, which leaves the plan the
  old token named; and another process renewing on the same store during the
  step.
- Codex: `account/read` with `refreshToken: true` asks the vendor for a new token
  first (app-server account_processor.rs `refresh_token_if_requested`). It can
  rewrite the stored sign-in: the volume's listing shows it. Each program gets
  LIMIT seconds: Codex waits up to 45 s for a renewal
  (`login/src/auth/manager.rs:1787`), and a kill after the vendor took the
  renewal would spend the stored refresh token.

The account's table rejects DNS to loopback too (packaging/linux/agent-user/
accounts.py:288), so a program that resolves a name before it uses the proxy
fails there and reads as "asked nothing". The step prints that rule's reject
count for every agent account (the table counts them all), as root with
`nft -j`, or "not read" when the count fell or the table was loaded again
between the reads. No connection goes out but through the tunnel, which a direct
connection as the account shows, at the start and again at the end.

Printed, in a `finally`, on every path: what planinfo prints, each program's
version, the tunnel's rows (a known name, else "another name"; the verdict; byte
counts), the debug lines' counts, the refused known hosts, a program a limit
ended, per harness "asked the vendor", "answered with a plan", an outcome and
its route verdict. The last line joins the verdicts.
"""

import base64
import contextlib
import errno
import ipaddress
import os
import pwd
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import planinfo  # noqa: E402

# What an account chat's tunnel admits (crates/derm-cli/src/run/harness.rs
# `account_sign_in_hosts`, chat.rs `sign_in_route`), and nothing more (review
# H-1). The step reads it from the build under test ([`hosts_from`]); this is
# the same, for the tests.
HOSTS = {"claude-code": {"platform.claude.com"}, "codex": {"auth.openai.com", "chatgpt.com"}}
# Named in a row when asked, admitted or not: those, and the host planinfo saw
# Claude Code ask for (r-20261213-0404).
KNOWN = set().union(*HOSTS.values()) | {"api.anthropic.com"}


def set_hosts(harness_rs):
    """HOSTS from derm's source, and KNOWN again from it, so a host derm adds
    is named and counted (review R5-L2)."""
    HOSTS.update(hosts_from(harness_rs))
    KNOWN.update(set().union(*HOSTS.values()))


# Each harness's one outcome (review M-1).
PLAN = "answered with a plan"
NOTHING = "asked nothing"
# Said first (review R3-H1).
UP_FRONT = ("Claude Code's plan fetch goes to api.anthropic.com, which derm's account tunnel does not admit, "
            "so as derm stands its verdict cannot be route B (read at 2.1.308)")
ALL_B = "route B for each harness: the vendor confirmed each plan through admitted hosts only"
# G4 v3 (Tony's C52 ruling, 12 Dec 22:34 PST): a driven Claude Code chat on an
# account stays refused (C48), and no Claude Code plan check is built, so with
# derm's line given the step checks that refusal instead of Claude Code's route.
C48 = "refused by C48"
# C48's own refusal, whole, as derm prints it on one line: `policy_file::refusal`
# with `plan_known("claude-code")` (opt/g4-b-main policy_file.rs:268-280), after
# "derm run: " (run/mod.rs:240). No "yet" since opt/g4-b-main 223f0646 (L-A), and the cost of a chat
# without an account in place of offering one since b0bb9bc2 (G4 v6). Review G4v3-M1: three common phrases were
# also in derm's DRIVEN line and C41's organization-settings refusal.
C48_LINE = ("derm run: a program drives this chat, so derm's gate must come from root's policy file, which that program "
            "cannot change; the chat does not start: derm cannot tell whether this account's Claude Code sign-in is "
            "a Team or Enterprise one, whose organization's settings would outrank derm's gate, so a program cannot "
            "drive a Claude Code chat on an agent account. Run Claude Code in a terminal. Without an account, a program "
            "that drives Claude Code can turn derm's gate off and answer its permission asks, so the chat can change "
            "settings and hooks that later Claude Code chats read; not starting the harness")
V3_LINE = "Codex: route B, the vendor confirmed its plan through admitted hosts only; Claude Code: " + C48 + \
    ", a chat a program drives does not start on the account"
# Review R3-L2: what a rewritten stored sign-in does not tell apart.
CODEX_BLIND = ("plan from a new id_token: not checked; another process renewing on the same store during the step "
               "would look the same")
# Where the reading of Claude Code's debug lines is V (review R3-M2).
READ_AT, STRINGS_AT = "2.1.308", "2.1.346"
NFT = "/usr/sbin/nft"
# The address of the control (review M-2), and what the account's table makes
# of a connection to it: `reject with icmpx admin-prohibited`, EHOSTUNREACH for
# TCP (packaging/linux/agent-user/accounts.py:286-291).
CONTROL = ("1.1.1.1", 443)
REFUSED = "EHOSTUNREACH"
# Review L-1: planinfo's 30 s could cut a Codex renewal in half.
LIMIT = 120
# Claude Code's own debug lines about the plan (its binary, 2.1.346; V by read).
LINES = ("profile re-read confirms the stored login plan", "recorded the stored login plan",
         "Failed to fetch oauth profile")


class NotPublic(Exception):
    pass


class Tunnel:
    """A CONNECT tunnel for `allowed` hosts on 443, with a credential."""

    lookup = staticmethod(socket.getaddrinfo)

    def __init__(self, allowed):
        self.allowed, self.user, self.secret = allowed, "derm", secrets.token_hex(16)
        self.seen = []  # (shown name, verdict, bytes up, bytes down)
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = self.s.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def url(self):
        return f"http://{self.user}:{self.secret}@127.0.0.1:{self.port}"

    def connect(self, host):
        """The host's first address, if it is a public one (review L-2)."""
        addr = self.lookup(host, 443, type=socket.SOCK_STREAM)[0][4]
        if not ipaddress.ip_address(addr[0]).is_global:
            raise NotPublic()
        return socket.create_connection(addr[:2], 10)

    def serve(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        row = ["(no request)", "refused", 0, 0]
        self.seen.append(row)
        with contextlib.closing(c):
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 8192:
                b = c.recv(4096)
                if not b:
                    return
                head += b
            lines = head.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
            word = lines[0].split(" ")
            want = "Basic " + base64.b64encode(f"{self.user}:{self.secret}".encode()).decode()
            given = [x.split(":", 1)[1].strip() for x in lines[1:] if x.lower().startswith("proxy-authorization:")]
            if given != [want]:
                row[1] = "no credential"
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                return
            host, _, port = word[1].rpartition(":") if len(word) == 3 and word[0] == "CONNECT" else ("", "", "")
            row[0] = host if host in KNOWN else "another name"
            if host not in self.allowed or port != "443":
                # Review R4-M1: derm's rule refuses the host; a wrong port is its own reason.
                row[1] = "refused: not derm's" if host not in self.allowed else "refused: not port 443"
                c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                return
            try:
                up = self.connect(host)
            except NotPublic:
                row[1] = "refused: not a public address"
                c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                return
            except OSError:
                row[1] = "no way to the host"
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            row[1] = "passed"
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            rest = head.split(b"\r\n\r\n", 1)[1]
            with contextlib.closing(up):
                if rest:
                    row[2] += len(rest)
                    up.sendall(rest)
                t = threading.Thread(target=self.pipe, args=(up, c, row, 3), daemon=True)
                t.start()
                self.pipe(c, up, row, 2)
                t.join(30)

    @staticmethod
    def pipe(a, b, row, at):
        with contextlib.suppress(OSError):
            while True:
                x = a.recv(65536)
                if not x:
                    break
                row[at] += len(x)
                b.sendall(x)
        with contextlib.suppress(OSError):
            b.shutdown(socket.SHUT_WR)

    def close(self):
        """Fix round 6: the listener is shut down, which ends a waiting accept,
        and its thread is gone before the socket is closed; a thread left in
        accept took connections meant for a later socket that got the same
        descriptor number (the second harness's tunnel, in a run)."""
        with contextlib.suppress(OSError):
            self.s.shutdown(socket.SHUT_RDWR)
        self.thread.join(5)
        with contextlib.suppress(OSError):
            self.s.close()


def debug_lines(path):
    """How many times each of LINES is in the debug file; nothing else of it.
    Root reads it from the account's folder, so a link or anything but a
    plain file is not read (review L-5)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        return "not a plain file"
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return "not a plain file"
        text = f.read(16 << 20).decode("utf8", "replace")
    return {line: text.count(line) for line in LINES}


def asked(harness, rows):
    """Whether one of the harness's vendor hosts answered through the tunnel."""
    return any(r[0] in HOSTS[harness] and r[1] == "passed" and r[3] > 0 for r in rows)


def has_plan(answer):
    """Whether the answer names a plan, by a known word (planinfo.PLANS)."""
    if not isinstance(answer, dict):
        return False
    account = answer.get("account")
    plan = answer.get("subscriptionType", account.get("planType") if isinstance(account, dict) else None)
    return isinstance(plan, str) and plan in planinfo.PLANS


def route(verdicts):
    """The last line, from each harness's verdict."""
    if verdicts.get("claude-code") == C48 and verdicts.get("codex") == "route B" and len(verdicts) == 2:
        return V3_LINE
    if verdicts and all(v == "route B" for v in verdicts.values()):
        return ALL_B
    return "; ".join(f"{h}: {v}" for h, v in verdicts.items() if v not in ("route B", C48))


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
    `v3_planlives_c48_line_is_an_account_chat_with_no_boundary` on opt/g4.
    Without `--boundary none` derm did not take the account path
    (r-20261213-0738)."""
    return ["run", "claude-code", "--boundary", "none", "--account", account, "--cwd", cwd, "--", "-p",
            "--input-format", "stream-json"]


def derms_c48_words(args_rs):
    """Review G4v3c-L2: the word list of derm's own run::args test for this
    line (`v3_planlives_c48_line_is_an_account_chat_with_no_boundary`, opt/g4
    c8f86703), read from the build under test, so C48_ARGV cannot drift."""
    import re
    try:
        with open(args_rs, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        raise planinfo.Told(f"derm's run::args was not read ({type(e).__name__})") from None
    m = re.search(r"fn v3_planlives_c48_line_is_an_account_chat_with_no_boundary\(\)\s*\{.*?s\(&\[(.*?)\]\)", text, re.S)
    if not m:
        raise planinfo.Told("derm's run::args has no test of this step's line, so the line is not held to derm's parser")
    return re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))


def c48(derm, person, account, cwd, user):
    """derm's driven Claude Code line on the account, as the person, with no
    input: C48 refuses it before anything runs as the account."""
    uid = pwd.getpwnam(person).pw_uid
    # Review G4v3-L3: a minimal environment, as planinfo.start gives.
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


def strip_comments(text):
    """Rust source with its comments blanked out, strings and lifetimes kept."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif c == "'" and (text.startswith("\\", i + 1) or text[i + 2:i + 3] == "'"):
            j = text.find("'", i + 2 if text[i + 1] != "\\" else i + 3)
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def scan(code):
    """Brace depth at each place of comment-free Rust, and the places of every
    `;`, `{` and `}` outside strings and char literals."""
    depth, marks, d, i, n = [0] * (len(code) + 1), [], 0, 0, len(code)
    while i < n:
        c = code[i]
        if c == '"':
            j = i + 1
            while j < n and code[j] != '"':
                j += 2 if code[j] == "\\" else 1
            for k in range(i, min(j + 1, n)):
                depth[k] = d
            i = j + 1
            continue
        if c == "'" and (code.startswith("\\", i + 1) or code[i + 2:i + 3] == "'"):
            j = code.find("'", i + 2 if code[i + 1] != "\\" else i + 3)
            for k in range(i, j + 1):
                depth[k] = d
            i = j + 1
            continue
        if c in ";{}":
            marks.append(i)
            if c == "{":
                d += 1
            elif c == "}":
                d -= 1
        depth[i] = d
        i += 1
    depth[n] = d
    return depth, marks


def plain_item(code, depth, marks, at):
    """Whether the item starting at `at` is at the top level with no attribute:
    nothing but its words since the item before (review R3-L3)."""
    import bisect
    k = bisect.bisect_left(marks, at)
    before = code[(marks[k - 1] + 1) if k else 0:at]
    return depth[at] == 0 and "#[" not in before and "#!" not in before


def hosts_from(path):
    """`account_sign_in_hosts` as `run/harness.rs` at `path` writes it, by
    harness. Comments are taken out first; an arm must be `"name" => &[...]`
    of `"host:443"` literals or of a constant Rust surely uses: one `const NAME`
    in the whole file, at the top level, with no attribute, and no `use` that
    names it; or the one `_` line. Anything else is refused, loudly (reviews
    R2-M1, R3-L3)."""
    import re
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read()
    except OSError as e:
        raise planinfo.Told(f"derm's host list was not read ({type(e).__name__})") from None
    # Review R4-L2: a raw string would turn the reading of quotes upside down.
    if re.search(r'(?<![A-Za-z0-9_])[bc]?r#*"', raw):  # and R5-L1: cr"…"
        raise planinfo.Told("derm's host list holds a raw string, which this reader does not read")
    code = strip_comments(raw)
    depth, marks = scan(code)

    def const(name):
        if len(re.findall(r"\bconst\s+" + name + r"\b", code)) != 1 or \
                re.search(r"\buse\b[^;]*\b" + name + r"\b[^;]*;", code):
            return None
        item = re.search(r"(?:\bpub(?:\([^)]*\))?\s+)?\bconst\s+" + name +
                         r'\s*:\s*&(?:\'static\s+)?str\s*=\s*"([^"]*)"\s*;', code)
        if not item or not plain_item(code, depth, marks, item.start()):
            return None
        return item[1]

    def body(name):
        found = list(re.finditer(r"(?:pub\s+)?fn\s+" + name + r"\s*\(id: &str\)\s*->[^{]*\{", code))
        if len(found) != 1 or not plain_item(code, depth, marks, found[0].start()):
            raise planinfo.Told(f"derm's {name} was not read plainly")
        i, d = found[0].end(), 1
        start = i
        while i < len(code) and d:
            if code[i] == '"':
                i = code.index('"', i + 1)
            elif code[i] in "{}":
                d += 1 if code[i] == "{" else -1
            i += 1
        m = re.fullmatch(r"\s*match\s+id\s*\{(.*)\}\s*", code[start:i - 1], re.S)
        if not m:
            raise planinfo.Told(f"derm's {name} is not one plain match")
        return m[1]

    def host(word):
        word = word.strip()
        lit = re.fullmatch(r'"([^"]*)"', word)
        value = lit[1] if lit else const(word) if re.fullmatch(r"[A-Z_]+", word) else None
        h, _, port = (value or "").rpartition(":")
        if port != "443" or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]+", h):
            raise planinfo.Told("derm's host list holds something not plain")
        return h

    def arms(name, fallback):
        got, wild = {}, None
        for arm in [a.strip() for a in re.split(r",(?![^\[]*\])", body(name)) if a.strip()]:
            m = re.fullmatch(r'"([a-z-]+)"\s*=>\s*&\[(.*)\]', arm, re.S)
            if m and m[1] not in got:
                got[m[1]] = {host(w) for w in m[2].split(",") if w.strip()}
            elif re.fullmatch(r"_\s*=>\s*" + re.escape(fallback), arm) and wild is None:
                wild = arm
            else:
                raise planinfo.Told(f"derm's {name} has an arm that is not read plainly")
        if wild is None:
            raise planinfo.Told(f"derm's {name} has no plain _ arm")
        return got

    plain = arms("sign_in_hosts", "&[]")
    account = arms("account_sign_in_hosts", "sign_in_hosts(id)")
    got = {}
    for h in ("claude-code", "codex"):
        got[h] = account.get(h, plain.get(h))
        if not got[h]:
            raise planinfo.Told(f"derm's host list has no {h}")
    return got


def confirmed_claude(counts):
    """Whether Claude Code's debug file shows the vendor's profile confirming
    the stored plan, and no failed fetch (review R2-H1)."""
    return isinstance(counts, dict) and (counts.get(LINES[0], 0) >= 1 or counts.get(LINES[1], 0) >= 1) \
        and counts.get(LINES[2], 0) == 0


def stored(path):
    """The stored sign-in's size and time, by lstat, no content: a change shows
    Codex's renewal wrote it (review R2-H1)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return "not a plain file"
    return st.st_size, st.st_mtime_ns


def dns_reading():
    """The table's handle and the packets its port-53 rule rejected (its
    `counter`), for every agent account, read as root with `nft -j`; None when
    it cannot be read (reviews R2-L1, R3-L4)."""
    import json
    try:
        r = subprocess.run([NFT, "-j", "list", "table", "inet", "derm_agents"], capture_output=True, text=True,
                           timeout=10, check=False)
        items = json.loads(r.stdout)["nftables"]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None
    handle = next((x["table"].get("handle") for x in items if isinstance(x, dict) and "table" in x), None)
    for rule in (x["rule"] for x in items if isinstance(x, dict) and "rule" in x):
        expr = rule.get("expr", [])
        dns = any(isinstance(e, dict) and e.get("match", {}).get("right") == 53 for e in expr)
        counted = [e["counter"]["packets"] for e in expr if isinstance(e, dict) and "counter" in e]
        if dns and counted and any(isinstance(e, dict) and "reject" in e for e in expr):
            return handle, counted[0]
    return None


def dns_rejects():
    """The packets only, as round 3 read them."""
    got = dns_reading()
    return got[1] if got else None


def dns_delta(before, after):
    """The rejects between two readings, or "not read" when either is missing,
    the table was loaded again (another handle), or the count fell."""
    if not before or not after or before[0] != after[0] or after[1] < before[1]:
        return "not read"
    return str(after[1] - before[1])


def reading(version):
    """What the debug lines' reading rests on at Claude Code `version`."""
    if version == READ_AT:
        return f"V by read at {READ_AT}"
    if version == STRINGS_AT:
        return f"V by strings at {STRINGS_AT}"
    return f"V by read at {READ_AT}, V by strings at {STRINGS_AT}, inferred at {version or 'an unread version'}"


def version_of(user, home, program):
    """`<program> --version` as the account: its x.y.z, or None."""
    import re
    p = planinfo.start(user, home, {}, [program, "--version"])
    try:
        out = p.communicate(timeout=planinfo.LIMIT)[0]
    except subprocess.TimeoutExpired:
        return None
    finally:
        planinfo.end(p)
    m = re.search(rb"\d{1,3}\.\d{1,3}\.\d{1,4}", out or b"")
    return m[0].decode() if m else None


def refusals(harness, rows):
    """The hosts derm's rule refused that it does not admit for `harness`, and
    every other refusal with its reason (review R4-M1)."""
    needs = sorted({r[0] for r in rows if r[1] == "refused: not derm's" and r[0] in KNOWN
                    and r[0] not in HOSTS[harness]})
    other = sorted({(r[0], r[1]) for r in rows if r[1].startswith("refused") and r[0] in KNOWN and r[0] not in needs})
    return needs, other


def uncounted(rows):
    """Refusals of a host derm does not name, and connections that sent no
    request: printed as counts, and they never decide (review R5-M1)."""
    return (sum(r[0] == "another name" and r[1].startswith("refused") for r in rows),
            sum(r[0] == "(no request)" and r[1] == "refused" for r in rows))


def verdict(sign, refused, other=()):
    """A harness's route verdict (reviews R3-H1, R4-M1, R4-L3)."""
    if other:
        also = f"; derm also refused {', '.join(refused)}" if refused else ""  # R5-M1: both are named
        return "not settled: " + "; ".join(f"{name} {why}" for name, why in other) + also
    if refused and sign:
        return f"not settled: derm refused {', '.join(refused)}, yet the plan was confirmed"
    if refused:
        names, it = ", ".join(refused), "it" if len(refused) == 1 else "them"
        source = "the need is read from Claude Code's source, and " if "api.anthropic.com" in refused else ""
        return (f"route B needs {names} (derm's account tunnel does not admit {it}; adding {it} is Tony's call; "
                f"{source}the run shows only that the host was tried: the tunnel sees hosts, not paths)")
    return "route B" if sign else "not settled"


def outcome(rows, plan, confirmed):
    """One of the harness's outcomes (review M-1), each in words of its own. A
    plan is the vendor's only when `confirmed` and no host was refused (R2-H1)."""
    refused = sorted({r[0] for r in rows if r[1] == "refused: not derm's"})
    if any(r[1] == "passed" and r[3] > 0 for r in rows):
        refused = [r for r in refused if r in KNOWN]  # R5-M1: an unknown host does not decide
        if refused and confirmed:
            return f"not settled: derm refused {', '.join(refused)}, yet the plan was confirmed"
        if refused:
            return "asked the vendor, but the plan was not re-read: " + ", ".join(refused)
        if not plan:
            return "asked the vendor and answered with no plan"
        return PLAN if confirmed else "plan source not shown"
    if refused:
        return "asked only hosts derm refuses: " + ", ".join(refused)
    return "reached no vendor host" if rows else NOTHING


def reach(user):
    """A connection to CONTROL, as root (`user` None) or as the account:
    "connected", or the error's name."""
    if user is None:
        try:
            socket.create_connection(CONTROL, 5).close()
            return "connected"
        except OSError as e:
            return errno.errorcode.get(e.errno, "no errno") if e.errno else type(e).__name__
    who = pwd.getpwnam(user)
    code = ("import errno, socket, sys\ntry:\n    socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()\n"
            "    print('connected')\nexcept OSError as e:\n"
            "    print(errno.errorcode.get(e.errno, 'no errno') if e.errno else type(e).__name__)\n")
    r = subprocess.run(["setpriv", f"--reuid={who.pw_uid}", f"--regid={who.pw_gid}", "--clear-groups", "--no-new-privs", "--",
                        sys.executable, "-I", "-c", code, CONTROL[0], str(CONTROL[1])],
                       capture_output=True, text=True, timeout=30, check=False)
    word = r.stdout.strip()
    return word if word.isidentifier() else "no answer"


def control(user):
    """Review M-2: root reaches CONTROL, and the account is refused by its
    table's own reject. None when both hold, else why not."""
    root = reach(None)
    if root != "connected":
        return f"not settled: root cannot reach {CONTROL[0]}:{CONTROL[1]} either ({root})"
    account = reach(user)
    if account == "connected":
        return "the account reached the internet without the tunnel"
    if account != REFUSED:
        return f"not settled: the account's connection failed with {account}, not {REFUSED}"
    return None


def one(harness, user, store, results=None, refused_all=None):
    tunnel = Tunnel(HOSTS[harness])
    proxy = {"HTTPS_PROXY": tunnel.url(), "https_proxy": tunnel.url(), "NO_PROXY": "", "no_proxy": ""}
    home = tempfile.mkdtemp(prefix="planlive-", dir="/var/tmp")
    debug = f"{home}/debug.txt"
    got = []
    del planinfo.killed[:]
    before = stored(f"{store}/auth.json") if harness == "codex" else None
    try:
        os.chown(home, pwd.getpwnam(user).pw_uid, pwd.getpwnam(user).pw_gid)
        print(f"{harness}, through the tunnel to {', '.join(sorted(HOSTS[harness]))} alone:")
        program = "claude" if harness == "claude-code" else "codex"
        version = version_of(user, home, program)
        print(f"    {program} version: {version or 'not read'}")
        if harness == "claude-code":
            print(f"    reading of its debug lines: {reading(version)}")
        if harness == "claude-code":
            call = lambda: planinfo.claude(user, home, store, proxy, ["--debug-file", debug], limit=LIMIT)  # noqa: E731
        else:
            call = lambda: planinfo.codex(user, home, store, proxy, refresh=True, limit=LIMIT)  # noqa: E731

        def ask():
            answer, signed_in = call()
            got.append(answer)
            return answer, signed_in

        return planinfo.measure(ask, [], count=False)
    finally:
        rows = list(tunnel.seen)
        for name, said_row, up, down in rows:
            print(f"    tunnel: {name}, {said_row}, {up} bytes out, {down} bytes back")
        if not rows:
            print("    tunnel: nothing asked")
        found, confirmed = None, False
        if harness == "claude-code":
            found = debug_lines(debug)
            confirmed = confirmed_claude(found)
            print("    debug file: " + (found if isinstance(found, str) else "not written" if found is None else
                                         "; ".join(f'"{k}" {n}' for k, n in found.items())))
        else:
            after = stored(f"{store}/auth.json")
            confirmed = isinstance(before, tuple) and isinstance(after, tuple) and before != after
            print("    stored sign-in: " + ("rewritten (size or time)" if confirmed else
                                         "unchanged" if before == after and isinstance(after, tuple) else "not read"))
            print("    not told apart: " + CODEX_BLIND)
        refused, other = refusals(harness, rows)
        print("    refused known hosts: " + (", ".join(refused) if refused else "none"))
        for name, why in other:
            print(f"    other refusal: {name}, {why}")
        unknown, bare = uncounted(rows)
        print(f"    unknown host refused: {unknown}")
        print(f"    connections with no request: {bare}")
        if refused_all is not None:
            refused_all.extend(refused)
        for prog in planinfo.killed:
            print(f"    killed at its limit of {LIMIT} s: {prog}")
        yes = asked(harness, rows), has_plan(got[0] if got else None)
        print(f"{harness}: asked the vendor: {'yes' if yes[0] else 'no'}")
        print(f"{harness}: answered with a plan: {'yes' if yes[1] else 'no'}")
        said = outcome(rows, yes[1], confirmed)
        print(f"{harness}: outcome: {said}")
        sign = confirmed and (harness == "claude-code" or yes[1])
        ruling = verdict(sign, refused, other)
        print(f"{harness}: route: {ruling}")
        if results is not None:
            results[harness] = ruling
        tunnel.close()
        if home.startswith("/var/tmp/planlive-"):
            shutil.rmtree(home, ignore_errors=True)
        sys.stdout.flush()


def main(user, stores, harness_rs=None, derm=None, person=None, account=None, cwd=None):
    """With derm's line (`derm`, `person`, `account`, `cwd`), Claude Code's
    part is C48's refusal (G4 v3); without it, Claude Code's route as in the
    earlier rounds, which the tests keep."""
    planinfo.on_term()
    if harness_rs:
        set_hosts(harness_rs)
    if derm and harness_rs:
        args_rs = os.path.join(os.path.dirname(harness_rs), "args.rs")
        if derms_c48_words(args_rs) != C48_ARGV(account, cwd)[1:]:
            raise planinfo.Told("the step's C48 line differs from the one derm's run::args test holds")
    if not derm and "api.anthropic.com" not in HOSTS["claude-code"]:
        print(UP_FRONT)
    first = control(user)
    if first:
        raise planinfo.Told(first)
    dns = dns_reading()
    bad, results, refused = 0, {}, []
    for h in ("claude-code", "codex"):
        if not stat.S_ISDIR(os.stat(f"{stores}/{h}").st_mode):
            raise planinfo.Told("no sign-in store")
        if derm and h == "claude-code":
            results[h] = c48(derm, person, account, cwd, user)
            print(f"{h}: route: {results[h]}")
            continue
        bad |= planinfo.safely(lambda h=h: (one(h, user, f"{stores}/{h}", results, refused) or planinfo.fail_unsigned()))
    print("DNS lookups the account table rejected during the step, for every agent account: " +
          dns_delta(dns, dns_reading()))
    last = control(user)
    if last != first:
        raise planinfo.Told(f"the control changed during the step: {first or 'refused as it should be'}, then {last}")
    line = route(results)
    good = ALL_B if not derm else V3_LINE
    if bad or line != good:
        raise planinfo.Told(line + ("" if not bad or line != good else ", but a harness failed"))
    print("PASS: " + line)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(planinfo.safely(main, *sys.argv[1:]))
