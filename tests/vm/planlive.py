"""Step planlive (goal G4, the plan check's route B): does each harness ask its
vendor for the plan when it may reach the hosts derm's sign-in tunnel admits,
and does it answer with a plan? No model turn.

A pass shows whether each harness asks its vendor, and which hosts. It shows
nothing about derm's own tunnel: the tunnel here is a stand-in, since derm opens
its own only inside its own commands, which a step cannot add. It keeps derm's
rules as `crates/derm-cli/src/agents/tunnel.rs` writes them: a CONNECT to one of
the hosts an account chat's tunnel admits (`run/harness.rs`
`account_sign_in_hosts`, read from the build under test) on 443 alone, with this
run's proxy credential, to a public address, the bytes passed on unread.

"Asked the vendor" means a vendor host sent bytes back through the tunnel. It
does not show that the plan was what the harness requested. A plan counts as the
vendor's (outcome "answered with a plan") only with the server's own sign
(review R2-H1):
- Claude Code: its debug file says "profile re-read confirms the stored login
  plan" and never "Failed to fetch oauth profile". Both are written by its
  profile fetch after `GET /api/oauth/profile` (2.1.308's readable copy of its
  code, at byte offsets 242036327 and 242050299 of the bundled binary; the
  same strings are in 2.1.346; the VM's 2.1.322 sits between them: inferred).
- Codex: its stored `auth.json` changed size or time (lstat, no content), which
  Codex 0.167.2 does only after a refresh answer from the server
  (`login/src/auth/manager.rs:1726-1775, 3612-3680`). A refresh answer without a
  new id_token leaves the plan the old token named: that is not told apart.
Every host derm refused is named, and no "route B" line is given with one.

The account's table rejects DNS to loopback too (packaging/linux/agent-user/
accounts.py:288), so a program that resolves a name before it uses the proxy
fails there and reads as "asked nothing"; the step reports that rule's reject
count during the run where root can read it (`nft -j`).

- Claude Code: `claude --debug-file <f> auth status --json`. Of the debug file
  only three fixed lines are counted; nothing else of it is printed.
- Codex: `account/read` with `refreshToken: true`, which asks the vendor for a
  new token first (app-server account_processor.rs `refresh_token_if_requested`).
  It can rewrite the stored sign-in: the volume's listing shows it. Each program
  gets LIMIT seconds: Codex waits up to 45 s for a renewal
  (`login/src/auth/manager.rs:1787`), and a kill after the vendor took the
  renewal would spend the stored refresh token.

Names still go through the system's resolver, as lookups only (review L-6):
the vendor's resolver sees them. No connection goes out but through the tunnel,
which a direct connection as the account, made first, shows (review L-4).

Printed, in a `finally`, on every path: what planinfo prints, the tunnel's rows (a
known name, else "another name"; the verdict; byte counts), the fixed lines'
counts, a program a limit ended, and per harness "asked the vendor" and
"answered with a plan". The last line is "route B" or "route A needed".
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
# Each harness's one outcome (review M-1).
PLAN = "answered with a plan"
NOTHING = "asked nothing"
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
        threading.Thread(target=self.serve, daemon=True).start()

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
                row[1] = "refused: not derm's"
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


def route(results, refused=()):
    """The last line, from each harness's outcome and every host derm refused."""
    other = ([f"derm refused {', '.join(sorted(set(refused)))}"] if refused else []) + \
        [f"{h} {o}" for h, o in results.items() if o != PLAN]
    if not other:
        return "route B: each harness asked its vendor and answered with a plan"
    return "route A needed: " + "; ".join(other)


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


def hosts_from(path):
    """`account_sign_in_hosts` as `run/harness.rs` at `path` writes it, by
    harness. Comments are taken out first; an arm must be `"name" => &[...]`
    of `"host:443"` literals or of a `pub const NAME: &str = "host:443";` of the
    same file, defined once with no attribute, or the one `_` line. Anything else
    is refused, loudly (review R2-M1)."""
    import re
    try:
        with open(path, encoding="utf-8") as f:
            code = strip_comments(f.read())
    except OSError as e:
        raise planinfo.Told(f"derm's host list was not read ({type(e).__name__})") from None
    consts = {}
    for attr, name, value in re.findall(r'(#\[[^\]]*\]\s*)?pub\s+const\s+([A-Z_]+)\s*:\s*&str\s*=\s*"([^"]*)"\s*;', code):
        if attr or name in consts:
            raise planinfo.Told(f"derm's constant {name} is not plain")
        consts[name] = value

    def body(name):
        found = list(re.finditer(r"(#\[[^\]]*\]\s*)?pub\s+fn\s+" + name + r"\s*\(id: &str\)\s*->[^{]*\{", code))
        if len(found) != 1 or found[0][1]:
            raise planinfo.Told(f"derm's {name} was not read plainly")
        i, depth = found[0].end(), 1
        start = i
        while i < len(code) and depth:
            if code[i] == '"':
                i = code.index('"', i + 1)
            elif code[i] in "{}":
                depth += 1 if code[i] == "{" else -1
            i += 1
        m = re.fullmatch(r"\s*match\s+id\s*\{(.*)\}\s*", code[start:i - 1], re.S)
        if not m:
            raise planinfo.Told(f"derm's {name} is not one plain match")
        return m[1]

    def host(word):
        word = word.strip()
        lit = re.fullmatch(r'"([^"]*)"', word)
        value = lit[1] if lit else consts.get(word) if re.fullmatch(r"[A-Z_]+", word) else None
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
    return isinstance(counts, dict) and counts.get(LINES[0], 0) >= 1 and counts.get(LINES[2], 0) == 0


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


def dns_rejects():
    """The packets the account's table rejected on port 53 (its `counter`),
    read as root with `nft -j`; None when it cannot be read (review R2-L1)."""
    import json
    try:
        r = subprocess.run([NFT, "-j", "list", "table", "inet", "derm_agents"], capture_output=True, text=True,
                           timeout=10, check=False)
        rules = [x["rule"] for x in json.loads(r.stdout)["nftables"] if "rule" in x]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None
    for rule in rules:
        expr = rule.get("expr", [])
        dns = any(isinstance(e, dict) and e.get("match", {}).get("right") == 53 for e in expr)
        counted = [e["counter"]["packets"] for e in expr if isinstance(e, dict) and "counter" in e]
        if dns and counted and any(isinstance(e, dict) and "reject" in e for e in expr):
            return counted[0]
    return None


def outcome(rows, plan, confirmed):
    """One of the harness's outcomes (review M-1), each in words of its own. A
    plan is the vendor's only when `confirmed` and no host was refused (R2-H1)."""
    refused = sorted({r[0] for r in rows if r[1] == "refused: not derm's"})
    if any(r[1] == "passed" and r[3] > 0 for r in rows):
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
        for name, verdict, up, down in rows:
            print(f"    tunnel: {name}, {verdict}, {up} bytes out, {down} bytes back")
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
        refused = sorted({r[0] for r in rows if r[1].startswith("refused") and r[0] in KNOWN})
        print("    refused known hosts: " + (", ".join(refused) if refused else "none"))
        if refused_all is not None:
            refused_all.extend(refused)
        for prog in planinfo.killed:
            print(f"    killed at its limit of {LIMIT} s: {prog}")
        yes = asked(harness, rows), has_plan(got[0] if got else None)
        print(f"{harness}: asked the vendor: {'yes' if yes[0] else 'no'}")
        print(f"{harness}: answered with a plan: {'yes' if yes[1] else 'no'}")
        said = outcome(rows, yes[1], confirmed)
        print(f"{harness}: outcome: {said}")
        if results is not None:
            results[harness] = said
        tunnel.close()
        if home.startswith("/var/tmp/planlive-"):
            shutil.rmtree(home, ignore_errors=True)
        sys.stdout.flush()


def main(user, stores, harness_rs=None):
    planinfo.on_term()
    first = control(user)
    if first:
        raise planinfo.Told(first)
    if harness_rs:
        HOSTS.update(hosts_from(harness_rs))
    dns = dns_rejects()
    bad, results, refused = 0, {}, []
    for h in ("claude-code", "codex"):
        if not stat.S_ISDIR(os.stat(f"{stores}/{h}").st_mode):
            raise planinfo.Told("no sign-in store")
        bad |= planinfo.safely(lambda h=h: (one(h, user, f"{stores}/{h}", results, refused) or planinfo.fail_unsigned()))
    later = dns_rejects()
    print("DNS lookups the account's table rejected during the step: " +
          (str(later - dns) if isinstance(dns, int) and isinstance(later, int) else "not read"))
    last = control(user)
    if last != first:
        raise planinfo.Told(f"the control changed during the step: {first or 'refused as it should be'}, then {last}")
    verdict = route(results, refused)
    if bad or not verdict.startswith("route B"):
        raise planinfo.Told(verdict + ("" if not bad or not verdict.startswith("route B") else ", but a harness failed"))
    print("PASS: " + verdict)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(planinfo.safely(main, *sys.argv[1:]))
