"""Step planlive (goal G4, the plan check's route B): does each harness ask its
vendor for the plan when it may reach the hosts derm's sign-in tunnel admits,
and does it answer with a plan? No model turn.

A pass shows whether each harness asks its vendor, and which hosts. It shows
nothing about derm's own tunnel: the tunnel here is a stand-in, since derm opens
its own only inside its own commands, which a step cannot add. It keeps derm's
rules as `crates/derm-cli/src/agents/tunnel.rs` writes them: a CONNECT to one of
the harness's sign-in hosts (`run/harness.rs` `sign_in_hosts`) on 443 alone, with
this run's proxy credential, to a public address, the bytes passed on unread.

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

# What derm's sign-in tunnel admits (crates/derm-cli/src/run/harness.rs
# `sign_in_hosts`), and nothing more (review L-2).
HOSTS = {"claude-code": {"platform.claude.com"}, "codex": {"auth.openai.com"}}
# Named in a row when asked, admitted or not: the hosts planinfo saw each ask for
# (r-20261213-0404), and Codex's ChatGPT backend (`account_sign_in_hosts`).
KNOWN = set().union(*HOSTS.values()) | {"api.anthropic.com", "chatgpt.com"}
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


def route(results):
    """The last line, from each harness's (asked, answered with a plan)."""
    quiet = [h for h, (a, _) in results.items() if not a]
    planless = [h for h, (_, p) in results.items() if not p]
    if not quiet and not planless:
        return "route B: each harness asked its vendor and answered with a plan"
    why = []
    if quiet:
        why.append(", ".join(quiet) + " did not ask the vendor")
    if planless:
        why.append(", ".join(planless) + " answered with no plan")
    return "route A needed: " + "; ".join(why)


def direct(user):
    """Review L-4: a connection as the account, past the tunnel, to a public
    address: None when it fails, as the account's firewall table makes it."""
    who = pwd.getpwnam(user)
    code = ("import socket\ntry:\n    socket.create_connection(('1.1.1.1', 443), 5)\n"
            "    print('connected')\nexcept OSError:\n    pass\n")
    r = subprocess.run(["setpriv", f"--reuid={who.pw_uid}", f"--regid={who.pw_gid}", "--clear-groups", "--no-new-privs", "--",
                        sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=30, check=False)
    return "connected" if "connected" in r.stdout else None


def one(harness, user, store, results=None):
    tunnel = Tunnel(HOSTS[harness])
    proxy = {"HTTPS_PROXY": tunnel.url(), "https_proxy": tunnel.url(), "NO_PROXY": "", "no_proxy": ""}
    home = tempfile.mkdtemp(prefix="planlive-", dir="/var/tmp")
    debug = f"{home}/debug.txt"
    got = []
    del planinfo.killed[:]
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
        if harness == "claude-code":
            found = debug_lines(debug)
            print("    debug file: " + (found if isinstance(found, str) else "not written" if found is None else
                                         "; ".join(f'"{k}" {n}' for k, n in found.items())))
        for prog in planinfo.killed:
            print(f"    killed at its limit of {LIMIT} s: {prog}")
        yes = asked(harness, rows), has_plan(got[0] if got else None)
        print(f"{harness}: asked the vendor: {'yes' if yes[0] else 'no'}")
        print(f"{harness}: answered with a plan: {'yes' if yes[1] else 'no'}")
        if results is not None:
            results[harness] = yes
        tunnel.close()
        if home.startswith("/var/tmp/planlive-"):
            shutil.rmtree(home, ignore_errors=True)
        sys.stdout.flush()


def main(user, stores):
    planinfo.on_term()
    if direct(user):
        raise planinfo.Told("the account reached the internet without the tunnel")
    bad, results = 0, {}
    for h in ("claude-code", "codex"):
        if not stat.S_ISDIR(os.stat(f"{stores}/{h}").st_mode):
            raise planinfo.Told("no sign-in store")
        bad |= planinfo.safely(lambda h=h: (one(h, user, f"{stores}/{h}", results) or planinfo.fail_unsigned()))
    verdict = route(results)
    if bad or not verdict.startswith("route B"):
        raise planinfo.Told(verdict + ("" if not bad or not verdict.startswith("route B") else ", but a harness failed"))
    print("PASS: " + verdict)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(planinfo.safely(main, *sys.argv[1:]))
