"""Step planlive (goal G4, the plan check's route B): does each harness ask its
vendor for the plan when it may reach it? No model turn.

As planinfo, with the network open only through a tunnel on loopback that
keeps the rules of derm's sign-in tunnel (crates/derm-cli/src/agents/tunnel.rs):
a CONNECT to a named host on 443 alone, with this run's proxy credential, the
bytes passed on unread. derm opens its own tunnel only inside its own commands,
which a step cannot add, so this one stands in for it.

- Claude Code: `claude --debug-file <f> auth status --json`. Of the debug file
  only three fixed lines are counted; nothing else of it is printed.
- Codex: `account/read` with `refreshToken: true`, which asks the vendor for a
  new token first (app-server account_processor.rs `refresh_token_if_requested`).
  It can rewrite the stored sign-in: the volume's listing shows it.

Printed: what planinfo prints, the hosts asked for (a known name, else "another
name") with their verdicts and byte counts, and the fixed lines' counts. In a
`finally`, on every path.
"""

import base64
import contextlib
import os
import pwd
import secrets
import shutil
import signal
import socket
import stat
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import planinfo  # noqa: E402

# derm's sign-in hosts (crates/derm-cli/src/run/harness.rs), and the hosts each
# status call was seen to ask for (planinfo, r-20261213-0404).
HOSTS = {"claude-code": {"platform.claude.com", "api.anthropic.com"}, "codex": {"auth.openai.com", "chatgpt.com"}}
KNOWN = set().union(*HOSTS.values())
# Claude Code's own debug lines about the plan (its binary, 2.1.346; V by read).
LINES = ("profile re-read confirms the stored login plan", "recorded the stored login plan",
         "Failed to fetch oauth profile")


class Tunnel:
    """A CONNECT tunnel for `allowed` hosts on 443, with a credential."""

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
        return socket.create_connection((host, 443), 10)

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
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                row[1] = "no credential"
                return
            host, _, port = word[1].rpartition(":") if len(word) == 3 and word[0] == "CONNECT" else ("", "", "")
            row[0] = host if host in KNOWN else "another name"
            if host not in self.allowed or port != "443":
                c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                return
            try:
                up = self.connect(host)
            except OSError:
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                row[1] = "no way to the host"
                return
            row[1] = "passed"
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            rest = head.split(b"\r\n\r\n", 1)[1]
            with contextlib.closing(up):
                if rest:
                    up.sendall(rest)
                    row[2] += len(rest)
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
                b.sendall(x)
                row[at] += len(x)
        with contextlib.suppress(OSError):
            b.shutdown(socket.SHUT_WR)

    def close(self):
        with contextlib.suppress(OSError):
            self.s.close()


def debug_lines(path):
    """How many times each of LINES is in the debug file; nothing else of it."""
    try:
        with open(path, "rb") as f:
            text = f.read(16 << 20).decode("utf8", "replace")
    except OSError:
        return None
    return {line: text.count(line) for line in LINES}


def one(harness, user, store):
    tunnel = Tunnel(HOSTS[harness])
    proxy = {"HTTPS_PROXY": tunnel.url(), "https_proxy": tunnel.url(), "NO_PROXY": "", "no_proxy": ""}
    home = tempfile.mkdtemp(prefix="planlive-", dir="/var/tmp")
    debug = f"{home}/debug.txt"
    try:
        os.chown(home, pwd.getpwnam(user).pw_uid, pwd.getpwnam(user).pw_gid)
        print(f"{harness}, through the tunnel to {', '.join(sorted(HOSTS[harness]))} alone:")
        if harness == "claude-code":
            ask = lambda: planinfo.claude(user, home, store, proxy, ["--debug-file", debug])  # noqa: E731
        else:
            ask = lambda: planinfo.codex(user, home, store, proxy, refresh=True)  # noqa: E731
        return planinfo.measure(ask, [], count=False)
    finally:
        for name, verdict, up, down in list(tunnel.seen):
            print(f"    tunnel: {name}, {verdict}, {up} bytes out, {down} bytes back")
        if not tunnel.seen:
            print("    tunnel: nothing asked")
        if harness == "claude-code":
            found = debug_lines(debug)
            print("    debug file: " + ("not written" if found is None else
                                         "; ".join(f'"{k}" {n}' for k, n in found.items())))
        tunnel.close()
        shutil.rmtree(home, ignore_errors=True)
        sys.stdout.flush()


def main(user, stores):
    planinfo.on_term()
    bad = 0
    for h in ("claude-code", "codex"):
        if not stat.S_ISDIR(os.stat(f"{stores}/{h}").st_mode):
            raise planinfo.Told("no sign-in store")
        bad |= planinfo.safely(lambda h=h: (one(h, user, f"{stores}/{h}") or planinfo.fail_unsigned()))
    if bad:
        raise planinfo.Told("not every harness answered as signed in")
    print("PASS: both answered")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(planinfo.safely(main, *sys.argv[1:]))
