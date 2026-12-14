"""auto-agent-proxy: the agents' only way out on the rig host (S-10; research
note lane_1_s10_research.md, sections 4 to 6; Tony's C52: no TLS
interception, ever).

A layer that auto-agent makes has no network but its own loopback. In the
agents' unit (derm-auto-agent@.service) the layer gets one unix socket, bound
read-only, and a relay in the layer from 127.0.0.1:3128 to it. Behind the
socket is this proxy, a throwaway user of systemd's with no file of
derm-auto's (units/derm-auto-agent-proxy.service). It takes one thing:

    CONNECT <host>:<port> HTTP/1.x

and passes it only when net/agent-hosts has that exact host and port. For a
name, the TLS ClientHello's server name must be the same name; the name is
then looked up once, every address must be public, and the checked addresses
are dialed, never the name again. For the one IPv4 line (derm's llama-swap on
the VM bridge), the address is dialed as it is, and it must be the `llama_url`
of /etc/derm-auto/config.json; a loopback line is never taken. After that,
bytes pass both ways unread.

What it reads: the CONNECT head and the ClientHello, nothing else. What it
logs: host, port, verdict, bytes each way and seconds; refusals as one count a
minute per host and port. No address, no header, no payload.

The list ships with every line commented out (D-2 is Tony's). With no line,
every CONNECT is refused.
"""

import asyncio
import ipaddress
import json
import os
import re
import socket
import stat
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOSTS = HERE.parent.parent / "net" / "agent-hosts"  # /usr/local/lib/derm-auto/net/agent-hosts once installed
CONFIG = Path("/etc/derm-auto/config.json")
HEAD_MAX, HEAD_WAIT = 8192, 10
HELLO_MAX, HELLO_WAIT = 64 * 1024, 15
DIAL_WAIT, IDLE = 20, 900
MAX_CONNS, REPORT_EVERY = 64, 60
MAX_REFUSED = 256  # distinct hosts counted between two reports; the rest as one (review B-N2)
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
NAME = re.compile(r"(?=.{1,253}\Z)%s(?:\.%s)+" % (LABEL, LABEL))
IPV4 = re.compile(r"(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}")
PORT = re.compile(r"[1-9][0-9]{0,4}")
EXIT_USAGE, EXIT_LIST, EXIT_CONFIG = 2, 3, 4


class Refused(Exception):
    pass


class ListError(Exception):
    pass


class ConfigError(ListError):
    pass


# ---- the list and the config, checked at start


def check_owner(path, top="/"):
    """The file, and each folder above it up to `top`, root's and closed to
    group and other writes; the file a plain file, no link anywhere. A sticky
    folder such as /tmp fails, on purpose. `top` is for tests only."""
    p = os.path.abspath(path)
    s = os.lstat(p)
    if not stat.S_ISREG(s.st_mode):
        raise ListError(f"{p} is not a plain file")
    while True:
        s = os.lstat(p)
        if stat.S_ISLNK(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            raise ListError(f"{p} is not root's alone (uid {s.st_uid}, mode {stat.S_IMODE(s.st_mode):o})")
        if p == top or p == "/":
            return
        p = os.path.dirname(p)


def load_list(text):
    """{(host, port)} of the lines in force. A host is a lowercase name or one
    IPv4 address that is not loopback; anything else stops the start."""
    out, literal = set(), None
    for n, line in enumerate(text.splitlines(), 1):
        f = line.split("#", 1)[0].split()
        if not f:
            continue
        if len(f) != 2 or not PORT.fullmatch(f[1]) or int(f[1]) > 65535:
            raise ListError(f"agent-hosts line {n}: want `<host> <port>`")
        host, port = f[0], int(f[1])
        if IPV4.fullmatch(host):
            a = ipaddress.IPv4Address(host)
            if a.is_loopback or a.is_unspecified or literal:
                raise ListError(f"agent-hosts line {n}: one IPv4 line at most, never loopback")
            literal = (host, port)
        elif not NAME.fullmatch(host):
            raise ListError(f"agent-hosts line {n}: {host[:80]!r} is not a lowercase name")
        if (host, port) in out:
            raise ListError(f"agent-hosts line {n}: {host} {port} twice")
        out.add((host, port))
    return out


def literal_line(entries):
    return next(((h, p) for h, p in entries if IPV4.fullmatch(h)), None)


def llama_target(config_text):
    """(address, port) of config.json's llama_url, or None when it has none."""
    url = json.loads(config_text).get("llama_url")
    if url is None:
        return None
    m = re.fullmatch(r"http://(%s):(%s)/?" % (IPV4.pattern, PORT.pattern), str(url))
    if not m:
        raise ConfigError(f"llama_url {str(url)[:80]!r} is not http://<IPv4>:<port>")
    return m.group(1), int(m.group(2))


def check_llama(entries, config_text):
    """The IPv4 line, if one is in force, must be config.json's llama_url. A
    config with no llama_url and such a line stops the start: fail closed
    (review R2-N1)."""
    line = literal_line(entries)
    if line is None:
        return
    want = llama_target(config_text)
    if want is None:
        raise ConfigError("an IPv4 line is in force but config.json has no llama_url")
    if want != line:
        raise ConfigError(f"the IPv4 line {line[0]} {line[1]} is not config.json's llama_url ({want[0]}:{want[1]})")


# ---- what is read of a connection


def target(head):
    """(host, port) of a CONNECT head (bytes up to and with the blank line), by
    a fixed grammar (note 4.1): three tokens, CRLF lines, a lowercase-able host
    of [a-z0-9.-] with no trailing dot, a decimal port with no leading zero."""
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError as e:
        raise Refused("not ASCII") from e
    if not text.endswith("\r\n\r\n"):
        raise Refused("no blank line")
    lines = text[:-4].split("\r\n")
    if any("\n" in x or "\r" in x for x in lines):
        raise Refused("a bare line end")
    w = lines[0].split(" ")
    if len(w) != 3 or w[0] != "CONNECT" or not w[2].startswith("HTTP/1."):
        raise Refused("not one CONNECT")
    host, sep, port = w[1].rpartition(":")
    host = host.lower()
    if not sep or not re.fullmatch(r"[a-z0-9.-]+", host) or host.endswith(".") or not PORT.fullmatch(port) \
            or int(port) > 65535:
        raise Refused("a bad target")
    return host, int(port)


def server_name(buf):
    """The one host name of a TLS ClientHello, lowercased; None while more bytes
    are needed. Refused: not a ClientHello, more than 64 KiB, two server_name
    extensions or any extension twice, a name list of more than one name, a
    name type that is not host_name, no name, ECH (0xfe0d), a trailing dot."""
    hs, i = b"", 0
    while True:
        if len(hs) >= 4:
            if hs[0] != 1:
                raise Refused("not a ClientHello")
            if len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
                break
        if i >= HELLO_MAX or len(buf) > HELLO_MAX:
            raise Refused("a ClientHello over 64 KiB")
        if len(buf) < i + 5:
            return None
        kind, _, n = struct.unpack(">BHH", buf[i:i + 5])
        if kind != 22 or not 0 < n <= 16384:
            raise Refused("not TLS")
        if len(buf) < i + 5 + n:
            return None
        hs += buf[i + 5:i + 5 + n]
        i += 5 + n
    b = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    try:
        p = 34
        p += 1 + b[p]
        p += 2 + int.from_bytes(b[p:p + 2], "big")
        p += 1 + b[p]
        end = p + 2 + int.from_bytes(b[p:p + 2], "big")
        p += 2
        if end > len(b):
            raise Refused("cut extensions")
        seen, names = set(), []
        while p < end:
            if p + 4 > end:
                raise Refused("cut extension")
            t, n = struct.unpack(">HH", b[p:p + 4])
            v = b[p + 4:p + 4 + n]
            if p + 4 + n > end:
                raise Refused("cut extension")
            if t in seen:
                raise Refused("an extension twice")
            seen.add(t)
            if t == 0xFE0D:
                raise Refused("ECH")
            if t == 0:
                if len(v) < 2 or int.from_bytes(v[0:2], "big") != len(v) - 2:
                    raise Refused("a bad name list")
                q = 2
                while q < len(v):
                    if q + 3 > len(v):
                        raise Refused("a bad name list")
                    kind, ln = v[q], int.from_bytes(v[q + 1:q + 3], "big")
                    if kind != 0:
                        raise Refused("a name that is not a host name")
                    if q + 3 + ln > len(v):
                        raise Refused("a name longer than its bytes")  # review B-L1
                    names.append(v[q + 3:q + 3 + ln])
                    q += 3 + ln
            p += 4 + n
    except IndexError as e:
        raise Refused("a bad ClientHello") from e
    if len(names) != 1:
        raise Refused("no name" if not names else "more than one name")
    try:
        name = names[0].decode("ascii").lower()
    except UnicodeDecodeError as e:
        raise Refused("a name that is not ASCII") from e
    if not name or name.endswith("."):
        raise Refused("a bad name")
    return name


OTHERS = ("(other hosts)", "-")


def public(ip):
    a = ipaddress.ip_address(ip)
    return a.is_global and not a.is_multicast


def clean(x):
    return re.sub(r"[^a-z0-9.:-]", "?", str(x).lower())[:120]


# ---- the proxy


class Proxy:
    def __init__(self, entries, resolve=None, dial=None, is_public=public, log=None, clock=time.monotonic):
        self.entries = set(entries)
        self.literal = literal_line(self.entries)
        self.resolve = resolve or self._resolve
        self.dial = dial or self._dial
        self.is_public = is_public
        self.log = log or (lambda line: print(line, flush=True))
        self.clock = clock
        self.refused, self.conns = {}, 0

    async def _resolve(self, host, port):
        info = await asyncio.get_running_loop().getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        return sorted({i[4][0] for i in info})

    async def _dial(self, addrs, port):
        last = OSError("no address")
        for a in addrs:
            try:
                async with asyncio.timeout(DIAL_WAIT):
                    return await asyncio.open_connection(a, port)
            except (OSError, TimeoutError) as e:
                last = e
        raise last

    def refuse(self, host, port, why):
        key = (clean(host), port)
        if key not in self.refused and len(self.refused) >= MAX_REFUSED:
            key = OTHERS
        self.refused[key] = self.refused.get(key, 0) + 1
        raise Refused(why)

    def report(self):
        """One line a host and port for what was refused since the last."""
        others = self.refused.pop(OTHERS, 0)
        for (host, port), n in sorted(self.refused.items(), key=lambda x: (x[0][0], x[0][1] or 0)):
            self.log(f"refused {host} {port} x{n}")
        if others:
            self.log(f"refused (other hosts) - x{others}")
        self.refused = {}

    async def head(self, r):
        buf = b""
        async with asyncio.timeout(HEAD_WAIT):
            while b"\r\n\r\n" not in buf:
                if len(buf) > HEAD_MAX:
                    raise Refused("a head over the bound")
                b = await r.read(1024)
                if not b:
                    raise Refused("closed in the head")
                buf += b
        end = buf.index(b"\r\n\r\n") + 4
        if end > HEAD_MAX:
            raise Refused("a head over the bound")
        return buf[:end], buf[end:]

    async def hello(self, r, buf):
        async with asyncio.timeout(HELLO_WAIT):
            while True:
                name = server_name(buf)
                if name is not None:
                    return name, buf
                b = await r.read(16384)
                if not b:
                    raise Refused("closed in the ClientHello")
                buf += b

    async def handle(self, r, w):
        self.conns += 1
        up, host, port, sent, got, t0, answered = None, "?", None, 0, 0, self.clock(), False
        try:
            if self.conns > MAX_CONNS:
                self.refuse("?", None, "too many connections")
            try:
                head, rest = await self.head(r)
                host, port = target(head)
            except (Refused, TimeoutError):
                self.refuse(host, port, "not a CONNECT")
            if (host, port) not in self.entries:
                self.refuse(host, port, "not on the list")
            answered = True
            w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await w.drain()
            if (host, port) == self.literal:
                addrs, first = [host], rest
            else:
                try:
                    name, first = await self.hello(r, rest)
                except (Refused, TimeoutError):
                    self.refuse(host, port, "a ClientHello refused")
                if name != host:
                    self.refuse(host, port, "the server name is another host")
                addrs = await self.resolve(host, port)
                if not addrs or not all(self.is_public(a) for a in addrs):
                    self.refuse(host, port, "an address that is not public")
            try:
                ur, up = await self.dial(addrs, port)
            except (OSError, TimeoutError):
                self.log(f"failed {clean(host)} {port}")
                return
            up.write(first)
            sent += len(first)
            counts = await asyncio.gather(self.pump(r, up), self.pump(ur, w), return_exceptions=True)
            sent += counts[0] if isinstance(counts[0], int) else 0
            got += counts[1] if isinstance(counts[1], int) else 0
            self.log(f"passed {clean(host)} {port} up {sent} down {got} {self.clock() - t0:.1f}s")
        except Refused:
            if not answered:
                try:
                    w.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    async with asyncio.timeout(5):
                        await w.drain()
                except (OSError, TimeoutError):
                    pass
        except OSError:
            pass
        finally:
            self.conns -= 1
            for x in (w, up):
                if x:
                    x.close()

    @staticmethod
    async def pump(r, w):
        n = 0
        try:
            while True:
                async with asyncio.timeout(IDLE):
                    b = await r.read(65536)
                if not b:
                    break
                n += len(b)
                w.write(b)
                await w.drain()
            if w.can_write_eof():
                w.write_eof()
        except (OSError, TimeoutError):
            pass
        return n

    async def serve(self, sock):
        server = await asyncio.start_unix_server(self.handle, sock=sock)

        async def reports():
            while True:
                await asyncio.sleep(REPORT_EVERY)
                self.report()
        self.log(f"ready: {len(self.entries)} lines in force")
        await asyncio.gather(server.serve_forever(), reports())


def listen_socket(env=os.environ, pid=None):
    """The socket systemd passed (sd_listen_fds(3): fd 3, LISTEN_PID, LISTEN_FDS).
    This proxy binds nothing itself."""
    if env.get("LISTEN_PID") != str(pid or os.getpid()) or env.get("LISTEN_FDS") != "1":
        raise ListError("no socket from systemd (LISTEN_PID, LISTEN_FDS=1)")
    s = socket.socket(fileno=3)
    if s.family != socket.AF_UNIX or s.type != socket.SOCK_STREAM:
        raise ListError("fd 3 is not a unix stream socket")
    return s


def start(hosts=HOSTS, config=CONFIG, top="/"):
    """The entries in force, after every start check."""
    check_owner(hosts, top)
    entries = load_list(Path(hosts).read_text())
    if literal_line(entries):
        try:
            check_owner(config, top)
            text = Path(config).read_text()
            check_llama(entries, text)
        except (OSError, ValueError, ListError) as e:
            raise ConfigError(str(e)) from e
    return entries


def main(argv):
    if argv:
        print("usage: auto-agent-proxy (run by derm-auto-agent-proxy.service)", file=sys.stderr)
        return EXIT_USAGE
    try:
        sock = listen_socket()
    except (ListError, OSError) as e:
        print(f"auto-agent-proxy: {e}", file=sys.stderr)
        return EXIT_USAGE
    try:
        entries = start()
    except ConfigError as e:
        print(f"auto-agent-proxy: not started: {e}", file=sys.stderr)
        return EXIT_CONFIG
    except (ListError, OSError, ValueError) as e:
        print(f"auto-agent-proxy: not started: {e}", file=sys.stderr)
        return EXIT_LIST
    asyncio.run(Proxy(entries).serve(sock))
    return 0
