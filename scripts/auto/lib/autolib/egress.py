"""auto-egress: the test VM's only way out (Tony's call C40, 7 Dec 2026).

The host's rules (net/derm_egress.nft) send every TCP connection and every DNS
question of the VM here. This service reads the name a connection is for (TLS
server name, or HTTP Host on port 80), and passes it only when net/egress-hosts
has it. It looks the name up itself and dials a public address, so the address
the VM chose does not count. Bytes pass unread after the first message.

Not an address list: the model providers and crates.io sit on shared, changing
CDN addresses. Not a proxy the VM is told of, nor made-up DNS answers: derm
refuses to dial a private address (agents/tunnel.rs non_public), and a proxy
setting would change what the suite tests.

Modes (/etc/derm-auto/egress-mode): `on` blocks; `log` passes everything and
puts down what `on` would block; `off` is net-up.sh's: the rules are not loaded.
Classes (/run/derm-auto-egress.class, written by the root helper at each start
of the VM): `no-signin` when the sign-in volume is not attached, which opens
the hosts a person can upload to (GitHub, npm). Anything else is the strict one.

A CNAME target of an allowed name (index.crates.io -> fastly-index.crates.io
-> dualstack.k.sni.global.fastly.net) is answered too, but only by DNS, only
for a chain this service fetched itself for an allowed name, and only while
that chain's TTL lasts (capped at CNAME_TTL_MAX, and cut to it in the answer
the VM caches): systemd-resolved follows a CNAME it has cached and asks its
target anew (resolved-dns-query.c, dns_query_process_cname_many). TCP still
needs its own name in egress-hosts.

What it does not stop: a program that sends data to an allowed provider under
its own account, or to another site of the same CDN behind an allowed name.

It runs as a throwaway user with no secret (units/derm-auto-egress.service) and
takes untrusted bytes from the VM: every read is bounded and timed.
"""

import asyncio
import ipaddress
import re
import socket
import struct
import sys
import time
from pathlib import Path

ADDR = "10.211.77.1"
DNS_PORT, REPORT_PORT, TCP_PORT = 1053, 1054, 1443
RESOLVER = (ADDR, 53)  # Incus's dnsmasq
HOSTS = Path("/usr/local/lib/derm-auto/net/egress-hosts")
MODE = Path("/etc/derm-auto/egress-mode")
CLASS = Path("/run/derm-auto-egress.class")
LOCAL = ("derm-vm", "derm-vm.incus")  # the VM's own name, answered by dnsmasq
NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_][a-z0-9_-]{0,62})*")
FIRST_MAX, FIRST_WAIT, DIAL_WAIT, IDLE = 64 * 1024, 15, 20, 3600
MAX_CONNS, MAX_SEEN = 512, 2000
A, AAAA, CNAME = 1, 28, 5
# CNAME targets (the docstring): how long one is answered at most, a little
# more for the VM's clock, how deep a chain is followed (systemd-resolved's own
# CNAME_REDIRECTS_MAX), how many are kept, and how many records are read.
CNAME_TTL_MAX, CNAME_GRACE, CNAME_DEPTH, MAX_CNAMES, MAX_RECORDS = 300, 5, 16, 256, 64


def load_hosts(text):
    """{(host, port): class} from net/egress-hosts."""
    out = {}
    for line in text.splitlines():
        f = line.split("#", 1)[0].split()
        if not f:
            continue
        host, port, when = f[:3]
        if not NAME.fullmatch(host) or when not in ("always", "no-signin"):
            raise ValueError("egress-hosts: %r" % line[:80])
        out[host, int(port)] = when
    return out


def sni(buf):
    """The server name of a TLS ClientHello: a name, "" for a hello with none
    (or one that hides its name, ECH), None while more bytes are needed.
    ValueError: not a ClientHello."""
    hs, i = b"", 0
    while True:
        if len(hs) >= 4:
            if hs[0] != 1:
                raise ValueError("not a ClientHello")
            if len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
                break
        if len(buf) < i + 5:
            return None
        kind, _, n = struct.unpack(">BHH", buf[i:i + 5])
        if kind != 22 or not 0 < n <= 16640:
            raise ValueError("not TLS")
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
        name = ""
        while p + 4 <= min(end, len(b)):
            t, n = struct.unpack(">HH", b[p:p + 4])
            v = b[p + 4:p + 4 + n]
            if t == 0xFE0D:
                return ""  # encrypted ClientHello: the outer name says nothing
            if t == 0:
                name = v[5:5 + int.from_bytes(v[3:5], "big")].decode("ascii").lower().rstrip(".")
            p += 4 + n
        return name
    except (IndexError, UnicodeDecodeError) as e:
        raise ValueError("bad ClientHello") from e


def http_host(buf):
    """As sni(), for an HTTP/1 request's Host."""
    if b"\r\n\r\n" not in buf:
        if len(buf) >= 8 and not re.match(rb"[A-Z]{3,10} ", buf):
            raise ValueError("not HTTP")
        return None
    got = re.findall(rb"(?im)^host:[ \t]*([^\r\n]*?)[ \t]*\r$", buf.split(b"\r\n\r\n", 1)[0] + b"\r\n")
    return re.sub(r":80\Z", "", got[0].decode("ascii", "replace").lower()) if len(got) == 1 else ""


def question(q):
    """(id, name, type, the question's bytes) of a DNS query with one question."""
    if len(q) < 17 or q[2] & 0xF8 or q[4:6] != b"\0\1":
        raise ValueError("not one question")
    labels, p = [], 12
    while q[p]:
        n = q[p]
        if n > 63 or p + 1 + n >= len(q):
            raise ValueError("bad name")
        labels.append(q[p + 1:p + 1 + n].decode("ascii").lower())
        p += 1 + n
    if len(q) < p + 5:
        raise ValueError("cut")
    return q[:2], ".".join(labels), int.from_bytes(q[p + 1:p + 3], "big"), q[12:p + 5]


def read_name(m, p):
    """(the name at p, where the record goes on). Every pointer must point
    before the part it is in (so no loop), at most CNAME_DEPTH of them."""
    labels, nxt, limit, jumps, size = [], None, p, 0, 0
    while True:
        if p >= len(m):
            raise ValueError("cut name")
        n = m[p]
        if n & 0xC0 == 0xC0:
            if p + 1 >= len(m):
                raise ValueError("cut pointer")
            to = (n & 0x3F) << 8 | m[p + 1]
            jumps += 1
            if not 12 <= to < limit or jumps > CNAME_DEPTH:  # as resolved-dns-packet.c: before, not the header
                raise ValueError("bad pointer")
            if nxt is None:
                nxt = p + 2
            p = limit = to
            continue
        if n & 0xC0:
            raise ValueError("bad label")
        if n == 0:
            return ".".join(labels), p + 1 if nxt is None else nxt
        if p + 1 + n > len(m):
            raise ValueError("cut label")
        try:
            labels.append(m[p + 1:p + 1 + n].decode("ascii").lower())
        except UnicodeDecodeError as e:
            raise ValueError("not ascii") from e
        size += n + 1
        if size > 255:
            raise ValueError("long name")
        p += 1 + n


def cnames(m, qid, qname):
    """({each name the answer's CNAME chain from qname reaches: the least TTL on
    the way}, the answer with each CNAME's TTL cut to CNAME_TTL_MAX).
    ValueError: not the answer to qname's question, or not well formed."""
    if len(m) < 12 or m[:2] != qid or not m[2] & 0x80 or m[4:6] != b"\0\1":
        raise ValueError("not the answer")
    name, p = read_name(m, 12)
    if name != qname or p + 4 > len(m):
        raise ValueError("another question")
    p += 4
    out, links = bytearray(m), {}
    for _ in range(min(int.from_bytes(m[6:8], "big"), MAX_RECORDS)):
        owner, p = read_name(m, p)
        if p + 10 > len(m):
            raise ValueError("cut record")
        t, c, ttl, n = struct.unpack(">HHIH", m[p:p + 10])
        p += 10
        if p + n > len(m):
            raise ValueError("cut data")
        if t == CNAME and c == 1:
            to, end = read_name(m, p)
            if end != p + n:
                raise ValueError("bad CNAME")
            ttl = 0 if ttl >> 31 else min(ttl, CNAME_TTL_MAX)  # RFC 2181 8: the top bit set means 0
            out[p - 6:p - 2] = ttl.to_bytes(4, "big")
            links.setdefault(owner, []).append((to, ttl))
        p += n
    if int.from_bytes(m[6:8], "big") > MAX_RECORDS:
        raise ValueError("too many records")
    got, todo = {}, [(qname, CNAME_TTL_MAX, 0)]
    while todo:
        at, least, depth = todo.pop()
        if depth >= CNAME_DEPTH:
            continue
        for to, ttl in links.get(at, ()):
            if to != qname and to not in got and NAME.fullmatch(to):
                got[to] = min(least, ttl)
                todo.append((to, got[to], depth + 1))
    return got, bytes(out)


class Egress:
    def __init__(self, hosts=HOSTS, mode=MODE, cls=CLASS, resolver=RESOLVER, public=None, dial=None):
        self.hosts = load_hosts(Path(hosts).read_text())
        self.mode_file, self.class_file, self.resolver = Path(mode), Path(cls), resolver
        self.public = public or (lambda ip: ipaddress.ip_address(ip).is_global and not ipaddress.ip_address(ip).is_multicast)
        self.dial = dial or (lambda host, port: self.lookup(host, port))
        self.seen, self.seq, self.conns, self.tasks = [], 0, 0, set()
        self.cnames, self.said, self.now = {}, None, time.monotonic  # {target: (until, allowed name)}

    def log_only(self):
        """Only the word `log` passes what is not listed."""
        try:
            return self.mode_file.read_text().strip() == "log"
        except OSError:
            return False

    def allowed(self, host, port=None):
        try:
            signin = self.class_file.read_text().strip() != "no-signin"
        except OSError:
            signin = True
        return any(h == host and port in (None, p) and (when == "always" or not signin)
                   for (h, p), when in self.hosts.items())

    def block(self, what):
        """One line for the journal, and for the step's log (report)."""
        what = re.sub(r"[^A-Za-z0-9._:()/ -]", "?", what)[:120]
        word = "would block" if self.log_only() else "blocked"
        self.seq += 1
        if not (self.seen and self.seen[-1][1:] == (word, what)):
            print("%s %s" % (word, what), flush=True)
        self.seen = [*self.seen[1 - MAX_SEEN:], (self.seq, word, what)]

    # ---- DNS

    def admitted(self, name):
        """(the allowed name, until) when name is a live CNAME target of it."""
        got = self.cnames.get(name)
        if got and got[0] > self.now():
            return got[1], got[0]
        self.cnames.pop(name, None)
        return None

    def admit(self, links, root, until):
        """Answer each of links' names until its TTL, never past `until` (the
        name whose answer they came in was itself a target)."""
        now = self.now()
        for to, ttl in links.items():
            end = now + ttl + CNAME_GRACE
            end = min(end, until) if until else end
            if end > self.cnames.get(to, (0,))[0]:
                self.cnames[to] = end, root
        if len(self.cnames) > MAX_CNAMES:
            live = sorted(((v, k) for k, v in self.cnames.items() if v[0] > now), reverse=True)
            self.cnames = {k: v for v, k in live[:MAX_CNAMES]}

    def note(self, what):
        what = re.sub(r"[^A-Za-z0-9._:()/ -]", "?", what)[:200]
        if what != self.said:
            print(what, flush=True)
            self.said = what

    async def answer(self, q):
        try:
            qid, name, qtype, raw = question(q)
        except (ValueError, IndexError):
            return None
        ok = name in LOCAL or self.allowed(name)
        via = None if ok else self.admitted(name)
        if via:
            ok = True
            self.note("admitted %s (DNS) as a CNAME of %s" % (name, via[0]))
        if not ok:
            self.block("%s (DNS)" % name)
        if ok or self.log_only():
            if ok and qtype not in (A, AAAA):
                return qid + b"\x81\x80\0\1\0\0\0\0\0\0" + raw  # nothing of that type: no ECH key, no HTTP/3 hint
            # Asked anew: nothing of the VM's query goes on but the question.
            got = await self.ask(qid + b"\1\0\0\1\0\0\0\0\0\0" + raw)
            if got and ok and name not in LOCAL:
                try:
                    links, got = cnames(got, qid, name)
                    self.admit(links, via[0] if via else name, via and via[1])
                except ValueError:
                    pass  # passed on as it came; nothing admitted
            return got or qid + b"\x81\x82\0\1\0\0\0\0\0\0" + raw
        return qid + b"\x81\x83\0\1\0\0\0\0\0\0" + raw

    async def ask(self, q):
        """Over TCP, so no answer is cut."""
        w = None
        try:
            async with asyncio.timeout(8):
                r, w = await asyncio.open_connection(*self.resolver)
                w.write(struct.pack(">H", len(q)) + q)
                return await r.readexactly(struct.unpack(">H", await r.readexactly(2))[0])
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            return None
        finally:
            if w:
                w.close()

    async def dns_tcp(self, r, w):
        try:
            async with asyncio.timeout(30):
                while True:
                    a = await self.answer(await r.readexactly(struct.unpack(">H", await r.readexactly(2))[0]))
                    if a is None:
                        return
                    w.write(struct.pack(">H", len(a)) + a)
                    await w.drain()
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            w.close()

    # ---- TCP

    async def lookup(self, host, port):
        info = await asyncio.get_running_loop().getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        ips = [i[4][0] for i in info if self.public(i[4][0])]
        if not ips:
            raise OSError("no public address")
        return ips[0], port

    async def first(self, r, port):
        """(the name the connection is for, what was read of it)."""
        read = {443: sni, 80: http_host}.get(port)
        buf = b""
        if read is None:
            return None, buf
        try:
            async with asyncio.timeout(FIRST_WAIT):
                while len(buf) < FIRST_MAX:
                    b = await r.read(16384)
                    if not b:
                        break
                    buf += b
                    name = read(buf)
                    if name is not None:
                        return name, buf
        except (TimeoutError, ValueError):
            pass
        return None, buf

    async def tcp(self, r, w):
        self.conns += 1
        up = None
        try:
            if self.conns > MAX_CONNS:
                return
            d = w.get_extra_info("socket").getsockopt(socket.SOL_IP, 80, 16)  # SO_ORIGINAL_DST
            ip, port = socket.inet_ntoa(d[4:8]), int.from_bytes(d[2:4], "big")
            if (ip, port) == w.get_extra_info("sockname")[:2] or not self.public(ip):
                return
            name, buf = await self.first(r, port)
            if name and self.allowed(name, port):
                to = await self.dial(name, port)
            else:
                self.block("%s:%d%s" % (name or ip, port, "" if name or port not in (80, 443) else " (no name)"))
                if not self.log_only():
                    return
                to = ip, port
            async with asyncio.timeout(DIAL_WAIT):
                ur, up = await asyncio.open_connection(*to)
            up.write(buf)
            await asyncio.gather(self.pump(r, up), self.pump(ur, w))
        except (OSError, TimeoutError) as e:
            print("failed: %s" % type(e).__name__, flush=True)
        finally:
            self.conns -= 1
            for x in (w, up):
                if x:
                    x.close()

    @staticmethod
    async def pump(r, w):
        while True:
            async with asyncio.timeout(IDLE):
                b = await r.read(65536)
            if not b:
                break
            w.write(b)
            await w.drain()
        if w.can_write_eof():
            w.write_eof()

    async def report(self, r, w):
        """What was blocked, one `<number> <verdict> <name>` a line: run-suite.sh
        puts it in the step's log (net_report.py)."""
        w.write(("%d end\n" % self.seq).encode() if not self.seen else
                "".join("%d %s %s\n" % x for x in self.seen).encode() + b"%d end\n" % self.seq)
        try:
            async with asyncio.timeout(10):
                await w.drain()
        except (OSError, TimeoutError):
            pass
        w.close()

    async def serve(self, addr=ADDR):
        loop = asyncio.get_running_loop()
        out = self

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, t):
                self.t = t

            def datagram_received(self, q, peer):
                async def go():
                    a = await out.answer(q)
                    if a:
                        # Over 512 bytes: cut, so the resolver asks again by TCP.
                        self.t.sendto(a if len(a) <= 512 else a[:2] + bytes([a[2] | 2]) + a[3:4] + b"\0\1" + bytes(6)
                                      + question(q)[3], peer)
                if len(out.tasks) < MAX_CONNS:
                    t = loop.create_task(go())
                    out.tasks.add(t)
                    t.add_done_callback(out.tasks.discard)

        def sock(kind, port):
            s = socket.socket(socket.AF_INET, kind)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_IP, 15, 1)  # IP_FREEBIND: the bridge may come up later
            s.bind((addr, port))
            s.setblocking(False)
            return s
        await loop.create_datagram_endpoint(Udp, sock=sock(socket.SOCK_DGRAM, DNS_PORT))
        servers = [await asyncio.start_server(cb, sock=sock(socket.SOCK_STREAM, port))
                   for cb, port in ((self.dns_tcp, DNS_PORT), (self.report, REPORT_PORT), (self.tcp, TCP_PORT))]
        print("ready: %d hosts, %s" % (len(self.hosts), "log only" if self.log_only() else "on"), flush=True)
        await asyncio.gather(*(s.serve_forever() for s in servers))


def main(argv):
    if argv == ["seen"]:  # on the host: what was blocked since the service started
        with socket.create_connection((ADDR, REPORT_PORT), 5) as s, s.makefile() as f:
            n = {}
            for line in f:
                what = line.split(" ", 1)[1].strip()
                n[what] = n.get(what, 0) + 1
            n.pop("end", None)
            print("\n".join("%5d %s" % (c, w) for w, c in sorted(n.items())) or "nothing")
        return 0
    if argv:
        print("usage: auto-egress [seen]", file=sys.stderr)
        return 2
    while True:
        try:
            asyncio.run(Egress().serve())
        except OSError as e:
            print("auto-egress: %s; again in 5 s" % e, flush=True)
            time.sleep(5)
