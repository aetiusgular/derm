"""auto-agent-proxy (S-10; lane_1_s10_research.md sections 4 and 8): the
agents' only way out on the rig host. No test reaches a real host: upstreams
are stand-ins on 127.0.0.1, names are looked up by a stand-in resolver, and
every address a test calls public is dialed only through a stand-in dial that
connects to 127.0.0.1.

ClientHellos are built by `hello()` from the shapes recorded from the three
pinned harnesses on 13 Dec 2026 (lane_1_s10_runs/hello.jsonl and connects.txt:
the extension types in their order, one server name, legacy version 0x0303,
one record). The raw bytes of those runs were not kept; SHAPES names the run
each shape came from (review R2-N3)."""

import asyncio
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import REPO

from autolib import agentproxy as ap

PUBLIC, PRIVATE = "93.184.216.34", "10.0.0.5"
LLAMA = ("10.211.77.1", 8080)

# Recorded shapes (connects.txt, "ClientHello capture"): run -> extension types.
SHAPES = {
    "cc turn, API key (Claude Code 2.1.322)": [0x0, 0x17, 0xFF01, 0xA, 0xB, 0x23, 0xD, 0x33, 0x2D, 0x2B],
    "cc turn, API key, ALPN (Claude Code 2.1.322)": [0x0, 0x17, 0xFF01, 0xA, 0xB, 0x23, 0x10, 0x5, 0xD, 0x12, 0x33, 0x2D,
                                                     0x2B],
    "codex, stale ChatGPT (Codex 0.167.2)": [0xFF01, 0x0, 0xB, 0xA, 0x23, 0x16, 0x17, 0xD, 0x2B, 0x2D, 0x33],
    "pi, API key (Pi 1.6.0)": [0xFF01, 0x0, 0xB, 0xA, 0x23, 0x10, 0x16, 0x17, 0xD, 0x2B, 0x2D, 0x33],
}


def sni(names, kind=0):
    body = b"".join(bytes([kind]) + struct.pack(">H", len(n)) + n for n in names)
    return struct.pack(">H", len(body)) + body


def long_entry():
    """Review B-L1: the list's length is right, but its one entry says 26 bytes
    and holds 17."""
    v = b"\x00" + struct.pack(">H", 26) + b"api.anthropic.com"
    ext = struct.pack(">HH", 0, len(v) + 2) + struct.pack(">H", len(v)) + v
    body = b"\x03\x03" + bytes(32) + b"\x20" + bytes(32) + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def hello(name=b"api.anthropic.com", types=None, names=None, extra=(), records=1):
    """A ClientHello in TLS records: the recorded order of extension types, the
    server_name extension holding `names` (default [name])."""
    types = SHAPES["codex, stale ChatGPT (Codex 0.167.2)"] if types is None else types
    exts = b""
    for t in [*types, *extra]:
        v = sni(names if names is not None else [name]) if t == 0 else b"\0\0" if t != 0x10 else b"\0\x09\x08http/1.1"
        exts += struct.pack(">HH", t, len(v)) + v
    body = b"\x03\x03" + bytes(32) + b"\x20" + bytes(32) + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    cut = [hs[i * len(hs) // records:(i + 1) * len(hs) // records] for i in range(records)]
    return b"".join(b"\x16\x03\x01" + struct.pack(">H", len(c)) + c for c in cut)


class List(unittest.TestCase):
    def test_the_shipped_list_has_no_line_in_force(self):
        # D-2 is Tony's: every line commented out, the llama line among them.
        text = (REPO / "scripts/auto/net/agent-hosts").read_text()
        self.assertEqual(ap.load_list(text), set())
        self.assertIn("#10.211.77.1 8080", text.splitlines())
        for h in ("api.anthropic.com", "platform.claude.com", "chatgpt.com", "auth.openai.com"):
            self.assertIn(f"#{h} 443", text.splitlines())

    def test_lines(self):
        self.assertEqual(ap.load_list("api.anthropic.com 443 # a turn\n\n10.211.77.1 8080\n"),
                         {("api.anthropic.com", 443), LLAMA})
        for bad in ("*.anthropic.com 443", "API.anthropic.com 443", "anthropic.com. 443", "a.com 0443", "a.com 70000",
                    "a.com", "a.com 443 always", "127.0.0.1 8080", "127.1.2.3 8080", "0.0.0.0 80",
                    "10.211.77.1 8080\n10.211.77.2 8080", "a.com 443\na.com 443", "localhost 443", "[::1] 443"):
            with self.subTest(bad), self.assertRaises(ap.ListError):
                ap.load_list(bad)


class Owner(unittest.TestCase):
    """Test 6, T-10: the list and each folder above it root's and closed to
    group and other writes. A folder the test makes is its top, through a
    parameter the production call does not pass; /tmp itself is a refusal."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = Path(t.name)
        os.chmod(self.top, 0o755)
        (self.top / "net").mkdir(mode=0o755)
        self.f = self.top / "net/agent-hosts"
        self.f.write_text("a.com 443\n")
        os.chmod(self.f, 0o644)

    @unittest.skipUnless(os.geteuid() == 0, "root makes root's files")
    def test_roots_files_pass_and_each_fault_stops(self):
        ap.check_owner(self.f, str(self.top))
        for spoil, undo in (
            (lambda: os.chown(self.f, 65534, 0), lambda: os.chown(self.f, 0, 0)),
            (lambda: os.chmod(self.f, 0o664), lambda: os.chmod(self.f, 0o644)),
            (lambda: os.chmod(self.f, 0o646), lambda: os.chmod(self.f, 0o644)),
            (lambda: os.chmod(self.top / "net", 0o775), lambda: os.chmod(self.top / "net", 0o755)),
            (lambda: os.chown(self.top / "net", 65534, 0), lambda: os.chown(self.top / "net", 0, 0)),
        ):
            spoil()
            with self.assertRaises(ap.ListError):
                ap.check_owner(self.f, str(self.top))
            undo()
        ap.check_owner(self.f, str(self.top))

    def test_a_link_or_a_folder_is_not_the_list(self):
        (self.top / "link").symlink_to(self.f)
        for p in (self.top / "link", self.top / "net"):
            with self.subTest(str(p)), self.assertRaises(ap.ListError):
                ap.check_owner(p, str(self.top))

    def test_the_walk_to_the_root_refuses_a_sticky_tmp(self):
        # Under /tmp (1777), with no top given: refused, as on the rig it would be.
        with self.assertRaises(ap.ListError):
            ap.check_owner(self.f)


class Llama(unittest.TestCase):
    """T-1, R2-N1: the one IPv4 line is config.json's llama_url; a missing key
    with that line in force stops the start (fail closed)."""

    def test_the_line_must_be_the_configured_address(self):
        entries = ap.load_list("10.211.77.1 8080\n")
        ap.check_llama(entries, json.dumps({"llama_url": "http://10.211.77.1:8080"}))
        ap.check_llama(entries, json.dumps({"llama_url": "http://10.211.77.1:8080/"}))
        for cfg in ({"llama_url": "http://127.0.0.1:8080"}, {"llama_url": "http://10.211.77.1:8081"},
                    {"llama_url": "https://10.211.77.1:8080"}, {"llama_url": "http://llama:8080"}, {}):
            with self.subTest(cfg), self.assertRaises(ap.ConfigError):
                ap.check_llama(entries, json.dumps(cfg))

    def test_no_ipv4_line_needs_no_key(self):
        ap.check_llama(ap.load_list("api.anthropic.com 443\n"), "{}")

    @unittest.skipUnless(os.geteuid() == 0, "root makes root's files")
    def test_start_reads_the_config_only_for_an_ipv4_line(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d)
            os.chmod(top, 0o755)
            hosts, cfg = top / "agent-hosts", top / "config.json"
            hosts.write_text("10.211.77.1 8080\n")
            cfg.write_text(json.dumps({"root": "/var/lib/derm-auto"}))
            for f in (hosts, cfg):
                os.chmod(f, 0o644)
            with self.assertRaisesRegex(ap.ConfigError, "no llama_url"):
                ap.start(hosts, cfg, d)
            cfg.write_text(json.dumps({"llama_url": "http://10.211.77.1:8080"}))
            self.assertEqual(ap.start(hosts, cfg, d), {LLAMA})
            hosts.write_text("# nothing\n")
            cfg.unlink()
            self.assertEqual(ap.start(hosts, cfg, d), set())


class Grammar(unittest.TestCase):
    """T-4 (L-6)."""

    def test_targets(self):
        self.assertEqual(ap.target(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: x\r\n\r\n"), ("api.anthropic.com", 443))
        self.assertEqual(ap.target(b"CONNECT API.Anthropic.COM:443 HTTP/1.1\r\n\r\n"), ("api.anthropic.com", 443))
        self.assertEqual(ap.target(b"CONNECT 10.211.77.1:8080 HTTP/1.0\r\n\r\n"), LLAMA)
        for bad in (b"CONNECT user@a.com:443 HTTP/1.1\r\n\r\n", b"CONNECT a.com:443 HTTP/1.1 x\r\n\r\n",
                    b"CONNECT a.com:443 HTTP/1.1\n\n", b"CONNECT a.com:443 HTTP/1.1\r\nX: a\nY: b\r\n\r\n",
                    b"CONNECT a.com.:443 HTTP/1.1\r\n\r\n", b"CONNECT a.com:0443 HTTP/1.1\r\n\r\n",
                    b"CONNECT a.com:65536 HTTP/1.1\r\n\r\n", b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
                    b"CONNECT a.com HTTP/1.1\r\n\r\n", b"GET http://a.com/ HTTP/1.1\r\n\r\n",
                    b"CONNECT  a.com:443 HTTP/1.1\r\n\r\n", b"CONNECT a.com:443 HTTP/2\r\n\r\n",
                    "CONNECT ä.com:443 HTTP/1.1\r\n\r\n".encode()):
            with self.subTest(bad), self.assertRaises(ap.Refused):
                ap.target(bad)


class Hello(unittest.TestCase):
    """T-5 (L-3, L-4)."""

    def test_every_recorded_shape_passes(self):
        for run, types in SHAPES.items():
            with self.subTest(run):
                self.assertEqual(ap.server_name(hello(b"chatgpt.com", types)), "chatgpt.com")

    def test_pieces(self):
        h = hello(b"chatgpt.com", records=2)
        self.assertEqual(ap.server_name(h), "chatgpt.com")
        for n in range(len(h)):
            self.assertIsNone(ap.server_name(h[:n]), n)
        self.assertEqual(ap.server_name(hello(b"CHATGPT.com")), "chatgpt.com")
        self.assertEqual(ap.server_name(hello(b"a.com", extra=[0x0A0A])), "a.com")  # a GREASE type passes

    def test_refusals(self):
        codex = SHAPES["codex, stale ChatGPT (Codex 0.167.2)"]
        for why, h in (
            ("two server_name extensions", hello(types=[*codex, 0x0])),
            ("an extension twice", hello(types=[*codex, 0x17])),
            ("two names", hello(names=[b"a.com", b"b.com"])),
            ("no name", hello(types=[t for t in codex if t != 0])),
            ("an empty list", hello(names=[])),
            ("ECH", hello(extra=[0xFE0D])),
            ("a trailing dot", hello(b"a.com.")),
            ("not a handshake", b"\x17\x03\x03\x00\x05hello"),
            ("over 64 KiB", hello(extra=list(range(0x4000, 0x4000 + 70)))[:5] + b"\x00" * (70 * 1024)),
            ("a name longer than its bytes", long_entry()),
        ):
            with self.subTest(why), self.assertRaises(ap.Refused):
                ap.server_name(h)

    def test_over_64_kib_in_records(self):
        rec = b"\x16\x03\x01\x40\x00" + b"\x01\xff\xff\xff" + bytes(16380)
        with self.assertRaises(ap.Refused):
            ap.server_name(rec + (b"\x16\x03\x01\x40\x00" + bytes(16384)) * 4)


class Stand:
    """The proxy on a unix socket of its own, a stand-in echo upstream on
    127.0.0.1, a stand-in resolver and dial that never leave 127.0.0.1."""

    def __init__(self, entries, answers=None):
        self.resolved, self.dialed, self.lines, self.answers = [], [], [], answers or {}
        self.proxy = ap.Proxy(entries, resolve=self.resolve, dial=self.dial,
                              is_public=lambda a: a.startswith("93."), log=self.lines.append)

    async def resolve(self, host, port):
        self.resolved.append(host)
        a = self.answers.get(host, [[PUBLIC]])
        return a[min(len(self.resolved) - 1, len(a) - 1)]

    async def dial(self, addrs, port):
        self.dialed.append((list(addrs), port))
        return await asyncio.open_connection("127.0.0.1", self.up_port)

    async def __aenter__(self):
        self.d = tempfile.TemporaryDirectory()
        self.got = bytearray()

        async def echo(r, w):
            while (b := await r.read(65536)):
                self.got += b
                w.write(b)
                await w.drain()
            w.close()
        self.up = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.up_port = self.up.sockets[0].getsockname()[1]
        self.path = self.d.name + "/p.sock"
        self.server = await asyncio.start_unix_server(self.proxy.handle, self.path)
        return self

    async def __aexit__(self, *exc):
        self.server.close()
        self.up.close()
        self.d.cleanup()

    async def ask(self, head, after=b"", read=True):
        r, w = await asyncio.open_unix_connection(self.path)
        w.write(head + after)
        await w.drain()
        line = await asyncio.wait_for(r.readline(), 5)
        out = b""
        if read and line.startswith(b"HTTP/1.1 200"):
            await r.readline()
            w.write_eof()
            out = await asyncio.wait_for(r.read(), 5)
        w.close()
        return line, out


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 30))


class Proxying(unittest.TestCase):
    def test_1_and_5_a_listed_name_passes_unread_and_only_counts_are_logged(self):
        async def go():
            async with Stand({("chatgpt.com", 443)}) as s:
                payload = hello(b"chatgpt.com") + b"MARKER-SECRET-PAYLOAD"
                line, out = await s.ask(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n", payload)
                await asyncio.sleep(0.1)
                return s, line, out, payload
        s, line, out, payload = run(go())
        self.assertTrue(line.startswith(b"HTTP/1.1 200"), line)
        self.assertEqual(out, payload)
        self.assertEqual(bytes(s.got), payload)
        self.assertEqual(s.resolved, ["chatgpt.com"])
        self.assertEqual(s.dialed, [([PUBLIC], 443)])
        self.assertEqual(len(s.lines), 1, s.lines)
        self.assertRegex(s.lines[0], r"^passed chatgpt\.com 443 up %d down %d [0-9.]+s$" % (len(payload), len(payload)))
        self.assertNotIn("MARKER", "".join(s.lines))
        self.assertNotIn(PUBLIC, "".join(s.lines))

    def test_2_unlisted_is_refused_never_resolved_never_dialed(self):
        async def go():
            async with Stand({("chatgpt.com", 443), LLAMA}) as s:
                out = [await s.ask(h) for h in (
                    b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n", b"CONNECT chatgpt.com:80 HTTP/1.1\r\n\r\n",
                    b"CONNECT com:443 HTTP/1.1\r\n\r\n", b"CONNECT x.chatgpt.com:443 HTTP/1.1\r\n\r\n",
                    b"CONNECT 93.184.216.34:443 HTTP/1.1\r\n\r\n")]
                s.proxy.report()
                return s, out
        s, out = run(go())
        for line, _ in out:
            self.assertTrue(line.startswith(b"HTTP/1.1 403"), line)
        self.assertEqual((s.resolved, s.dialed), ([], []))
        self.assertIn("refused evil.example 443 x1", s.lines)
        self.assertEqual(len(s.lines), 5, s.lines)

    def test_3_a_hello_for_another_name_or_none_or_ech_dials_nothing(self):
        async def go():
            async with Stand({("chatgpt.com", 443)}) as s:
                for h in (hello(b"evil.example"), hello(types=[0x17, 0xD]), hello(b"chatgpt.com", extra=[0xFE0D]),
                          b"GET / HTTP/1.1\r\n\r\n"):
                    line, out = await s.ask(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n", h)
                    self.assertTrue(line.startswith(b"HTTP/1.1 200"), line)
                    self.assertEqual(out, b"")
                return s
        s = run(go())
        self.assertEqual((s.resolved, s.dialed), ([], []))

    def test_4_not_a_connect(self):
        async def go():
            async with Stand({("chatgpt.com", 443)}) as s:
                a = await s.ask(b"GET http://chatgpt.com/ HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n")
                b = await s.ask(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n" + b"X: y\r\n" * 2000 + b"\r\n")
                with mock.patch.object(ap, "HEAD_WAIT", 0.3):
                    c = await s.ask(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n")
                return s, (a, b, c)
        s, out = run(go())
        for line, _ in out:
            self.assertTrue(line.startswith(b"HTTP/1.1 403"), line)
        self.assertEqual(s.dialed, [])

    def test_t1_and_t6_the_llama_line_is_dialed_as_it_is_and_read_no_further(self):
        async def go():
            async with Stand({LLAMA}) as s:
                raw = b"\x00\x01not http at all MARKER\xff"
                ok = await s.ask(b"CONNECT 10.211.77.1:8080 HTTP/1.1\r\n\r\n", raw)
                refused = [await s.ask(b"CONNECT %s HTTP/1.1\r\n\r\n" % t) for t in (
                    b"127.0.0.1:8080", b"127.1:8080", b"2130706433:8080", b"0x7f000001:8080", b"[::1]:8080",
                    b"[::ffff:127.0.0.1]:8080", b"10.211.77.1:8081")]
                await asyncio.sleep(0.1)
                return s, raw, ok, refused
        s, raw, ok, refused = run(go())
        self.assertTrue(ok[0].startswith(b"HTTP/1.1 200"))
        self.assertEqual(ok[1], raw)
        self.assertEqual(s.dialed, [(["10.211.77.1"], 8080)])
        self.assertEqual(s.resolved, [])
        for line, _ in refused:
            self.assertTrue(line.startswith(b"HTTP/1.1 403"), line)
        self.assertNotIn("MARKER", "".join(s.lines))

    def test_t3_resolved_once_and_the_checked_addresses_are_dialed(self):
        async def go():
            async with Stand({("chatgpt.com", 443), ("auth.openai.com", 443)},
                             {"chatgpt.com": [[PUBLIC], [PRIVATE]], "auth.openai.com": [[PUBLIC, PRIVATE]]}) as s:
                a = await s.ask(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n", hello(b"chatgpt.com"))
                b = await s.ask(b"CONNECT auth.openai.com:443 HTTP/1.1\r\n\r\n", hello(b"auth.openai.com"))
                return s, a, b
        s, a, b = run(go())
        self.assertEqual(s.resolved, ["chatgpt.com", "auth.openai.com"])
        self.assertEqual(s.dialed, [([PUBLIC], 443)])
        self.assertEqual(b[1], b"")

    def test_8_limits(self):
        async def go():
            async with Stand({("chatgpt.com", 443)}) as s:
                with mock.patch.object(ap, "MAX_CONNS", 1), mock.patch.object(ap, "IDLE", 0.5):
                    r, w = await asyncio.open_unix_connection(s.path)
                    w.write(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n" + hello(b"chatgpt.com"))
                    await w.drain()
                    self.assertTrue((await r.readline()).startswith(b"HTTP/1.1 200"))
                    second = await s.ask(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n")
                    # The first goes quiet: closed after IDLE.
                    await r.readline()
                    rest = await asyncio.wait_for(r.read(), 5)
                    w.close()
                return second, rest
        second, rest = run(go())
        self.assertTrue(second[0].startswith(b"HTTP/1.1 403"), second)
        self.assertEqual(rest, hello(b"chatgpt.com"))


class RefusalCounts(unittest.TestCase):
    """Review B-N2: the per-host counts between two reports are bounded."""

    def test_the_counts_are_capped(self):
        lines = []
        proxy = ap.Proxy(set(), log=lines.append)
        for n in range(ap.MAX_REFUSED * 3):
            with self.assertRaises(ap.Refused):
                proxy.refuse(f"h{n}.example", 443, "x")
        self.assertLessEqual(len(proxy.refused), ap.MAX_REFUSED + 1)
        proxy.report()
        self.assertEqual(len(lines), ap.MAX_REFUSED + 1)
        self.assertEqual(lines[-1], f"refused (other hosts) - x{ap.MAX_REFUSED * 2}")
        self.assertEqual(sum(int(x.rsplit("x", 1)[1]) for x in lines), ap.MAX_REFUSED * 3)


class Activation(unittest.TestCase):
    """Test 7: it serves systemd's fd 3 and binds nothing itself."""

    CHILD = """
import os, socket, sys
sys.path.insert(0, sys.argv[1])
from autolib import agentproxy as ap
fd = int(sys.argv[2])
if fd >= 0:
    os.dup2(fd, 3)
env = dict(os.environ, LISTEN_PID=str(os.getpid()), LISTEN_FDS="1") if sys.argv[3] == "systemd" else dict(os.environ)
try:
    s = ap.listen_socket(env)
    print("served", s.family == socket.AF_UNIX)
except ap.ListError as e:
    print("refused", e)
"""

    def child(self, fd, how):
        p = subprocess.run([sys.executable, "-I", "-c", self.CHILD, str(REPO / "scripts/auto/lib"), str(fd), how],
                           capture_output=True, text=True, pass_fds=() if fd < 0 else (fd,), timeout=30)
        return p.stdout.strip() + p.stderr

    def test_fd_3_from_systemd(self):
        with tempfile.TemporaryDirectory() as d, socket.socket(socket.AF_UNIX) as s:
            s.bind(d + "/p.sock")
            s.listen()
            self.assertEqual(self.child(s.fileno(), "systemd"), "served True")
            self.assertTrue(self.child(s.fileno(), "plain").startswith("refused"))
        with socket.socket(socket.AF_INET) as t:
            self.assertTrue(self.child(t.fileno(), "systemd").startswith("refused"))

    def test_main_without_a_socket_exits_2(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("LISTEN_")}
        p = subprocess.run([str(REPO / "scripts/auto/bin/auto-agent-proxy")], capture_output=True, text=True, env=env,
                           timeout=30)
        self.assertEqual(p.returncode, 2, p.stderr)


if __name__ == "__main__":
    unittest.main()
