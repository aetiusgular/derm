"""The test VM's way out (autolib/egress.py; Tony's call C40)."""

import asyncio
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts/auto/lib"))
from autolib import egress  # noqa: E402

LIST = REPO / "scripts/auto/net/egress-hosts"


def hello(name):
    out = ssl.MemoryBIO()
    c = ssl.create_default_context()
    c.check_hostname = name is not None
    if name is None:
        c.verify_mode = ssl.CERT_NONE
    o = c.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        o.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def query(name, qtype=1, qid=b"\x12\x34"):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return qid + b"\1\0\0\1\0\0\0\0\0\0" + labels + b"\0" + qtype.to_bytes(2, "big") + b"\0\1"


class Names(unittest.TestCase):
    def test_the_server_name_of_a_real_hello_in_any_pieces(self):
        h = hello("API.Anthropic.com")
        self.assertEqual(egress.sni(h), "api.anthropic.com")
        for i in (0, 4, 5, 60, len(h) - 1):
            self.assertIsNone(egress.sni(h[:i]))
        # The same message in two TLS records.
        two = h[:3] + (20).to_bytes(2, "big") + h[5:25] + h[:3] + (len(h) - 25).to_bytes(2, "big") + h[25:]
        self.assertEqual(egress.sni(two), "api.anthropic.com")

    def test_no_name_a_hidden_name_and_no_tls(self):
        self.assertEqual(egress.sni(hello(None)), "")
        h = hello("chatgpt.com")
        # An encrypted ClientHello: the outer name is not the one that counts.
        body = bytearray(h[5:])
        p = 4 + 34
        p += 1 + body[p]
        p += 2 + int.from_bytes(body[p : p + 2], "big")
        p += 1 + body[p]
        ext = b"\xfe\x0d\0\1\0"
        n = int.from_bytes(body[p : p + 2], "big") + len(ext)
        body[p : p + 2] = n.to_bytes(2, "big")
        body += ext
        body[1:4] = (len(body) - 4).to_bytes(3, "big")
        self.assertEqual(egress.sni(h[:3] + len(body).to_bytes(2, "big") + bytes(body)), "")
        for bad in (b"SSH-2.0-x\r\n", b"\x16\x03\x01\0\x05\2\0\0\1\0"):
            with self.assertRaises(ValueError):
                egress.sni(bad)

    def test_an_http_request(self):
        self.assertEqual(egress.http_host(b"GET / HTTP/1.1\r\nHost: Archive.Ubuntu.com:80\r\n\r\n"), "archive.ubuntu.com")
        self.assertIsNone(egress.http_host(b"GET / HTTP/1.1\r\nHost: a"))
        self.assertEqual(egress.http_host(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"), "")


class List(unittest.TestCase):
    def test_each_host_has_a_class_a_step_and_a_reason(self):
        hosts = egress.load_hosts(LIST.read_text())
        self.assertEqual(
            {h for (h, _), when in hosts.items() if when == "always"},
            {
                "api.anthropic.com",
                "platform.claude.com",
                "chatgpt.com",
                "auth.openai.com",
                "index.crates.io",
                "static.crates.io",
            },
        )
        for line in LIST.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                self.assertRegex(line, r"# .+(Source|Measured|The same)", line)

    def test_every_host_the_vms_scripts_fetch_from_is_listed(self):
        hosts = {h for h, _ in egress.load_hosts(LIST.read_text())}
        for f in ("gate.py", "provision.sh"):
            for h in re.findall(r"https://([a-z0-9.-]+)", (REPO / "tests/vm" / f).read_text()):
                self.assertIn(h, hosts, f)

    def test_a_bad_line_stops_the_service(self):
        for bad in ("*.evil.com 443 always", "a.com 443 sometimes"):
            with self.assertRaises(ValueError):
                egress.load_hosts(bad)


class Answers(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.e = egress.Egress(LIST, self.d / "mode", self.d / "class")
        self.asked = []

        async def ask(q):
            self.asked.append(q)
            return q[:2] + b"\x81\x80" + q[4:]

        self.e.ask = ask

    def ans(self, q):
        return asyncio.run(self.e.answer(q))

    def test_a_listed_name_is_asked_anew_and_another_never_leaves_the_host(self):
        q = query("index.crates.io")
        self.assertEqual(self.ans(q + b"data hidden after the question")[2:4], b"\x81\x80")
        self.assertEqual(self.asked, [q])
        self.assertEqual(self.ans(query("c2VjcmV0.evil.example"))[3] & 15, 3)
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(self.e.seen[-1][1:], ("blocked", "c2vjcmv0.evil.example (DNS)"))

    def test_only_addresses_are_answered(self):
        for t in (16, 64, 65):
            a = self.ans(query("chatgpt.com", t))
            self.assertEqual((a[3] & 15, a[6:8]), (0, b"\0\0"))
        self.assertEqual(self.asked, [])

    def test_log_mode_passes_and_says_so(self):
        (self.d / "mode").write_text("log\n")
        self.ans(query("example.com", 16))
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(self.e.seen[-1][1], "would block")

    def test_a_host_anyone_can_upload_to_opens_only_without_the_sign_in(self):
        self.assertFalse(self.e.allowed("github.com", 443))
        (self.d / "class").write_text("signin\n")
        self.assertFalse(self.e.allowed("github.com", 443))
        (self.d / "class").write_text("no-signin\n")
        self.assertTrue(self.e.allowed("github.com", 443))
        self.assertFalse(self.e.allowed("github.com", 22))
        self.assertTrue(self.e.allowed("api.anthropic.com", 443))

    def test_junk_gets_no_answer(self):
        for q in (b"", b"\0" * 16, query("a.b")[:-3], query("a")[:12] + b"\xc0\x0c\0\1\0\1"):
            self.assertIsNone(self.ans(q))


def can_net():
    return (
        os.geteuid() == 0
        and shutil.which("nft")
        and shutil.which("ip")
        and subprocess.run(["unshare", "-n", "ip", "link", "add", "x", "type", "veth"], capture_output=True).returncode == 0
    )


@unittest.skipUnless(can_net(), "needs root, nft and network namespaces")
class Real(unittest.TestCase):
    """The real tables and service between two network namespaces."""

    def run_mode(self, mode):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(
                ["unshare", "-n", sys.executable, "-I", str(REPO / "tests/auto/egress_net.py"), str(REPO), d, mode],
                capture_output=True,
                text=True,
                timeout=90,
            )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return json.loads(next(x for x in p.stdout.splitlines() if x.startswith("{")))

    def test_on(self):
        r = self.run_mode("on")
        self.assertEqual(r["listed"], "index.crates.io")  # dialled by its name, not by the address the VM chose
        for k in ("unlisted", "noname", "ssh", "lan", "dns_unlisted", "udp"):
            self.assertIsNone(r[k], k)
        self.assertTrue(r["dns_listed"])
        self.assertTrue(r["dns_other_server"])
        for x in ("blocked evil.example:443", "blocked 93.184.216.34:443 (no name)", "blocked 93.184.216.34:22"):
            self.assertIn(x, r["report"])

    def test_log_only(self):
        r = self.run_mode("log")
        self.assertEqual(r["listed"], "index.crates.io")
        for k in ("unlisted", "ssh"):
            self.assertEqual(r[k], "93.184.216.34", k)
        self.assertIsNone(r["lan"])
        self.assertIn("would block evil.example:443", r["report"])


if __name__ == "__main__":
    unittest.main()
