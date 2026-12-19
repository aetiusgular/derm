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


def rr_name(name, known=None):
    """A name in wire form; `known` {suffix: offset} turns a known suffix into a
    compression pointer (RFC 1035 4.1.4), as real resolvers send."""
    labels = name.split(".")
    out = b""
    for i in range(len(labels)):
        rest = ".".join(labels[i:])
        if known and rest in known:
            return out + (0xC000 | known[rest]).to_bytes(2, "big")
        out += bytes([len(labels[i])]) + labels[i].encode()
    return out + b"\0"


# Tony's rig, 19 Dec 2026, run t-20261219-0529 (dig on the rig host):
#   index.crates.io.        CNAME fastly-index.crates.io.
#   fastly-index.crates.io. CNAME dualstack.k.sni.global.fastly.net.
#   dualstack.k.sni.global.fastly.net. A 167.82.18.137
# The TTLs here are the test's own (the dig output was not kept).
CRATES = [
    ("index.crates.io", 5, "fastly-index.crates.io", 300),
    ("fastly-index.crates.io", 5, "dualstack.k.sni.global.fastly.net", 120),
    ("dualstack.k.sni.global.fastly.net", 1, "167.82.18.137", 30),
]


def response(q, records, rcode=0):
    """A resolver's answer to the query `q`, the records' names compressed
    against the question and each other as dnsmasq's answers are."""
    out = bytearray(q[:2] + bytes([0x81, 0x80 | rcode]) + b"\0\1" + len(records).to_bytes(2, "big") + b"\0\0\0\0")
    out += q[12:]
    known = {}
    qname = egress.question(q)[1]
    parts = qname.split(".")
    off = 12
    for i in range(len(parts)):
        known.setdefault(".".join(parts[i:]), off)
        off += 1 + len(parts[i])
    for owner, t, data, ttl in records:
        here = len(out)
        o = rr_name(owner, known)
        if owner not in known:
            known[owner] = here
        out += o + t.to_bytes(2, "big") + b"\0\1" + ttl.to_bytes(4, "big")
        if t == 5:
            rd = rr_name(data, known)
            known.setdefault(data, len(out) + 2)
        else:
            rd = bytes(int(x) for x in data.split("."))
        out += len(rd).to_bytes(2, "big") + rd
    return bytes(out)


class Chains(unittest.TestCase):
    """A CNAME target of an allowed name is answered for as long as the chain
    the service itself fetched holds it, and never opens TCP (finding of 19 Dec:
    `NET blocked dualstack.k.sni.global.fastly.net (DNS)`, cargo could not
    reach index.crates.io under `on`)."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        (self.d / "mode").write_text("on\n")
        self.e = egress.Egress(LIST, self.d / "mode", self.d / "class")
        self.clock = [1000.0]
        self.e.now = lambda: self.clock[0]
        self.asked = []

        async def ask(q):
            name = egress.question(q)[1]
            self.asked.append(name)
            chain = [r for r in CRATES if r[0] == name]
            while chain and chain[-1][1] == 5:
                chain += [r for r in CRATES if r[0] == chain[-1][2]]
            return response(q, chain)

        self.e.ask = ask

    def ans(self, name, qtype=1):
        return asyncio.run(self.e.answer(query(name, qtype)))

    def test_a_target_is_answered_after_its_allowed_name(self):
        a = self.ans("index.crates.io")
        self.assertEqual(a[3] & 15, 0)
        a = self.ans("dualstack.k.sni.global.fastly.net")
        self.assertEqual(a[3] & 15, 0, "refused")
        self.assertEqual(a[-4:], bytes([167, 82, 18, 137]))
        a = self.ans("fastly-index.crates.io", 28)  # the middle of the chain, another type
        self.assertEqual(a[3] & 15, 0, "refused")
        self.assertEqual(self.asked[-1], "fastly-index.crates.io")
        self.assertNotIn("blocked", " ".join(w for _, w, _ in self.e.seen))

    def test_a_target_with_no_allowed_lookup_before_it_is_refused(self):
        a = self.ans("dualstack.k.sni.global.fastly.net")
        self.assertEqual(a[3] & 15, 3)
        self.assertEqual(self.asked, [])
        self.assertEqual(self.e.seen[-1][1:], ("blocked", "dualstack.k.sni.global.fastly.net (DNS)"))

    def test_a_target_ends_with_its_records_ttl(self):
        self.ans("index.crates.io")
        self.clock[0] += 100  # within both links' TTLs (300, 120)
        self.assertEqual(self.ans("dualstack.k.sni.global.fastly.net")[3] & 15, 0)
        self.clock[0] += 60  # past the second link's 120 s (and any grace)
        self.assertEqual(self.ans("dualstack.k.sni.global.fastly.net")[3] & 15, 3)
        self.assertEqual(self.ans("fastly-index.crates.io")[3] & 15, 0)  # the first link still holds it
        self.clock[0] += 300
        self.assertEqual(self.ans("fastly-index.crates.io")[3] & 15, 3)

    def test_a_target_never_opens_tcp(self):
        self.ans("index.crates.io")
        self.assertEqual(self.ans("dualstack.k.sni.global.fastly.net")[3] & 15, 0)
        for port in (443, 80, None):
            self.assertFalse(self.e.allowed("dualstack.k.sni.global.fastly.net", port))
            self.assertFalse(self.e.allowed("fastly-index.crates.io", port))
        self.assertTrue(self.e.allowed("index.crates.io", 443))

    def test_the_log_line_names_the_allowed_name(self):
        import contextlib
        import io

        self.ans("index.crates.io")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.ans("dualstack.k.sni.global.fastly.net")
        self.assertIn("admitted dualstack.k.sni.global.fastly.net (DNS) as a CNAME of index.crates.io", out.getvalue())

    def test_a_long_ttl_is_cut_to_the_cap_for_the_vm_too(self):
        # Otherwise the VM's cache would hold the chain past the admission and
        # ask the target again once it has ended (systemd-resolved follows a
        # cached CNAME and asks its target anew).
        real = list(CRATES)
        CRATES[0] = ("index.crates.io", 5, "fastly-index.crates.io", 86400)
        self.addCleanup(lambda: CRATES.__setitem__(0, real[0]))
        a = self.ans("index.crates.io")
        links, _ = egress.cnames(a, a[:2], "index.crates.io")
        self.assertLessEqual(links["fastly-index.crates.io"], egress.CNAME_TTL_MAX)
        ttl = int.from_bytes(a[12 + 21 + 2 + 2 + 2 : 12 + 21 + 2 + 2 + 2 + 4], "big")  # the first record's TTL
        self.assertEqual(ttl, egress.CNAME_TTL_MAX)
        self.clock[0] += egress.CNAME_TTL_MAX + 60
        self.assertEqual(self.ans("fastly-index.crates.io")[3] & 15, 3)

    def test_only_the_chain_of_the_question_is_admitted(self):
        async def ask(q):
            # An answer with a CNAME that does not start at the question, and
            # one for another question altogether.
            name = egress.question(q)[1]
            if name == "index.crates.io":
                return response(q, [("evil.example", 5, "c2vjcmv0.evil.example", 60),
                                    ("index.crates.io", 1, "151.101.1.1", 60)])
            return response(query("chatgpt.com", qid=q[:2]), [("chatgpt.com", 5, "other.example", 60)])

        self.e.ask = ask
        self.ans("index.crates.io")
        self.ans("static.crates.io")
        for n in ("evil.example", "c2vjcmv0.evil.example", "other.example"):
            self.assertEqual(self.ans(n)[3] & 15, 3, n)

    def test_the_table_is_bounded(self):
        for i in range(egress.MAX_CNAMES + 50):
            self.e.admit({"t%d.example" % i: 60}, "index.crates.io", None)
        self.assertLessEqual(len(self.e.cnames), egress.MAX_CNAMES)


class Parse(unittest.TestCase):
    """The answer section comes from the internet: every read is bounded."""

    def q(self):
        return query("index.crates.io")

    def test_a_real_chain_with_pointers(self):
        q = self.q()
        a = response(q, CRATES)
        links, out = egress.cnames(a, q[:2], "index.crates.io")
        self.assertEqual(links, {"fastly-index.crates.io": 300, "dualstack.k.sni.global.fastly.net": 120})
        self.assertEqual(out, a)

    def test_loops_and_bad_pointers_are_refused(self):
        q = self.q()
        head = q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:]
        rest = b"\0\5\0\1\0\0\0\x3c\0\2\xc0\x0c"
        here = len(head)
        for owner in (
            (0xC000 | here).to_bytes(2, "big"),  # points at itself
            (0xC000 | (here + 5)).to_bytes(2, "big"),  # forward
            (0xC000 | 0x3FFF).to_bytes(2, "big"),  # past the end
            b"\x40abc",  # an extended label type
            b"\x05ab",  # cut
            b"\x01\xff\0",  # not ascii
            b"\xc0\x04",  # into the header
        ):
            with self.assertRaises(ValueError, msg=owner):
                egress.cnames(head + owner + rest, q[:2], "index.crates.io")
        # A label, then a pointer back to that same label: backward, yet a loop.
        with self.assertRaises(ValueError):
            egress.cnames(head + b"\x01a" + (0xC000 | here).to_bytes(2, "big") + rest, q[:2], "index.crates.io")

    def test_counts_past_the_end_and_the_wrong_answer(self):
        q = self.q()
        a = response(q, CRATES)
        with self.assertRaises(ValueError):
            egress.cnames(a[:6] + b"\0\x09" + a[8:], q[:2], "index.crates.io")
        with self.assertRaises(ValueError):
            egress.cnames(a[:-3], q[:2], "index.crates.io")
        with self.assertRaises(ValueError):
            egress.cnames(a, b"\0\0", "index.crates.io")  # another id
        with self.assertRaises(ValueError):
            egress.cnames(a, q[:2], "static.crates.io")  # another question
        with self.assertRaises(ValueError):
            egress.cnames(q, q[:2], "index.crates.io")  # a query, not an answer

    def test_a_ttl_with_the_top_bit_set_is_zero(self):
        # RFC 2181 section 8, as systemd-resolved reads it (resolved-dns-packet.c).
        q = self.q()
        links, out = egress.cnames(response(q, [("index.crates.io", 5, "a.example", 0x80000010)]), q[:2], "index.crates.io")
        self.assertEqual(links, {"a.example": 0})
        self.assertEqual(out[39:43], bytes(4))

    def test_a_chain_longer_than_a_resolver_follows_stops(self):
        recs = [("c%d.example" % i, 5, "c%d.example" % (i + 1), 60) for i in range(40)]
        recs[0] = ("index.crates.io", 5, "c1.example", 60)
        q = self.q()
        links, _ = egress.cnames(response(q, recs), q[:2], "index.crates.io")
        self.assertEqual(len(links), egress.CNAME_DEPTH)

    def test_a_cname_loop_in_the_records_ends(self):
        recs = [("index.crates.io", 5, "a.example", 60), ("a.example", 5, "b.example", 60), ("b.example", 5, "a.example", 60)]
        q = self.q()
        links, _ = egress.cnames(response(q, recs), q[:2], "index.crates.io")
        self.assertEqual(set(links), {"a.example", "b.example"})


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
        # A CNAME target: refused before its listed name was asked, answered
        # after (asked in that order, the second after dns_listed), never by TCP.
        self.assertIsNone(r["dns_target_cold"])
        self.assertEqual(r["dns_target"], "5db8d822")  # 93.184.216.34
        self.assertIsNone(r["target_tcp"])
        self.assertIn("blocked dualstack.k.sni.global.fastly.net:443", r["report"])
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
