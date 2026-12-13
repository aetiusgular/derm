"""The step planlive: its tunnel's rules, what it reads of Claude Code's debug
file, and what it prints, on every path."""

import base64
import contextlib
import io
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import planinfo  # noqa: E402
import planlive  # noqa: E402

S = "canary"


def ask(t, line, auth=True):
    c = socket.create_connection(("127.0.0.1", t.port), 5)
    head = line
    if auth is True:
        head += "Proxy-Authorization: Basic " + base64.b64encode(f"{t.user}:{t.secret}".encode()).decode() + "\r\n"
    elif auth:
        head += auth
    c.sendall((head + "\r\n").encode())
    c.settimeout(5)
    return c, c.recv(200).decode()


class TunnelRules(unittest.TestCase):
    def setUp(self):
        self.up = socket.socket()
        self.up.bind(("127.0.0.1", 0))
        self.up.listen(1)
        self.t = planlive.Tunnel({"auth.openai.com"})
        self.t.connect = lambda host: socket.create_connection(self.up.getsockname(), 5)
        self.addCleanup(self.t.close)
        self.addCleanup(self.up.close)

    def test_only_a_named_host_on_443_with_the_credential(self):
        for line, auth, want in (
            ("CONNECT auth.openai.com:443 HTTP/1.1\r\n", False, "407"),
            ("CONNECT auth.openai.com:443 HTTP/1.1\r\n", "Proxy-Authorization: Basic eDp5\r\n", "407"),
            ("CONNECT chatgpt.com:443 HTTP/1.1\r\n", True, "403"),
            (f"CONNECT {S}.example:443 HTTP/1.1\r\n", True, "403"),
            ("CONNECT auth.openai.com:80 HTTP/1.1\r\n", True, "403"),
            ("GET http://auth.openai.com/ HTTP/1.1\r\n", True, "403"),
        ):
            c, got = ask(self.t, line, auth)
            c.close()
            self.assertIn(want, got.split("\r\n")[0], line)
        names = [r[0] for r in self.t.seen]
        self.assertNotIn(f"{S}.example", names)
        self.assertIn("another name", names)

    def test_a_passed_connection_carries_bytes_unread_both_ways(self):
        def server():
            s, _ = self.up.accept()
            s.sendall(s.recv(100)[::-1])
            s.close()

        threading.Thread(target=server, daemon=True).start()
        c, got = ask(self.t, "CONNECT auth.openai.com:443 HTTP/1.1\r\n")
        self.assertTrue(got.startswith("HTTP/1.1 200"), got)
        c.sendall(b"hello")
        self.assertEqual(c.recv(100), b"olleh")
        c.close()
        for _ in range(50):
            if self.t.seen and self.t.seen[0][3]:
                break
            threading.Event().wait(0.05)
        self.assertEqual(self.t.seen[0], ["auth.openai.com", "passed", 5, 5])


class Reads(unittest.TestCase):
    def test_the_debug_file_gives_counts_of_fixed_lines_alone(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "debug.txt")
            self.assertIsNone(planlive.debug_lines(str(f)))
            f.write_text(f"x {S}@a.b {planlive.LINES[0]} {S}\nsk-ant-{S}\n{planlive.LINES[0]}\n")
            got = planlive.debug_lines(str(f))
            self.assertEqual(got, {planlive.LINES[0]: 2, planlive.LINES[1]: 0, planlive.LINES[2]: 0})
            self.assertNotIn(S, repr(got))

    def test_the_tunnel_and_debug_lines_print_on_every_path(self):
        for harness in ("claude-code", "codex"):
            with mock.patch.object(planinfo, "claude", side_effect=planinfo.Told("x")), \
                    mock.patch.object(planinfo, "codex", side_effect=planinfo.Told("x")), \
                    mock.patch.object(planlive.os, "chown"), mock.patch.object(planlive.pwd, "getpwnam"), \
                    mock.patch.object(planinfo, "counters", return_value={}), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planinfo.safely(planlive.one, harness, "me", "/store")
            text = out.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("tunnel: nothing asked", text)
            self.assertIn("no answer after", text)
            self.assertNotIn("network:", text, "the machine's counters are not the program's")
            self.assertEqual("debug file: not written" in text, harness == "claude-code", text)
            self.assertTrue(text.endswith("FAIL: x\n"), text)

    def test_no_turn_by_name_only_and_derms_hosts(self):
        text = (VM / "steps/planlive.sh").read_text()
        self.assertNotIn("TURNS", text + (VM / "planlive.py").read_text())
        self.assertNotIn("planlive", (VM / "steps/ORDER").read_text().split())
        rust = (VM.parents[1] / "crates/derm-cli/src/run/harness.rs")
        if rust.exists():
            for h in ("platform.claude.com:443", "auth.openai.com:443", "chatgpt.com:443"):
                self.assertIn(h, rust.read_text())


class Real(unittest.TestCase):
    """The whole step with stand-ins for the programs and the user."""

    def test_signed_in_stand_ins_pass(self):
        with tempfile.TemporaryDirectory() as d:
            for h in ("claude-code", "codex"):
                os.mkdir(Path(d, h))

            def claude(user, home, store, more=None, words=()):
                Path(words[1]).write_text(planlive.LINES[0] + "\n")
                return {"loggedIn": True, "subscriptionType": "max", "orgName": S}, True

            def codex(user, home, store, more=None, refresh=False):
                assert refresh and more["HTTPS_PROXY"].startswith("http://derm:")
                return {"account": {"type": "chatgpt", "planType": "plus", "email": S}}, True

            with mock.patch.object(planinfo, "claude", claude), mock.patch.object(planinfo, "codex", codex), \
                    mock.patch.object(planlive.os, "chown"), mock.patch.object(planlive.pwd, "getpwnam"), \
                    mock.patch.object(planinfo, "counters", return_value={}), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planinfo.safely(planlive.main, "me", d)
            text = out.getvalue()
            self.assertEqual(rc, 0, text)
            self.assertIn("key subscriptionType = max", text)
            self.assertIn("key account.planType = plus", text)
            self.assertIn(f'"{planlive.LINES[0]}" 1', text)
            self.assertNotIn(S, text)
            self.assertTrue(text.endswith("PASS: both answered\n"), text)


if __name__ == "__main__":
    unittest.main()
