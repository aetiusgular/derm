"""The step planlive: its tunnel's rules, what it reads of Claude Code's debug
file, and what it prints, on every path."""

import base64
import contextlib
import io
import os
import socket
import subprocess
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
    """The whole step with stand-ins for the programs and the user. Changed in
    fix round 1 (review L-3): the stand-ins ask their vendor through the
    tunnel, as a passing harness must, and the last line is the route; it was
    "PASS: both answered" with no question asked."""

    def test_signed_in_stand_ins_that_ask_their_vendor_pass_as_route_b(self):
        up = socket.socket()
        up.bind(("127.0.0.1", 0))
        up.listen(4)
        self.addCleanup(up.close)

        def serve():
            while True:
                try:
                    s, _ = up.accept()
                except OSError:
                    return
                s.sendall(s.recv(100))
                s.close()

        threading.Thread(target=serve, daemon=True).start()

        def through(more, host):
            url = more["HTTPS_PROXY"]
            cred, port = url.split("//")[1].split("@")
            c = socket.create_connection(("127.0.0.1", int(port.split(":")[1])), 5)
            auth = base64.b64encode(cred.encode()).decode()
            c.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
            assert c.recv(200).startswith(b"HTTP/1.1 200")
            c.sendall(b"hello")
            assert c.recv(100) == b"hello"
            c.close()

        with tempfile.TemporaryDirectory() as d:
            for h in ("claude-code", "codex"):
                os.mkdir(Path(d, h))

            def claude(user, home, store, more=None, words=(), limit=None):
                through(more, "platform.claude.com")
                Path(words[1]).write_text(planlive.LINES[0] + "\n")
                return {"loggedIn": True, "subscriptionType": "max", "orgName": S}, True

            def codex(user, home, store, more=None, refresh=False, limit=None):
                assert refresh and more["HTTPS_PROXY"].startswith("http://derm:")
                through(more, "auth.openai.com")
                return {"account": {"type": "chatgpt", "planType": "plus", "email": S}}, True

            with mock.patch.object(planinfo, "claude", claude), mock.patch.object(planinfo, "codex", codex), \
                    mock.patch.object(planlive.os, "chown"), mock.patch.object(planlive.pwd, "getpwnam"), \
                    mock.patch.object(planlive, "control", return_value=None), \
                    mock.patch.object(planlive.Tunnel, "connect", lambda _, host: socket.create_connection(up.getsockname())), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planinfo.safely(planlive.main, "me", d)
            text = out.getvalue()
            self.assertEqual(rc, 0, text)
            self.assertIn("key subscriptionType = max", text)
            self.assertIn("key account.planType = plus", text)
            self.assertIn(f'"{planlive.LINES[0]}" 1', text)
            self.assertIn("tunnel: platform.claude.com, passed, 5 bytes out, 5 bytes back", text)
            for h in ("claude-code", "codex"):
                self.assertIn(f"{h}: asked the vendor: yes\n{h}: answered with a plan: yes\n", text)
            self.assertNotIn(S, text)
            self.assertTrue(text.endswith("PASS: route B: each harness asked its vendor and answered with a plan\n"), text)



class Round1(unittest.TestCase):
    """Fix round 1 of the review of 176b2fd3: L-1 to L-5."""

    def test_l1_each_program_gets_120_s_and_a_kill_is_named(self):
        self.assertEqual((planinfo.LIMIT, planlive.LIMIT), (30, 120))
        got = {}

        def claude(user, home, store, more=None, words=(), limit=None):
            got["claude"] = limit
            planinfo.killed.append("claude")
            raise planinfo.Told("x")

        def codex(user, home, store, more=None, refresh=False, limit=None):
            got["codex"] = limit
            return {"account": None}, False

        with mock.patch.object(planinfo, "claude", claude), mock.patch.object(planinfo, "codex", codex), \
                mock.patch.object(planlive.os, "chown"), mock.patch.object(planlive.pwd, "getpwnam"), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            planinfo.safely(planlive.one, "claude-code", "me", "/store")
            planinfo.safely(planlive.one, "codex", "me", "/store")
        self.assertEqual(got, {"claude": 120, "codex": 120})
        self.assertIn("killed at its limit of 120 s: claude\n", out.getvalue())
        self.assertEqual(out.getvalue().count("killed at"), 1)

    def test_l1_a_program_past_its_limit_is_named_as_killed(self):
        with tempfile.TemporaryDirectory() as d:
            prog = Path(d, "claude")
            prog.write_text(f"#!{sys.executable} -I\nimport time\ntime.sleep(60)\n")
            prog.chmod(0o755)

            def start(user, home, env, argv):
                import subprocess
                return subprocess.Popen([str(prog)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, start_new_session=True)

            del planinfo.killed[:]
            import subprocess
            with mock.patch.object(planinfo, "start", start), self.assertRaises(subprocess.TimeoutExpired):
                planinfo.claude("me", d, "/store", limit=0.5)
            self.assertEqual(planinfo.killed, ["claude"])

    def test_l2_only_derms_sign_in_hosts_and_public_addresses(self):
        # Changed in fix round 2 (H-1): an account chat's tunnel admits
        # `account_sign_in_hosts` (run/harness.rs:98, chat.rs:906), which for
        # Codex is chatgpt.com too; round 1 took `sign_in_hosts` and refused it.
        self.assertEqual(planlive.HOSTS, {"claude-code": {"platform.claude.com"}, "codex": {"auth.openai.com", "chatgpt.com"}})
        t = planlive.Tunnel(planlive.HOSTS["codex"])
        self.addCleanup(t.close)
        c, got = ask(t, "CONNECT api.anthropic.com:443 HTTP/1.1\r\n")
        c.close()
        self.assertIn("403", got)
        self.assertEqual(t.seen[-1][:2], ["api.anthropic.com", "refused: not derm's"])
        for addr in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "100.64.0.1"):
            with mock.patch.object(t, "lookup", return_value=[(0, 0, 0, "", (addr, 443))]):
                c, got = ask(t, "CONNECT auth.openai.com:443 HTTP/1.1\r\n")
                c.close()
            self.assertIn("403", got, addr)
            self.assertEqual(t.seen[-1][:2], ["auth.openai.com", "refused: not a public address"], addr)
        text = (VM / "steps/planlive.sh").read_text() + (VM / "planlive.py").read_text()
        self.assertIn("shows nothing about derm's own tunnel", text)

    def test_l3_the_last_line_is_the_route(self):
        rows = {"claude-code": [["platform.claude.com", "passed", 10, 99]], "codex": [["auth.openai.com", "passed", 9, 9]]}
        answers = {"claude-code": {"subscriptionType": "max"}, "codex": {"account": {"planType": "plus"}}}
        self.assertTrue(planlive.asked("claude-code", rows["claude-code"]))
        self.assertFalse(planlive.asked("claude-code", [["api.anthropic.com", "refused: not derm's", 0, 0]]))
        self.assertFalse(planlive.asked("codex", [["auth.openai.com", "passed", 9, 0]]), "nothing came back")
        self.assertTrue(planlive.has_plan(answers["claude-code"]))
        self.assertTrue(planlive.has_plan(answers["codex"]))
        self.assertFalse(planlive.has_plan({"subscriptionType": "canary"}))
        self.assertFalse(planlive.has_plan({"account": None}))
        # Changed in fix round 2 (M-1): the route takes each harness's outcome.
        both = {h: planlive.PLAN for h in rows}
        self.assertEqual(planlive.route(both), "route B: each harness asked its vendor and answered with a plan")
        self.assertTrue(planlive.route({**both, "claude-code": planlive.NOTHING}).startswith("route A needed: claude-code"))

    def test_l3_a_harness_that_never_asked_does_not_pass(self):
        with tempfile.TemporaryDirectory() as d:
            for h in ("claude-code", "codex"):
                os.mkdir(Path(d, h))

            def claude(user, home, store, more=None, words=(), limit=None):
                return {"loggedIn": True, "subscriptionType": "max"}, True

            def codex(user, home, store, more=None, refresh=False, limit=None):
                return {"account": {"type": "chatgpt", "planType": "plus"}}, True

            with mock.patch.object(planinfo, "claude", claude), mock.patch.object(planinfo, "codex", codex), \
                    mock.patch.object(planlive.os, "chown"), mock.patch.object(planlive.pwd, "getpwnam"), \
                    mock.patch.object(planlive, "control", return_value=None), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planinfo.safely(planlive.main, "me", d)
            text = out.getvalue()
            self.assertEqual(rc, 1, text)
            for h in ("claude-code", "codex"):
                self.assertIn(f"{h}: asked the vendor: no\n", text)
                self.assertIn(f"{h}: answered with a plan: yes\n", text)
            self.assertNotIn("PASS", text)
            # Changed in fix round 2 (M-1): the outcome by name.
            self.assertTrue(text.endswith("FAIL: route A needed: claude-code asked nothing; codex asked nothing\n"), text)

    def test_l4_a_direct_connection_must_fail(self):
        # Changed in fix round 2 (M-2): the control is root's reach, then the
        # account's refusal; a connection as the account still fails the step.
        with mock.patch.object(planlive, "reach", side_effect=["connected", "connected"]), \
                mock.patch.object(planlive.os, "stat"), contextlib.redirect_stdout(io.StringIO()) as out:
            rc = planinfo.safely(planlive.main, "me", "/stores")
        self.assertEqual((rc, out.getvalue()), (1, "FAIL: the account reached the internet without the tunnel\n"))

    def test_l5_root_reads_no_link_and_no_fifo(self):
        with tempfile.TemporaryDirectory() as d:
            real = Path(d, "real.txt")
            real.write_text(planlive.LINES[0] + "\n")
            link = Path(d, "debug.txt")
            link.symlink_to(real)
            self.assertEqual(planlive.debug_lines(str(link)), "not a plain file")
            fifo = Path(d, "fifo")
            os.mkfifo(fifo)
            self.assertEqual(planlive.debug_lines(str(fifo)), "not a plain file")
            self.assertEqual(planlive.debug_lines(str(real))[planlive.LINES[0]], 1)
            self.assertIsNone(planlive.debug_lines(str(Path(d, "none"))))


class Round2(unittest.TestCase):
    """Fix round 2 of the review of 176b2fd3: H-1, M-1, M-2, L-7 to L-9."""

    def test_h1_the_hosts_are_derms_account_route_read_from_its_source(self):
        rust = VM.parents[1] / "crates/derm-cli/src/run/harness.rs"
        got = planlive.hosts_from(str(rust))
        self.assertEqual(got, {"claude-code": {"platform.claude.com"}, "codex": {"auth.openai.com", "chatgpt.com"}})
        self.assertEqual(planlive.HOSTS, got, "the default is the source's")
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d, "harness.rs")
            bad.write_text("pub fn sign_in_hosts(id: &str) {}\n")
            with self.assertRaises(planinfo.Told):
                planlive.hosts_from(str(bad))
            odd = Path(d, "odd.rs")
            text = rust.read_text().replace('"auth.openai.com:443", CODEX_BACKEND', '"auth.openai.com:8443", CODEX_BACKEND')
            odd.write_text(text)
            with self.assertRaises(planinfo.Told):
                planlive.hosts_from(str(odd))

    def test_m1_each_outcome_has_its_own_words(self):
        passed, refused = ["platform.claude.com", "passed", 9, 9], ["api.anthropic.com", "refused: not derm's", 0, 0]
        other = ["another name", "refused: not derm's", 0, 0]
        cases = {
            planlive.PLAN: ([passed], True),
            planlive.NOTHING: ([], False),
            planlive.NOTHING + " ": ([], True),
            "asked only hosts derm refuses: api.anthropic.com": ([refused], True),
            "asked only hosts derm refuses: another name, api.anthropic.com": ([refused, other], False),
            "asked the vendor and answered with no plan": ([passed], False),
            "reached no vendor host": ([["platform.claude.com", "no way to the host", 0, 0]], False),
        }
        for want, (rows, plan) in cases.items():
            self.assertEqual(planlive.outcome(rows, plan), want.strip(), rows)
        a = planlive.route({"claude-code": "asked only hosts derm refuses: api.anthropic.com", "codex": planlive.PLAN})
        b = planlive.route({"claude-code": planlive.NOTHING, "codex": planlive.PLAN})
        self.assertNotEqual(a, b)
        self.assertEqual(a, "route A needed: claude-code asked only hosts derm refuses: api.anthropic.com")
        self.assertEqual(b, "route A needed: claude-code asked nothing")

    def test_m2_the_control_passes_only_on_the_firewalls_refusal(self):
        for root, account, want in (
            ("connected", "EHOSTUNREACH", None),
            ("connected", "connected", "the account reached the internet without the tunnel"),
            ("ETIMEDOUT", "EHOSTUNREACH", "not settled: root cannot reach 1.1.1.1:443 either (ETIMEDOUT)"),
            ("connected", "ETIMEDOUT", "not settled: the account's connection failed with ETIMEDOUT, not EHOSTUNREACH"),
            ("connected", "ENETUNREACH", "not settled: the account's connection failed with ENETUNREACH, not EHOSTUNREACH"),
        ):
            with mock.patch.object(planlive, "reach", side_effect=[root, account]) as r:
                self.assertEqual(planlive.control("me"), want, (root, account))
            self.assertEqual([c.args for c in r.call_args_list][0], (None,), "root first")
        with mock.patch.object(planlive, "reach", side_effect=["ETIMEDOUT", "EHOSTUNREACH"]), \
                mock.patch.object(planlive.os, "stat"), contextlib.redirect_stdout(io.StringIO()) as out:
            rc = planinfo.safely(planlive.main, "me", "/stores")
        self.assertEqual(rc, 1)
        self.assertNotIn("PASS", out.getvalue())
        self.assertIn("not settled", out.getvalue())

    def test_l7_the_step_has_420_s(self):
        self.assertIn("# timeout: 420\n", (VM / "steps/planlive.sh").read_text())

    def test_l8_run_directly_the_file_runs_every_test(self):
        import ast
        tree = ast.parse(Path(__file__).read_text())
        defined = sum(1 for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_"))
        if os.environ.get("PLANLIVE_INNER"):
            return
        r = subprocess.run([sys.executable, "-I", __file__], capture_output=True, text=True, timeout=300,
                           env={**os.environ, "PLANLIVE_INNER": "1"}, cwd=str(Path(__file__).parent))
        self.assertIn(f"Ran {defined} tests", r.stderr, r.stderr[-500:])

    def test_l9_asked_the_vendor_is_said_to_mean_bytes_back(self):
        for f in ("steps/planlive.sh", "planlive.py"):
            self.assertIn("a vendor host sent bytes back", (VM / f).read_text(), f)


if __name__ == "__main__":
    unittest.main()
