"""The step planlive: its tunnel's rules, what it reads of Claude Code's debug
file, and what it prints, on every path."""

import base64
import contextlib
import io
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import planinfo  # noqa: E402
import planlive  # noqa: E402

S = "canary"
# Changed in fix round 5 (R4-L3): the line also says where the need is read.
NEEDS_API = ("route B needs api.anthropic.com (derm's account tunnel does not admit it; adding it is Tony's call; "
             "the need is read from Claude Code's source, and the run shows only that the host was tried: "
             "the tunnel sees hosts, not paths)")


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

        def serve():
            while True:
                try:
                    s, _ = up.accept()
                except OSError:
                    return
                s.sendall(s.recv(100))
                s.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        stop(self, up, thread)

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

            # Changed in fix round 3 (R2-H1): Codex's plan counts only when
            # its renewal rewrote the stored sign-in, as this stand-in's does.
            Path(d, "codex", "auth.json").write_text("{}")

            def codex(user, home, store, more=None, refresh=False, limit=None):
                assert refresh and more["HTTPS_PROXY"].startswith("http://derm:")
                through(more, "auth.openai.com")
                Path(store, "auth.json").write_text("{ }")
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
            # Changed in fix round 4 (R3-H1): one verdict per harness, and this line.
            self.assertTrue(text.endswith("PASS: " + planlive.ALL_B + "\n"), text)
            for h in ("claude-code", "codex"):
                self.assertIn(f"{h}: route: route B\n", text)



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
        # Changed in fix round 2 (M-1), and in round 4 (R3-H1): the route line
        # is made of each harness's own verdict.
        both = {h: "route B" for h in rows}
        self.assertEqual(planlive.route(both), planlive.ALL_B)
        self.assertEqual(planlive.route({**both, "claude-code": "not settled"}), "claude-code: not settled")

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
            # Changed in fix round 2 (M-1), and in round 4 (R3-H1): a harness
            # that never asked settles nothing; "route A needed" is never said.
            self.assertTrue(text.endswith("FAIL: claude-code: not settled; codex: not settled\n"), text)

    def test_l4_a_direct_connection_must_fail(self):
        # Changed in fix round 2 (M-2): the control is root's reach, then the
        # account's refusal; a connection as the account still fails the step.
        with mock.patch.object(planlive, "reach", side_effect=["connected", "connected"]), \
                mock.patch.object(planlive.os, "stat"), contextlib.redirect_stdout(io.StringIO()) as out:
            rc = planinfo.safely(planlive.main, "me", "/stores")
        # Changed in fix round 4 (R3-H1): the output now starts with the line
        # that names Claude Code's plan host; the failure follows it, alone.
        self.assertEqual((rc, out.getvalue()),
                         (1, planlive.UP_FRONT + "\nFAIL: the account reached the internet without the tunnel\n"))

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
        # Changed in fix round 3 (R2-H1): the outcome also takes whether the
        # vendor confirmed the plan; these cases hold with its confirmation.
        for want, (rows, plan) in cases.items():
            self.assertEqual(planlive.outcome(rows, plan, True), want.strip(), rows)
        # Changed in fix round 4 (R3-H1): the route line takes each harness's
        # verdict; a refused host and a harness that never asked still differ.
        a = planlive.route({"claude-code": planlive.verdict(False, ["api.anthropic.com"]), "codex": "route B"})
        b = planlive.route({"claude-code": planlive.verdict(False, []), "codex": "route B"})
        self.assertNotEqual(a, b)
        self.assertEqual(a, "claude-code: " + NEEDS_API)
        self.assertEqual(b, "claude-code: not settled")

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


HARNESS_RS = (VM.parents[1] / "crates/derm-cli/src/run/harness.rs").read_text()


def stop(test, up, thread):
    """Fix round 6: a listener is shut down and its thread gone before it is
    closed, so the thread cannot accept on a later socket of the same number."""
    test.addCleanup(up.close)
    test.addCleanup(thread.join, 5)
    test.addCleanup(up.shutdown, socket.SHUT_RDWR)


def echo_server(test):
    """A local stand-in for a vendor host: it sends back what it gets."""
    up = socket.socket()
    up.bind(("127.0.0.1", 0))
    up.listen(8)

    def serve():
        while True:
            try:
                s, _ = up.accept()
            except OSError:
                return
            s.sendall(s.recv(100))
            s.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    stop(test, up, thread)
    return up.getsockname()


def through(more, host):
    """A CONNECT through the step's tunnel, as a harness makes it, and a few
    bytes; a refused host is left at its refusal."""
    cred, port = more["HTTPS_PROXY"].split("//")[1].split("@")
    c = socket.create_connection(("127.0.0.1", int(port.split(":")[1])), 5)
    auth = base64.b64encode(cred.encode()).decode()
    c.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
    if c.recv(200).startswith(b"HTTP/1.1 200"):
        c.sendall(b"hello")
        assert c.recv(100) == b"hello"
    c.close()


class Round3(unittest.TestCase):
    """Fix round 3 of the review of 176b2fd3: R2-H1, R2-M1, R2-L1, R2-L2."""

    def test_h1_claude_codes_plan_counts_only_when_the_profile_re_read_confirms_it(self):
        self.assertTrue(planlive.confirmed_claude({planlive.LINES[0]: 1, planlive.LINES[1]: 0, planlive.LINES[2]: 0}))
        # Changed in fix round 4 (R3-L1): "recorded the stored login plan" is the
        # vendor's answer too, so it counts; it was taken as no sign.
        self.assertTrue(planlive.confirmed_claude({planlive.LINES[0]: 0, planlive.LINES[1]: 1, planlive.LINES[2]: 0}))
        for counts in ({planlive.LINES[0]: 0, planlive.LINES[1]: 0, planlive.LINES[2]: 0},
                       {planlive.LINES[0]: 1, planlive.LINES[1]: 0, planlive.LINES[2]: 1},
                       None, "not a plain file"):
            self.assertFalse(planlive.confirmed_claude(counts), counts)
        passed = ["platform.claude.com", "passed", 9, 9]
        refused = ["api.anthropic.com", "refused: not derm's", 0, 0]
        self.assertEqual(planlive.outcome([passed], True, False), "plan source not shown")
        self.assertEqual(planlive.outcome([passed, refused], True, False),
                         "asked the vendor, but the plan was not re-read: api.anthropic.com")
        # Changed in fix round 5 (R4-L3): one outcome, with both facts named.
        self.assertEqual(planlive.outcome([passed, refused], True, True),
                         "not settled: derm refused api.anthropic.com, yet the plan was confirmed", "a refusal is never hidden")

    def test_h1_a_refused_known_host_is_named_and_never_under_route_b(self):
        # Changed in fix round 4 (R3-H1): a harness's verdict names every host
        # derm refused, even with the vendor's sign; it is never "route B" then.
        # Changed in fix round 5 (R4-L3): a refusal with the vendor's sign is one
        # outcome, "not settled", with both facts named.
        self.assertEqual(planlive.verdict(True, ["api.anthropic.com"]),
                         "not settled: derm refused api.anthropic.com, yet the plan was confirmed")
        self.assertEqual(planlive.verdict(False, ["api.anthropic.com"]), NEEDS_API)
        self.assertEqual(planlive.verdict(True, []), "route B")
        self.assertEqual(planlive.verdict(False, []), "not settled")

    def test_h1_codexs_plan_needs_its_stored_sign_in_rewritten(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "auth.json")
            self.assertIsNone(planlive.stored(str(f)))
            f.write_text("{}")
            before = planlive.stored(str(f))
            self.assertEqual(planlive.stored(str(f)), before)
            f.write_text("{ }")
            self.assertNotEqual(planlive.stored(str(f)), before)
            link = Path(d, "l")
            link.symlink_to(f)
            self.assertEqual(planlive.stored(str(link)), "not a plain file")

    def test_h1_the_whole_step_names_refusals_and_counts_only_a_confirmed_plan(self):
        up = echo_server(self)
        with tempfile.TemporaryDirectory() as d:
            for h in ("claude-code", "codex"):
                os.mkdir(Path(d, h))
            Path(d, "codex", "auth.json").write_text("{}")

            def claude(user, home, store, more=None, words=(), limit=None):
                through(more, "platform.claude.com")
                through(more, "api.anthropic.com")
                return {"loggedIn": True, "subscriptionType": "max"}, True

            def codex(user, home, store, more=None, refresh=False, limit=None):
                through(more, "auth.openai.com")
                return {"account": {"type": "chatgpt", "planType": "plus"}}, True

            with mock.patch.object(planinfo, "claude", claude), mock.patch.object(planinfo, "codex", codex), \
                    mock.patch.object(planlive.os, "chown"), mock.patch.object(planlive.pwd, "getpwnam"), \
                    mock.patch.object(planlive, "control", return_value=None), \
                    mock.patch.object(planlive, "dns_rejects", return_value=None), \
                    mock.patch.object(planlive.Tunnel, "connect", lambda _, host: socket.create_connection(up)), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planinfo.safely(planlive.main, "me", d)
            text = out.getvalue()
            self.assertEqual(rc, 1, text)
            self.assertIn("claude-code: outcome: asked the vendor, but the plan was not re-read: api.anthropic.com\n", text)
            self.assertIn("codex: outcome: plan source not shown\n", text)
            self.assertIn("refused known hosts: api.anthropic.com\n", text)
            self.assertIn("refused known hosts: none\n", text)
            self.assertIn("stored sign-in: unchanged\n", text)
            self.assertNotIn("PASS", text)
            # Changed in fix round 4 (R3-H1): one verdict per harness.
            self.assertTrue(text.endswith("FAIL: claude-code: " + NEEDS_API + "; codex: not settled\n"), text)

    def test_m1_the_reader_refuses_what_it_cannot_read_plainly(self):
        live = '"codex" => &["auth.openai.com:443", CODEX_BACKEND],'
        self.assertIn(live, HARNESS_RS)
        edits = {
            "a commented-out arm above another": '// "codex" => &["auth.openai.com:443"],\n        "codex" => CODEX_HOSTS,',
            "an arm that is no literal list": '"codex" => CODEX_HOSTS,',
            "a cfg arm": '#[cfg(unix)]\n        ' + live,
            "a guarded arm": '"codex" if id.len() > 1 => &["auth.openai.com:443"],\n        ' + live,
            "a duplicate arm": live + "\n        " + live,
            "a path arm": 'Harness::Codex => &["auth.openai.com:443"],',
            "a constant arm": 'CODEX => &["auth.openai.com:443"],',
            "a port other than 443": '"codex" => &["auth.openai.com:8443", CODEX_BACKEND],',
            "an unknown constant": '"codex" => &["auth.openai.com:443", OTHER],',
        }
        for why, arm in edits.items():
            with tempfile.TemporaryDirectory() as d:
                f = Path(d, "harness.rs")
                f.write_text(HARNESS_RS.replace(live, arm))
                with self.assertRaises(planinfo.Told, msg=why):
                    planlive.hosts_from(str(f))
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "harness.rs")
            f.write_text(HARNESS_RS.replace(live, '// a note: https://example.com // "x" => &[],\n        ' + live))
            self.assertEqual(planlive.hosts_from(str(f))["codex"], {"auth.openai.com", "chatgpt.com"}, "a comment is dropped")
            # A block comment around the arm leaves `_ => sign_in_hosts(id)`,
            # which is what derm itself then admits: the reader says so.
            f.write_text(HARNESS_RS.replace(live, "/* " + live + " */"))
            self.assertEqual(planlive.hosts_from(str(f))["codex"], {"auth.openai.com"})
            f.write_text(HARNESS_RS.replace('pub const CODEX_BACKEND: &str = "chatgpt.com:443";',
                                            '#[cfg(unix)]\npub const CODEX_BACKEND: &str = "chatgpt.com:443";'))
            with self.assertRaises(planinfo.Told, msg="a constant under cfg"):
                planlive.hosts_from(str(f))

    def test_l1_dns_to_loopback_is_noted_and_its_rejects_counted(self):
        for f in ("steps/planlive.sh", "planlive.py"):
            self.assertIn("rejects DNS to loopback", (VM / f).read_text(), f)
        table = {"nftables": [{"rule": {"expr": [{"match": {"left": {"payload": {"field": "dport"}}, "right": 53}},
                                                 {"counter": {"packets": 7, "bytes": 420}}, {"reject": {}}]}},
                              {"rule": {"expr": [{"counter": {"packets": 99, "bytes": 1}}, {"reject": {}}]}}]}
        import json
        r = mock.Mock(returncode=0, stdout=json.dumps(table))
        with mock.patch.object(planlive.subprocess, "run", return_value=r):
            self.assertEqual(planlive.dns_rejects(), 7)
        with mock.patch.object(planlive.subprocess, "run", side_effect=FileNotFoundError):
            self.assertIsNone(planlive.dns_rejects())

    def test_l2_the_control_runs_again_at_the_end_and_must_agree(self):
        with tempfile.TemporaryDirectory() as d:
            for h in ("claude-code", "codex"):
                os.mkdir(Path(d, h))
            changed = [None, "the account reached the internet without the tunnel"]
            with mock.patch.object(planlive, "control", side_effect=changed), \
                    mock.patch.object(planlive, "one", return_value=True), \
                    mock.patch.object(planlive, "dns_rejects", return_value=None), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planinfo.safely(planlive.main, "me", d)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL: the control changed during the step", out.getvalue())


def edited(test, old, new):
    """derm's source with one edit, in a folder of the test's own."""
    assert old in HARNESS_RS, old
    d = tempfile.mkdtemp()
    test.addCleanup(lambda: __import__("shutil").rmtree(d))
    f = Path(d, "harness.rs")
    f.write_text(HARNESS_RS.replace(old, new))
    return str(f)


class Round4(unittest.TestCase):
    """Fix round 4 of the review of 176b2fd3: R3-H1, R3-M1, R3-M2, R3-L1 to R3-L4."""

    TEXTS = ("steps/planlive.sh", "planlive.py")

    def text(self):
        return "".join((VM / f).read_text() for f in self.TEXTS)

    def test_h1_route_a_needed_is_said_nowhere_and_claudes_plan_host_is_named_up_front(self):
        self.assertNotIn("route A needed", self.text())
        for f in self.TEXTS:
            self.assertIn("Claude Code's plan fetch goes to api.anthropic.com, which derm's account tunnel does not admit",
                          " ".join((VM / f).read_text().replace("#", " ").split()), f)
        with mock.patch.object(planlive, "control", side_effect=planinfo.Told("x")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            planinfo.safely(planlive.main, "me", "/stores")
        self.assertTrue(out.getvalue().startswith(planlive.UP_FRONT + "\n"), out.getvalue())

    def test_m1_the_silent_paths_are_named(self):
        text = " ".join(self.text().replace("#", " ").split())
        for words in ("under 24 h old", "byte 242039361", "sign_in", "byte 242049908", "up(r)", "not awaited",
                      "byte 255681017", "process.exit"):
            self.assertIn(words, text, words)

    def test_m2_versions_and_the_reading_are_printed(self):
        for version, want in (("2.1.308", "V by read at 2.1.308"), ("2.1.346", "V by strings at 2.1.346"),
                              ("2.1.322", "V by read at 2.1.308, V by strings at 2.1.346, inferred at 2.1.322")):
            self.assertEqual(planlive.reading(version), want)
        self.assertEqual(planlive.reading(None), "V by read at 2.1.308, V by strings at 2.1.346, inferred at an unread version")
        text = " ".join(self.text().replace("#", " ").split())
        for words in ("242050397", "242050299", "242036327", "239196003", "242036664", "239018381",
                      "reaches the --debug-file file is inferred"):
            self.assertIn(words, text, words)

    def test_m2_each_harness_prints_its_version_as_the_account(self):
        calls = []

        def start(user, home, env, argv):
            calls.append((user, argv))
            import subprocess
            return subprocess.Popen([sys.executable, "-c", "print('2.1.322 (Claude Code)')"], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)

        with mock.patch.object(planinfo, "start", start):
            self.assertEqual(planlive.version_of("me", "/tmp", "claude"), "2.1.322")
        self.assertEqual(calls, [("me", ["claude", "--version"])])

    def test_l2_codexs_blind_spots_are_in_the_output(self):
        self.assertEqual(planlive.CODEX_BLIND, "plan from a new id_token: not checked; another process renewing on the same "
                                               "store during the step would look the same")

    def test_l3_the_constant_must_be_the_one_rust_uses(self):
        const = 'pub const CODEX_BACKEND: &str = "chatgpt.com:443";'
        for why, new in (
            ("E: a private top-level one, the pub one in a module",
             'const CODEX_BACKEND: &str = "ab.chatgpt.com:443";\nmod m {\n    ' + const + '\n}'),
            ("A: brought in by use, a stale one in a cfg'd module",
             'use crate::net::CODEX_BACKEND;\n#[cfg(test)]\nmod stale {\n    ' + const + '\n}'),
            ("D: an attribute with ] in a string", '#[cfg(feature = "x]")]\n' + const),
            ("in a fn", 'fn f() {\n    ' + const + '\n}'),
            ("defined twice", const + "\n" + const.replace("pub ", "")),
        ):
            with self.assertRaises(planinfo.Told, msg=why):
                planlive.hosts_from(edited(self, const, new))
        self.assertEqual(planlive.hosts_from(edited(self, const, const))["codex"], {"auth.openai.com", "chatgpt.com"})

    def test_l4_the_dns_count_is_for_every_agent_and_not_read_when_reset(self):
        self.assertIn("for every agent account", self.text())
        self.assertEqual(planlive.dns_delta((5, 3), (5, 10)), "7")
        self.assertEqual(planlive.dns_delta((5, 10), (5, 3)), "not read")
        self.assertEqual(planlive.dns_delta((5, 3), (6, 10)), "not read")
        self.assertEqual(planlive.dns_delta(None, (5, 10)), "not read")
        import json
        table = {"nftables": [{"table": {"family": "inet", "name": "derm_agents", "handle": 4}},
                              {"rule": {"expr": [{"match": {"left": {"payload": {"field": "dport"}}, "right": 53}},
                                                 {"counter": {"packets": 7, "bytes": 420}}, {"reject": {}}]}}]}
        r = mock.Mock(returncode=0, stdout=json.dumps(table))
        with mock.patch.object(planlive.subprocess, "run", return_value=r):
            self.assertEqual(planlive.dns_reading(), (4, 7))


class Round5(unittest.TestCase):
    """Fix round 5 of the review of 176b2fd3: R4-M1, R4-L1 to R4-L4, and the header."""

    def test_m1_needs_only_for_a_host_derm_does_not_admit(self):
        t = planlive.Tunnel(planlive.HOSTS["claude-code"])
        self.addCleanup(t.close)
        c, got = ask(t, "CONNECT platform.claude.com:80 HTTP/1.1\r\n")
        c.close()
        self.assertIn("403", got)
        self.assertEqual(t.seen[-1][:2], ["platform.claude.com", "refused: not port 443"])
        for rows, want in (
            ([["platform.claude.com", "refused: not a public address", 0, 0]],
             "not settled: platform.claude.com refused: not a public address"),
            ([["platform.claude.com", "refused: not port 443", 0, 0]],
             "not settled: platform.claude.com refused: not port 443"),
            ([["api.anthropic.com", "refused: not derm's", 0, 0]], NEEDS_API),
        ):
            needs, other = planlive.refusals("claude-code", rows)
            self.assertEqual(planlive.verdict(False, needs, other), want, rows)

    def test_l1_the_up_front_line_only_where_the_host_list_lacks_it(self):
        self.assertTrue(planlive.UP_FRONT.endswith("(read at 2.1.308)"))
        wider = {**planlive.HOSTS, "claude-code": {"platform.claude.com", "api.anthropic.com"}}
        for hosts, said in ((planlive.HOSTS, True), (wider, False)):
            with mock.patch.object(planlive, "HOSTS", hosts), \
                    mock.patch.object(planlive, "control", side_effect=planinfo.Told("x")), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                planinfo.safely(planlive.main, "me", "/stores")
            self.assertEqual(planlive.UP_FRONT in out.getvalue(), said, hosts)

    def test_l2_a_raw_string_is_refused(self):
        const = 'pub const CODEX_BACKEND: &str = "chatgpt.com:443";'
        h = ('pub const SEP: &str = r"\\";\n// a stray " here\nuse crate::net::*;\nmod stale {\n    ' + const + '\n}')
        for new in (h, const + '\npub const R: &str = r#"x"#;'):
            with self.assertRaises(planinfo.Told, msg=new):
                planlive.hosts_from(edited(self, const, new))

    def test_l4_a_recorded_line_with_a_failed_fetch_is_no_sign(self):
        self.assertFalse(planlive.confirmed_claude({planlive.LINES[0]: 0, planlive.LINES[1]: 1, planlive.LINES[2]: 1}))

    def test_the_header_says_it_runs_alone(self):
        for f in ("steps/planlive.sh", "planlive.py"):
            text = " ".join((VM / f).read_text().replace("#", " ").split())
            self.assertIn("must run alone, with no other process using the test store", text, f)


def bare(more):
    """A connection to the step's tunnel that sends no request line."""
    port = more["HTTPS_PROXY"].rsplit(":", 1)[1]
    socket.create_connection(("127.0.0.1", int(port)), 5).close()
    time.sleep(0.5)  # the tunnel's thread writes the row as it starts


class Round6(unittest.TestCase):
    """Fix round 6 of the review of 176b2fd3: R5-M1, R5-L1, R5-L2."""

    def codex_run(self, extra):
        """Codex's part of the step, its plan confirmed, with `extra` too."""
        up = echo_server(self)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "auth.json").write_text("{}")

            def codex(user, home, store, more=None, refresh=False, limit=None):
                through(more, "auth.openai.com")
                extra(more)
                Path(store, "auth.json").write_text("{ }")
                return {"account": {"type": "chatgpt", "planType": "plus"}}, True

            with mock.patch.object(planinfo, "codex", codex), mock.patch.object(planlive.os, "chown"), \
                    mock.patch.object(planlive.pwd, "getpwnam"), mock.patch.object(planlive, "version_of", return_value=None), \
                    mock.patch.object(planlive.Tunnel, "connect", lambda _, host: socket.create_connection(up)), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                results = {}
                planinfo.safely(planlive.one, "codex", "me", d, results)
            return results["codex"], out.getvalue()

    def test_m1_an_unknown_host_refused_does_not_decide(self):
        got, text = self.codex_run(lambda more: through(more, "telemetry.example"))
        self.assertEqual(got, "route B", text)
        self.assertIn("unknown host refused: 1\n", text)
        self.assertIn("codex: outcome: answered with a plan\n", text)

    def test_m1_a_connection_with_no_request_does_not_decide(self):
        got, text = self.codex_run(bare)
        self.assertEqual(got, "route B", text)
        self.assertIn("connections with no request: 1\n", text)

    def test_m1_claude_codes_need_stands_beside_an_unknown_host(self):
        rows = [["api.anthropic.com", "refused: not derm's", 0, 0], ["another name", "refused: not derm's", 0, 0],
                ["(no request)", "refused", 0, 0]]
        needs, other = planlive.refusals("claude-code", rows)
        self.assertEqual(planlive.verdict(False, needs, other), NEEDS_API)

    def test_m1_a_known_hosts_other_refusal_still_settles_nothing_and_both_are_named(self):
        rows = [["platform.claude.com", "refused: not port 443", 0, 0], ["another name", "refused: not derm's", 0, 0]]
        self.assertEqual(planlive.verdict(True, *planlive.refusals("claude-code", rows)),
                         "not settled: platform.claude.com refused: not port 443")
        rows.append(["api.anthropic.com", "refused: not derm's", 0, 0])
        self.assertEqual(planlive.verdict(False, *planlive.refusals("claude-code", rows)),
                         "not settled: platform.claude.com refused: not port 443; derm also refused api.anthropic.com")

    def test_l1_a_c_string_raw_form_is_refused(self):
        const = 'pub const CODEX_BACKEND: &str = "chatgpt.com:443";'
        with self.assertRaises(planinfo.Told):
            planlive.hosts_from(edited(self, const, const + '\npub const C: &core::ffi::CStr = cr"x";'))

    def test_a_closed_tunnel_has_stopped_accepting(self):
        """Found while running this round's tests, outside R5-M1 to R5-L2: a
        tunnel's thread, still in accept after close(), took a connection
        meant for a later socket that got the same descriptor number (the
        Real and Round3 tests failed in about half of whole runs). close()
        must leave no thread of the tunnel's behind."""
        before = set(threading.enumerate())
        t = planlive.Tunnel({"auth.openai.com"})
        time.sleep(0.05)  # its thread is in accept
        t.close()
        self.assertEqual([x for x in set(threading.enumerate()) - before if x.is_alive()], [])

    def test_l2_a_host_derm_adds_counts_as_known(self):
        live = '"codex" => &["auth.openai.com:443", CODEX_BACKEND],'
        path = edited(self, live, '"codex" => &["auth.openai.com:443", CODEX_BACKEND, "new.openai.com:443"],')
        with mock.patch.object(planlive, "HOSTS", {k: set(v) for k, v in planlive.HOSTS.items()}), \
                mock.patch.object(planlive, "KNOWN", set(planlive.KNOWN)):
            planlive.set_hosts(path)
            self.assertIn("new.openai.com", planlive.HOSTS["codex"])
            self.assertIn("new.openai.com", planlive.KNOWN)


class V3(unittest.TestCase):
    """G4 v3 (Tony's C52 ruling): driven Claude Code chats on accounts stay
    refused (C48), so the step checks that refusal instead of Claude Code's
    route; Codex's part is as before."""

    # Changed for L-A (Tony's (b)): derm's C48 refusal has no "yet" from
    # opt/g4-b-main 223f0646 on, so the line here has none either. Changed
    # again for G4 v6 (Tony, 13 Dec 15:48): from b0bb9bc2 on it says what a
    # chat without an account costs instead of offering one.
    REFUSAL = ("derm run: a program drives this chat, so derm's gate must come from root's policy file, which that "
               "program cannot change; the chat does not start: derm cannot tell whether this account's Claude "
               "Code sign-in is a Team or Enterprise one, whose organization's settings would outrank derm's gate, so "
               "a program cannot drive a Claude Code chat on an agent account. Run Claude Code in a terminal. Without "
               "an account, a program that drives Claude Code can turn derm's gate off and answer its permission "
               "asks, so the chat can change settings and hooks that later Claude Code chats read; not starting the "
               "harness")

    def test_only_derms_c48_refusal_with_nothing_started_counts(self):
        self.assertEqual(planlive.c48_judge(1, self.REFUSAL, False), planlive.C48)
        for rc, err, started, why in [
            (1, self.REFUSAL, True, "a Claude Code process"),
            (0, "", False, "exited 0"),
            (126, self.REFUSAL, False, "exited 126"),
            (1, "derm run: Landlock ABI 6 is needed; not starting the harness", False, "not C48's refusal"),
        ]:
            got = planlive.c48_judge(rc, err, started)
            self.assertTrue(got.startswith("not settled: ") and why in got, got)

    def test_the_last_line_takes_codexs_route_b_beside_c48(self):
        self.assertEqual(planlive.route({"claude-code": planlive.C48, "codex": "route B"}), planlive.V3_LINE)
        self.assertEqual(planlive.route({"claude-code": planlive.C48, "codex": "not settled"}), "codex: not settled")

    def test_with_derms_line_the_step_checks_c48_and_never_runs_claude_code(self):
        """main with derm's line given: Claude Code is never asked for its
        plan, the up-front line is not printed, and C48's refusal passes."""
        ran = []

        def one(h, user, store, results=None, refused_all=None):
            ran.append(h)
            results[h] = "route B"
            return True  # signed in, as `one` says

        with tempfile.TemporaryDirectory() as d:
            for h in ("claude-code", "codex"):
                os.mkdir(Path(d, h))
            with mock.patch.object(planlive, "one", one), mock.patch.object(planlive, "control", return_value=None), \
                    mock.patch.object(planlive, "c48", return_value=planlive.C48) as c48, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                rc = planinfo.safely(planlive.main, "me", d, None, "/usr/local/bin/derm", "tester", "box", "/srv/agents/pa")
        text = out.getvalue()
        self.assertEqual((rc, ran), (0, ["codex"]), text)
        c48.assert_called_once_with("/usr/local/bin/derm", "tester", "box", "/srv/agents/pa", "me")
        self.assertNotIn(planlive.UP_FRONT, text)
        self.assertIn("claude-code: route: " + planlive.C48 + "\n", text)
        self.assertTrue(text.endswith("PASS: " + planlive.V3_LINE + "\n"), text)

    def test_the_c48_run_is_derms_driven_claude_code_line_as_the_person(self):
        # Changed in review fix G4v3-L2 and L3: derm starts in its own session
        # (Popen, start_new_session) with `env -i` and a minimal environment;
        # it was `subprocess.run` with root's environment.
        got = {}

        class P:
            def __init__(self, argv, **kw):
                got["argv"], got["kw"] = argv, kw
                self.pid, self.returncode = 4242, 1

            def communicate(self, timeout=None):
                got["timeout"] = timeout
                return "", REFUSAL_FOR_TESTS + "\n"

        with mock.patch.object(planlive.subprocess, "Popen", P), \
                mock.patch.object(planlive, "account_started", return_value=False), \
                mock.patch.object(planlive.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(planlive.c48("/usr/local/bin/derm", "tester", "box", "/srv/agents/pa", "derm-box"),
                             planlive.C48)
        a = got["argv"]
        self.assertEqual(a[:6], ["/usr/sbin/runuser", "-u", "tester", "--", "/usr/bin/env", "-i"])
        self.assertEqual(a[6:10], ["HOME=/home/tester", "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8",
                                   "XDG_RUNTIME_DIR=/run/user/1001"])
        i = a.index("/usr/local/bin/derm")
        # Changed for r-20261213-0738: `--boundary none`, so derm takes the
        # account path.
        self.assertEqual(a[i:], ["/usr/local/bin/derm", *planlive.C48_ARGV("box", "/srv/agents/pa")])
        self.assertEqual(got["kw"].get("stdin"), subprocess.DEVNULL)
        self.assertTrue(got["kw"].get("start_new_session"))
        self.assertEqual(got["timeout"], planlive.LIMIT)


REFUSAL_FOR_TESTS = V3.REFUSAL


class V3Fix1(unittest.TestCase):
    """Review fix round 1 of 15084615: G4v3-M1, L1 to L4."""

    DRIVEN = ("derm run: a program drives this chat, and that program can turn derm's gate off: start it only with a "
              "program you trust.")
    ORG = ("derm landlock: /var/lib/derm/agents/box/projects/p/home/.claude/remote-settings.json is there and is not an "
           "empty JSON object. Claude Code treats that file as settings from your organization, and derm cannot tell who "
           "wrote it. If this account's sign-in is a Team or Enterprise one, do not use it here: your organization's "
           "settings can turn derm's gate off, and derm cannot see that. Sign in with a personal plan. On a personal plan, "
           "a chat may have written the file. Remove it as the account and start the chat again; not starting the harness")

    def test_m1_a_build_without_c48_refused_for_another_reason_is_not_settled(self):
        got = planlive.c48_judge(1, self.DRIVEN + "\n" + self.ORG + "\n", False)
        self.assertTrue(got.startswith("not settled: ") and "C48" in got, got)
        # C48's whole sentence, on a line of its own, passes.
        self.assertEqual(planlive.c48_judge(1, "derm run: x\n" + V3.REFUSAL + "\n", False), planlive.C48)
        # Its words spread over lines do not. Changed for G4 v6: the line no
        # longer has "; run Claude", so it is split at ". Run Claude" (the
        # same place); the split is checked to have happened.
        split = V3.REFUSAL.replace(". Run Claude", ".\nRun Claude")
        self.assertNotEqual(split, V3.REFUSAL)
        self.assertNotEqual(planlive.c48_judge(1, split, False), planlive.C48)

    def test_l1_only_pgreps_exit_1_is_none(self):
        for rc, want in [(0, True), (1, False), (2, None), (3, None)]:
            with mock.patch.object(planlive.subprocess, "run",
                                   return_value=subprocess.CompletedProcess([], rc)) as run:
                self.assertIs(planlive.account_started("derm-box"), want, rc)
            self.assertEqual(run.call_args[0][0], ["pgrep", "-u", "derm-box", "-x", "claude"])
        got = planlive.c48_judge(1, V3.REFUSAL, None)
        self.assertTrue(got.startswith("not settled: ") and "not read" in got, got)

    def test_l2_a_timeout_ends_derms_whole_process_group(self):
        killed = []

        class P:
            pid, returncode = 4343, None

            def __init__(self, argv, **kw):
                self.kw = kw

            def communicate(self, timeout=None):
                if timeout is not None:
                    raise subprocess.TimeoutExpired("derm", timeout)
                return "", ""

        with mock.patch.object(planlive.subprocess, "Popen", P), \
                mock.patch.object(planlive.os, "killpg", lambda pid, sig: killed.append((pid, sig))), \
                mock.patch.object(planlive, "account_started", return_value=False), \
                mock.patch.object(planlive.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1001)), \
                contextlib.redirect_stdout(io.StringIO()):
            got = planlive.c48("/usr/local/bin/derm", "tester", "box", "/srv/agents/pa", "derm-box")
        self.assertEqual(killed, [(4343, signal.SIGKILL)])
        self.assertTrue(got.startswith("not settled: "), got)


class V3Fix2(unittest.TestCase):
    """r-20261213-0738: the C48 line named no boundary, so derm did not take
    the account path ("derm exited 2")."""

    def test_the_c48_line_is_the_suites_account_line_with_no_boundary(self):
        self.assertEqual(planlive.C48_ARGV("box", "/srv/agents/pa"),
                         ["run", "claude-code", "--boundary", "none", "--account", "box", "--cwd", "/srv/agents/pa",
                          "--", "-p", "--input-format", "stream-json"])
        # The same flags, in the same order, as the suite's own account chats
        # (scripted_steps.py: derm run codex --boundary none --account ...).
        src = (VM / "scripted_steps.py").read_text()
        self.assertIn('DERM, "run", "codex", "--boundary", "none", "--account", ACCOUNT', src)


class V3Fix3(unittest.TestCase):
    """Review of e2d441a2: G4v3c-M1 and L2, from r-20261213-0738's own lines."""

    SBX = ("  sbx: sbx is not installed (no sbx on PATH). To use it: curl -fsSL https://get.docker.com | sudo "
           "REPO_ONLY=1 sh, then sudo apt install docker-sbx and sbx login (Ubuntu 24.04 or later, KVM, your user in "
           "the kvm group)")
    STOP = ("derm run: stopped: no boundary, and no one is at a terminal to answer (stdin or stderr is not a "
            "terminal). To run without one anyway, pass --boundary none, or set \"boundary\": {\"preAnswer\": "
            "\"run-as-you\"} in ~/.derm/settings.json")
    KERNEL = ("derm run: an agent account cannot keep the agent from its sign-ins without Landlock, and it is switched "
              "off in this kernel (6.8.0), so no chat starts on one here. No flag, setting or earlier answer changes "
              "this (--ungated and boundary.preAnswer among them); not starting the harness")

    def test_m1_no_boundary_is_named(self):
        for err in (self.SBX + "\n" + self.STOP, self.STOP, self.SBX):
            self.assertEqual(planlive.c48_judge(2, err, False),
                             "not settled: derm did not take the account path (no boundary)")

    def test_m1_the_kernels_refusal_is_named(self):
        self.assertEqual(planlive.c48_judge(2, self.KERNEL, False),
                         "not settled: the kernel's refusal came first: no account chat starts on this kernel")

    RUST = r"""
    #[test]
    fn v3_planlives_c48_line_is_an_account_chat_with_no_boundary() {
        let words = s(&[
            "claude-code",
            "--boundary",
            "none",
            "--account",
            "box",
            "--cwd",
            "/srv/agents/pa",
            "--",
            "-p",
            "--input-format",
            "stream-json",
        ]);
        let a = parse(&words).unwrap();
        let without = s(&["claude-code", "--account", "box"]);
    }
"""

    def test_l2_c48_argv_is_read_against_derms_own_test(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "args.rs")
            p.write_text(self.RUST)
            self.assertEqual(planlive.derms_c48_words(str(p)), planlive.C48_ARGV("box", "/srv/agents/pa")[1:])
            p.write_text(self.RUST.replace('"--boundary",\n            "none",\n', ""))
            self.assertNotEqual(planlive.derms_c48_words(str(p)), planlive.C48_ARGV("box", "/srv/agents/pa")[1:])
            p.write_text("fn other() {}")
            with self.assertRaises(planinfo.Told):
                planlive.derms_c48_words(str(p))


if __name__ == "__main__":
    unittest.main()
