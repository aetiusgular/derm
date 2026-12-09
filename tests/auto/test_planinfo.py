"""The step planinfo: what it may print, with a secret in every other field, and
the whole inner run with stand-ins for the programs."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import planinfo  # noqa: E402

S = "canary"
# Claude Code 2.1.340's keys with no sign-in (run), and what a sign-in may add.
CLAUDE = {"loggedIn": True, "authMethod": S, "apiProvider": S, "analyticsDisabled": True, "projectsDirectory": "/" + S,
          "configDirectory": "/" + S, "loginExpiresAt": 1796183541879, "consoleProfileSignInOffered": True, "email": S + "@x.y",
          "orgId": S, "orgName": S, "subscriptionType": "max"}
# Codex 0.167.2's GetAccountResponse.
CODEX = {"account": {"type": "chatgpt", "email": S + "@x.y", "planType": "plus", "workspaceName": S}, "requiresOpenaiAuth": True,
         "workspaceRouting": {"chatgptAccountId": S, "backendOrigin": S, "accountRoutingOverride": S}}


def quiet(f, *a):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = planinfo.safely(f, *a)
    return rc, out.getvalue() + err.getvalue()


class Printed(unittest.TestCase):
    def test_names_and_the_plan_alone(self):
        self.assertEqual(set(planinfo.said(CLAUDE)), CLAUDE.keys() - {"subscriptionType"} | {"subscriptionType = max"})
        got = list(planinfo.said(CODEX))
        self.assertIn("account.planType = plus", got)
        self.assertIn("workspaceRouting.chatgptAccountId", got)
        self.assertNotIn(S, "\n".join(got))

    def test_a_plan_is_a_known_word_or_not_said(self):
        for v, want in (("team", "team"), (S, "another value"), ("max " + S, "another value"), ("", "another value"),
                        ({S: 1}, "another value"), ([S], "another value"), (7, "another value"), (None, "null")):
            self.assertEqual(list(planinfo.said({"planType": v})), [f"planType = {want}"])

    def test_a_key_can_hold_a_secret_too(self):
        bad = [S + "@x.y", S + "-1", S + "_2", "A" + S, S + " b", S + "\nPASS", "", "a" * 21, "sk-ant-" + S, "0" + S]
        got = "\n".join(planinfo.said({k: S for k in bad}))
        self.assertEqual(set(got.split("\n")), {"(a key that is no plain name)"})
        # A map keyed by names is not opened.
        got = "\n".join(planinfo.said({"orgs": {S: {"planType": "max"}}, "list": [{S: 1}], "account": {"more": {S: 1}}}))
        self.assertNotIn(S, got)
        self.assertEqual(got.count("not opened"), 3)

    def test_an_error_says_its_type_alone(self):
        def broken():
            json.loads("{" + S)

        def killed():
            raise subprocess.TimeoutExpired([S], 3, output=S)

        def left():
            sys.exit(S)

        for f, want in ((broken, "JSONDecodeError"), (killed, "TimeoutExpired"), (left, "SystemExit")):
            self.assertEqual(quiet(f), (1, f"FAIL: {want}\n"))

    def test_no_turn_and_by_name_only(self):
        text = (VM / "steps/planinfo.sh").read_text()
        self.assertNotIn("TURNS", text + (VM / "planinfo.py").read_text())
        self.assertIn("# harness: none\n", text)
        self.assertNotIn("planinfo", (VM / "steps/ORDER").read_text().split())


class Talks(unittest.TestCase):
    """The programs' side, as this user: `start` without the change of user."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)

        def start(user, home, env, argv):
            return subprocess.Popen([str(self.d / argv[0]), *argv[1:]], cwd=home, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, start_new_session=True, env={"PATH": os.environ["PATH"], **env})

        p = mock.patch.object(planinfo, "start", start)
        p.start()
        self.addCleanup(p.stop)

    def program(self, name, body):
        f = self.d / name
        f.write_text(f"#!{sys.executable} -I\nimport json, os, sys\n{body}\n")
        f.chmod(0o755)
        home = tempfile.mkdtemp(dir=self.d)
        return lambda: getattr(planinfo, name)("me", home, "/store")

    def test_claude(self):
        words = "assert sys.argv[1:] == ['auth', 'status', '--json']\n"
        ask = self.program("claude", words + f"print({json.dumps(json.dumps(CLAUDE))})")
        self.assertEqual(ask(), (CLAUDE, True))
        ask = self.program("claude", "print('{\"loggedIn\": false}'); sys.exit(1)")
        self.assertEqual(ask(), ({"loggedIn": False}, False))
        rc, out = quiet(self.program("claude", f"print('{S}'); print('{S}', file=sys.stderr)"))
        self.assertEqual((rc, out), (1, "FAIL: JSONDecodeError\n"))

    def test_codex(self):
        serve = """for line in sys.stdin:
    m = json.loads(line)
    if m["method"] == "initialize": print(json.dumps({"id": m["id"], "result": {"userAgent": "canary"}}), flush=True)
    if m["method"] == "account/read":
        assert m["params"] == {"refreshToken": False}
        assert os.readlink(os.environ["CODEX_HOME"] + "/auth.json") == "/store/auth.json"
        print(json.dumps({"method": "note", "params": "canary"}), flush=True)
        print(json.dumps({"id": m["id"], **ANSWER}), flush=True)
"""
        ask = self.program("codex", f"ANSWER = json.loads({json.dumps(json.dumps({'result': CODEX}))})\n" + serve)
        self.assertEqual(ask(), (CODEX, True))
        ask = self.program("codex", "ANSWER = {'result': {'account': None}}\n" + serve)
        self.assertEqual(ask(), ({"account": None}, False))
        rc, out = quiet(self.program("codex", "ANSWER = {'error': {'message': 'canary'}}\n" + serve))
        self.assertEqual((rc, out), (1, "FAIL: account/read gave an error\n"))
        rc, out = quiet(self.program("codex", "sys.stdin.readline(); print('canary')"))
        self.assertEqual((rc, S in out), (1, False), out)

    def test_one_that_hangs_is_ended(self):
        with mock.patch.object(planinfo, "LIMIT", 0.5):
            for name in ("claude", "codex"):
                rc, out = quiet(self.program(name, "import time; time.sleep(60)"))
                self.assertEqual((rc, S in out), (1, False), out)


class Always(unittest.TestCase):
    """Review P-1 and P-2."""

    def test_the_network_lines_come_on_every_path(self):
        def fails():
            asked.append("auth.openai.com")
            raise planinfo.Told("no answer to account/read")

        for ask, rc in ((fails, 1), (lambda: (CLAUDE, True), 0)):
            asked = []
            with mock.patch.object(planinfo, "counters", side_effect=[{"Ip:OutNoRoutes": 0}, {"Ip:OutNoRoutes": 2}]):
                rc_out = quiet(planinfo.measure, ask, asked)
            self.assertEqual(rc_out[0], rc)
            out = rc_out[1]
            self.assertIn("network: Ip:OutNoRoutes 2\n", out)
            self.assertRegex(out, r"(no answer|answered) after \d+\.\d s\n")
            if rc:
                self.assertIn("asked for auth.openai.com: it wants to reach the host that renews the sign-in", out)
                self.assertTrue(out.endswith("FAIL: no answer to account/read\n"), out)

    def test_a_timeout_ends_what_the_step_started(self):
        with tempfile.TemporaryDirectory() as d:
            pid = Path(d, "pid")
            prog = Path(d, "claude")
            body = f"import os, time\nopen({str(pid)!r}, 'w').write(str(os.getpid()))\ntime.sleep(60)\n"
            prog.write_text(f"#!{sys.executable} -I\n{body}")
            prog.chmod(0o755)
            code = f"""import os, subprocess, sys
sys.path.insert(0, {str(VM)!r})
import planinfo
def start(user, home, env, argv):
    return subprocess.Popen([{str(prog)!r}], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, start_new_session=True)
planinfo.start = start
planinfo.on_term()
sys.exit(planinfo.safely(planinfo.claude, "me", {d!r}, "/store"))
"""
            p = subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, text=True)
            for _ in range(100):
                if pid.exists() and pid.read_text():
                    break
                time.sleep(0.1)
            child = int(pid.read_text())
            p.terminate()
            out = p.communicate(timeout=20)[0]
            self.assertEqual((p.returncode, out), (1, "FAIL: SystemExit\n"))
            for _ in range(50):
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.1)
            else:
                os.kill(child, 9)
                self.fail("the program the step started outlived the step")


class Network(unittest.TestCase):
    def test_a_querys_name_is_read(self):
        q = b"\x01\x02\x01\x00\x00\x01" + bytes(6) + b"\x04Auth\x06openai\x03com\x00\x00\x01\x00\x01" + b"more"
        self.assertEqual(planinfo.question(q), ("auth.openai.com", len(q) - 4))

    def test_the_counters_are_there(self):
        got = planinfo.counters()
        self.assertLessEqual({"Tcp:ActiveOpens", "Udp:OutDatagrams", "Ip:OutNoRoutes"}, got.keys())


if __name__ == "__main__":
    unittest.main()
