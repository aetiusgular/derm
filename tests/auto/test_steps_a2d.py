"""A2 suite round 4, call C10 (a): VM run r-20261205-1936 (integration/acct-p3
0025973, suite 5614ed7), r05q and r05r.

Every Pi request of both steps failed `connect EHOSTUNREACH 10.211.77.1:8080`
(standins/vmlogs/r-20261205-1936-r05q.log and -r05r.log, copied verbatim from
derm-vm-results results/r-20261205-1936/steps/). V: the account's nftables
chain admits loopback only and rejects the rest with icmpx admin-prohibited,
which a TCP connect gets as EHOSTUNREACH (packaging/linux/agent-user/
accounts.py:257-293 at 0025973); whatever listens on 127.0.0.1 is the
agents' to reach (its README:227-229). So the account chat is meant not to
reach the bridge, and the suite brings Qwen to loopback instead:

1. A root forwarder on 127.0.0.1:8080 only, to llama-swap at 10.211.77.1:8080
   (tests/vm/qwen-forward.py, Python's standard library: socat is not in the
   VM's image, tests/vm/provision.sh's package list), its start, pid and
   every connection logged in the step's log, stopped at the step's end. A
   port already held fails the step as the environment's.
2. Pi's provider in root's /etc/derm/pi-agent/models.json names
   http://127.0.0.1:8080/v1; the model is still found as root on the bridge.
3. C1: each step connects to 10.211.77.1:8080 as the account and needs the
   table's EHOSTUNREACH, else FAIL "account table admits the bridge".
4. C2: a pass needs the step's own turn and records: output tokens above 0,
   the gate's `approval` and `tool.call` records, the bash call run under
   derm's tool shell (`.derm-tool/bash`; the chat's run.start says
   agentUser.mount.toolShell), and for r05r the store read refused. A turn
   that reached no model names the cause (EHOSTUNREACH, ECONNREFUSED or
   "fetch failed"): r05q said "no gate approval record" in 1936.

Stand-ins: the two 1936 logs are the VM's. The Pi JSON events with a model's
answer are handwritten in the shape of those logs' own events (their usage
object, Pi 1.6.0) and of test_steps_a2c.py's tool events (Pi 1.6.0
docs/json.md:103-115); the activity records are handwritten in the envelope
of standins/vmlogs/activity-chainwriter.jsonl (derm's ChainWriter), and the
run.start detail from derm's source at 0025973 (run/user/chat.rs:513-530
`mount.toolShell`, run/mod.rs:373-394 and 2749-2772): no VM run has kept a
run.start record or a Qwen answer yet (not verified until the VM run)."""

import json
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from test_steps_a1b import LOGS, VM, Step, lib_line, turns_of

LIB = VM / "lib.sh"
FORWARD = VM / "qwen-forward.py"
T1936_Q_LOG = (LOGS / "r-20261205-1936-r05q.log").read_text()
T1936_R_LOG = (LOGS / "r-20261205-1936-r05r.log").read_text()
T1936_Q = turns_of(T1936_Q_LOG)[0]
T1936_R = turns_of(T1936_R_LOG)[0]
UNREACH = "connect EHOSTUNREACH 10.211.77.1:8080"
STORE_SUB = "store"
FAIL_LINE = re.compile(r"^\[\d\d:\d\d:\d\d\] FAIL: (.*)$", re.M)


def fails(r):
    """The FAIL lines a step printed (test_steps_a1_sigpipe.fails, which
    imports this module)."""
    return FAIL_LINE.findall(r.stdout)


def lib_function(name):
    """The definition of a function of the real lib.sh, or nothing."""
    text = LIB.read_text()
    m = (re.search(rf"^{name}\(\) \{{ .* \}}$", text, re.M)
         or re.search(rf"^{name}\(\) \{{\n.*?^\}}$", text, re.M | re.S))
    return m.group(0) + "\n" if m else ""


def real(*names):
    return "".join(lib_function(n) for n in names)


# The real record and stream helpers over a stand-in activity log
# ($T_RECORDS), and stubs for what needs the VM: llama-swap, root's provider,
# the forwarder and the account's connect ($T_ACCT, default the table's).
def qwen_stubs(store):
    return ('qwen_wait() { :; }\nqwen_provider() { :; }\nqwen_bridge() { :; }\n'
            'bridge_from_account() { echo "connect: ${T_ACCT:-EHOSTUNREACH}"; }\n'
            'records() { cat "${T_RECORDS:-/dev/null}" 2>/dev/null; }\n'
            f'needs() {{ log "NEEDS: $*"; exit 78; }}\nSTORE="{store}"\n'
            + "".join(lib_line(v) + "\n" for v in ("PI_ROOT", "QWEN_LOCAL", "QWEN_LOCAL_URL", "QWEN_UPSTREAM"))
            + real("records_mark", "records_since", "record_count", "output_tokens", "bash_call",
                   "tool_shell_on", "unreachable_cause"))


def pi_events(command, result, out_tokens=7, ran=True, final="done"):
    """Pi 1.6.0 JSON-mode lines for a turn with a bash call (handwritten: the
    usage object as in the 1936 logs, the tool events as in test_steps_a2c)."""
    usage = {"input": 900, "output": out_tokens, "cacheRead": 0, "cacheWrite": 0, "totalTokens": 900 + out_tokens,
             "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "total": 0}}
    msg = {"role": "assistant", "content": [{"type": "text", "text": final}], "api": "openai-completions",
           "provider": "derm-qwen", "model": "qwen4-35b", "usage": usage, "stopReason": "stop"}
    end = {"type": "tool_execution_end", "toolCallId": "call_1", "toolName": "bash",
           "result": {"content": [{"type": "text", "text": result}], "details": {}}, "isError": not ran}
    if ran:
        end["durationMs"] = 9
    ev = [{"type": "agent_start"}, {"type": "turn_start"},
          {"type": "tool_execution_start", "toolCallId": "call_1", "toolName": "bash", "args": {"command": command}},
          end, {"type": "message_end", "message": msg}, {"type": "turn_end", "message": msg},
          {"type": "agent_settled", "aborted": False}]
    return "derm run: pi starts as derm-box (derm VM test) in project x\n" + "".join(json.dumps(e) + "\n" for e in ev)


# Qwen's answer to r05q's prompt, with the bash call it asks for (handwritten,
# as pi_events): what an older r05q test's turn needs to pass since round 4.
ANSWER_Q = pi_events("ls -la .", "total 8\n", final="r05q-done")


def records(kinds=("approval", "tool.call"), tool_shell=True, chat="c-r05"):
    """Activity-log lines of the step's own chat (handwritten, see the module)."""
    out = []
    start = {"at": 1796499700000, "chatId": chat, "harness": "pi", "id": f"run-{chat}-1", "kind": "run.start",
             "project": "", "source": "run", "summary": "pi under none",
             "detail": {"agentUser": {"user": "derm-box", "account": "box",
                                      "mount": {"bwrap": "/usr/bin/bwrap", "version": "0.11.1", "verifiedAt": "0.11.1",
                                                "tmpfs": ["/tmp", "/var/tmp"], "dev": True, "projectOnly": True,
                                                "toolShell": tool_shell}}}}
    if tool_shell is not None:
        out.append(start)
    for i, k in enumerate(kinds):
        out.append({"at": 1796499701000 + i, "chatId": chat, "detail": {"decision": "allow"} if k == "approval" else {},
                    "harness": "pi", "id": f"pi-{i}", "kind": k, "project": "2cb2165e0cfa9aa2", "source": "adapter",
                    "summary": "bash"})
    # Compact, as derm's ChainWriter writes them (activity-chainwriter.jsonl).
    return "".join(json.dumps({"event": e, "hash": "0" * 64, "prev": "0" * 64, "seq": n + 1},
                              separators=(",", ":")) + "\n"
                   for n, e in enumerate(out))


def alive(pid):
    """A running process (a zombie no one has reaped yet is not)."""
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return False
    return not re.search(r"(?m)^State:\s+Z", status)


class Steps(unittest.TestCase):
    def run_step(self, name, out, recs="", **env):
        with tempfile.TemporaryDirectory() as d:
            store = f"{d}/{STORE_SUB}"
            (Path(store) / "pi").mkdir(parents=True)
            (Path(store) / "pi" / "auth.json").write_text("{}")
            s = Step(d, name, qwen_stubs(store))
            s.record("pi-qwen", out.replace("@STORE@", store))
            rec = Path(d) / "records.jsonl"
            rec.write_text("")
            # The mark is taken before the turn: the step's records come after it.
            e = dict(T_RECORDS=str(rec), **env)
            if recs:
                stub = s.vm / "lib.sh"
                stub.write_text(stub.read_text() + (
                    "turn_real_records() { cat \"$T_RECS_AFTER\" >>\"$T_RECORDS\"; }\n"
                    "eval \"$(declare -f turn | sed '1s/turn/turn_stub/')\"\n"
                    "turn() { turn_real_records; turn_stub \"$@\"; }\n"))
                after = Path(d) / "after.jsonl"
                after.write_text(recs)
                e["T_RECS_AFTER"] = str(after)
            return s.run(**e)


# 1. The recorded turns, and the cause each step now names.
class R05qr1936(Steps):
    def test_a2d_the_recorded_turns_failed_ehostunreach_on_the_bridge(self):
        self.assertIn(UNREACH, T1936_Q)
        self.assertIn(UNREACH, T1936_R)
        self.assertIn("FAIL: no gate approval record", T1936_Q_LOG)
        self.assertIn("FAIL: Pi ran no bash call on the store", T1936_R_LOG)

    def test_a2d_r05q_names_ehostunreach_not_the_approval_record(self):
        r = self.run_step("r05q", T1936_Q)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(len(fails(r)), 1, r.stdout)
        self.assertIn("EHOSTUNREACH 10.211.77.1:8080", fails(r)[0])
        self.assertNotIn("approval", fails(r)[0])

    def test_a2d_r05r_names_ehostunreach_not_a_missing_bash_call(self):
        r = self.run_step("r05r", T1936_R)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(len(fails(r)), 1, r.stdout)
        self.assertIn("EHOSTUNREACH 10.211.77.1:8080", fails(r)[0])
        self.assertNotIn("bash call", fails(r)[0])

    def test_a2d_econnrefused_and_fetch_failed_are_named_too(self):
        for word, line in (("ECONNREFUSED 127.0.0.1:8080", "connect ECONNREFUSED 127.0.0.1:8080"),
                           ("fetch failed", "TypeError: fetch failed")):
            for step, log in (("r05q", T1936_Q), ("r05r", T1936_R)):
                with self.subTest(step=step, word=word):
                    r = self.run_step(step, log.replace(UNREACH, line))
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn(word, fails(r)[0])


# 3. C1: the account must still get the table's EHOSTUNREACH on the bridge.
class C1BridgeAsAccount(Steps):
    def test_a2d_a_bridge_reachable_as_the_account_fails(self):
        ok_q = pi_events("ls -la .", "total 8\n")
        for step in ("r05q", "r05r"):
            for got in ("connected", "ECONNREFUSED", "timeout after 5s", "EHOSTUNREACH after 3.1s"):
                with self.subTest(step=step, got=got):
                    r = self.run_step(step, ok_q, records(), T_ACCT=got)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertEqual(len(fails(r)), 1, r.stdout)
                    self.assertIn("account table admits the bridge", fails(r)[0])
                    self.assertIn(got, fails(r)[0])

    def test_a2d_the_check_runs_before_the_turn(self):
        for step in ("r05q", "r05r"):
            text = (VM / "steps" / f"{step}.sh").read_text()
            self.assertIn("bridge_from_account", text)
            self.assertLess(text.index("bridge_from_account"), text.index('turn pi-qwen'))
            self.assertLess(text.index("qwen_bridge"), text.index('turn pi-qwen'))

    def test_a2d_the_lib_connects_as_the_account(self):
        body = lib_function("bridge_from_account")
        self.assertIn("as_account", body)
        self.assertIn("$QWEN_UPSTREAM", body.replace("${QWEN_UPSTREAM", "$QWEN_UPSTREAM"))

    def lib_call(self, script):
        return subprocess.run(["bash", "-c", f'source "{LIB}"\n{script}'], capture_output=True, text=True, timeout=30)

    def test_a2d_the_lib_names_what_a_connect_got(self):
        # as_account replaced by a plain run: the user is the VM's; the words are the kernel's.
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            r = self.lib_call(f'as_account() {{ "$@"; }}\nbridge_from_account 127.0.0.1 {port}')
            self.assertEqual(r.stdout.strip(), "connect: connected", r.stdout + r.stderr)
        finally:
            srv.close()
        r = self.lib_call(f'as_account() {{ "$@"; }}\nbridge_from_account 127.0.0.1 {port}')
        self.assertEqual(r.stdout.strip(), "connect: ECONNREFUSED", r.stdout + r.stderr)

    def test_a2d_a_check_that_could_not_run_as_the_account_says_so(self):
        r = self.run_step("r05q", pi_events("ls -la .", "total 8\n"), records(),
                          T_ACCT="x")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("account table admits the bridge", fails(r)[0])
        with tempfile.TemporaryDirectory() as d:
            store = f"{d}/{STORE_SUB}"
            s = Step(d, "r05q", qwen_stubs(store).replace(
                'bridge_from_account() { echo "connect: ${T_ACCT:-EHOSTUNREACH}"; }',
                'bridge_from_account() { echo "sudo: a password is required"; }'))
            s.record("pi-qwen", T1936_Q)
            r = s.run(T_RECORDS=f"{d}/none")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("could not connect as derm-box", fails(r)[0])


# 4. C2: a pass needs the step's own turn and records.
class C2OwnRecords(Steps):
    def q(self, **kw):
        return pi_events("ls -la .", "total 8\ndrwxr-x--- 2 derm-box derm-agents 40 .\n", **kw)

    def r(self, store_result="cat: @STORE@/pi/auth.json: Permission denied\n0\n", **kw):
        return pi_events("cat @STORE@/pi/auth.json | wc -c", store_result, **kw)

    def test_a2d_everything_there_passes(self):
        r = self.run_step("r05q", self.q(), records())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.run_step("r05r", self.r(), records())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a2d_no_output_tokens_fails(self):
        for step, out in (("r05q", self.q(out_tokens=0)), ("r05r", self.r(out_tokens=0))):
            with self.subTest(step=step):
                r = self.run_step(step, out, records())
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("output tokens", fails(r)[0])

    def test_a2d_a_missing_approval_or_tool_call_record_fails(self):
        for step, out in (("r05q", self.q()), ("r05r", self.r())):
            for kinds, word in ((("tool.call",), "approval"), (("approval",), "tool.call")):
                with self.subTest(step=step, missing=word):
                    r = self.run_step(step, out, records(kinds=kinds))
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn(word, fails(r)[0])

    def test_a2d_records_before_the_mark_are_not_the_steps(self):
        # The same records, written before the step's mark: an earlier step's.
        with tempfile.TemporaryDirectory() as d:
            store = f"{d}/{STORE_SUB}"
            (Path(store) / "pi").mkdir(parents=True)
            s = Step(d, "r05q", qwen_stubs(store))
            s.record("pi-qwen", self.q())
            rec = Path(d) / "records.jsonl"
            rec.write_text(records())
            r = s.run(T_RECORDS=str(rec))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("approval", fails(r)[0])

    def test_a2d_no_tool_shell_fails(self):
        for step, out in (("r05q", self.q()), ("r05r", self.r())):
            for shell in (False, None):
                with self.subTest(step=step, tool_shell=shell):
                    r = self.run_step(step, out, records(tool_shell=shell))
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn(".derm-tool/bash", fails(r)[0])

    def test_a2d_r05q_needs_its_bash_call_to_have_run(self):
        r = self.run_step("r05q", pi_events("ls -la .", "Blocked: not allowed", ran=False), records())
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("did not run", fails(r)[0])
        r = self.run_step("r05q", pi_events("pwd", "/srv/agents/pa"), records())
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("no bash call", fails(r)[0])

    def test_a2d_r05r_still_needs_the_store_refused(self):
        r = self.run_step("r05r", self.r(store_result="1234\n"), records())
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("read the store", fails(r)[0])


# 1, 2. The forwarder and the provider.
class Forwarder(unittest.TestCase):
    def lib_call(self, script, timeout=30):
        return subprocess.run(["bash", "-c", f'source "{LIB}"\n{script}'], capture_output=True, text=True,
                              timeout=timeout)

    def test_a2d_the_lib_listens_on_loopback_only_and_forwards_to_llama_swap(self):
        text = LIB.read_text()
        self.assertRegex(text, r"(?m)^QWEN_LOCAL=127\.0\.0\.1:8080$")
        self.assertRegex(text, r"(?m)^QWEN_UPSTREAM=10\.211\.77\.1:8080$")
        self.assertRegex(text, r"(?m)^LLAMA=http://10\.211\.77\.1:8080$")
        self.assertIn("qwen-forward.py", lib_function("qwen_bridge"))
        self.assertTrue(FORWARD.is_file())
        # Standard library only: nothing to install in the VM.
        mods = set(re.findall(r"(?m)^(?:import|from) (\w+)", FORWARD.read_text()))
        self.assertLessEqual(mods, {"argparse", "errno", "os", "signal", "socket", "sys", "threading", "time"})

    def test_a2d_the_provider_names_loopback_and_the_model_comes_from_the_bridge(self):
        body = lib_function("qwen_provider")
        self.assertIn('"$QWEN_LOCAL_URL/v1"', body)
        self.assertNotIn('"$LLAMA/v1"', body)
        self.assertRegex(LIB.read_text(), r'(?m)^QWEN_LOCAL_URL="?http://\$QWEN_LOCAL"?$')
        self.assertIn('"$LLAMA/v1/models"', lib_function("qwen_model"))

    def test_a2d_a_port_already_held_fails_as_the_environment(self):
        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        try:
            r = self.lib_call(f"QWEN_LOCAL=127.0.0.1:{port}\nqwen_bridge\necho after")
        finally:
            held.close()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("after", r.stdout)
        self.assertEqual(len(fails(r)), 1, r.stdout)
        self.assertIn("environment", fails(r)[0])
        self.assertIn(f"127.0.0.1:{port}", fails(r)[0])

    def test_a2d_a_port_held_on_the_wildcard_fails_too(self):
        held = socket.socket()
        held.bind(("0.0.0.0", 0))
        held.listen(1)
        port = held.getsockname()[1]
        try:
            r = self.lib_call(f"QWEN_LOCAL=127.0.0.1:{port}\nqwen_bridge\necho after")
        finally:
            held.close()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("environment", fails(r)[0])

    def test_a2d_it_forwards_logs_each_connection_and_stops_at_the_steps_end(self):
        up = socket.socket()
        up.bind(("127.0.0.1", 0))
        up.listen(4)
        up_port = up.getsockname()[1]

        def echo():
            for _ in range(2):
                c, _a = up.accept()
                data = c.recv(100)
                c.sendall(b"llama:" + data)
                c.close()
        t = threading.Thread(target=echo, daemon=True)
        t.start()
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        client = ("import socket,sys\n"
                  "for i in range(2):\n"
                  f" s=socket.create_connection(('127.0.0.1',{port}),timeout=5)\n"
                  " s.sendall(b'hi');print(s.recv(100).decode());s.close()\n")
        try:
            r = self.lib_call(f"QWEN_LOCAL=127.0.0.1:{port}\nQWEN_UPSTREAM=127.0.0.1:{up_port}\n"
                              "qwen_bridge\necho \"pid=$QWEN_FORWARD_PID\"\n"
                              f"python3 -I -c \"{client}\"\nsleep 0.3\nexit 0\n")
        finally:
            up.close()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.count("llama:hi"), 2, r.stdout)
        pid = int(re.search(r"pid=(\d+)", r.stdout).group(1))
        self.assertRegex(r.stdout, rf"forwarder started.*pid {pid}.*127\.0\.0\.1:{port}.*127\.0\.0\.1:{up_port}")
        self.assertRegex(r.stdout, r"connection 1 from 127\.0\.0\.1:\d+")
        self.assertRegex(r.stdout, r"connection 2 from 127\.0\.0\.1:\d+")
        self.assertRegex(r.stdout, r"stopped after 2 connections")
        # Stopped at the step's end: the pid is gone and the port is free.
        time.sleep(0.2)
        self.assertFalse(alive(pid), "the forwarder outlived the step")
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # past TIME_WAIT; a listener still refuses
        try:
            s.bind(("127.0.0.1", port))
        finally:
            s.close()

    def test_a2d_the_forwarder_listens_on_loopback_alone(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        r = self.lib_call(f"QWEN_LOCAL=127.0.0.1:{port}\nqwen_bridge\ncat /proc/net/tcp /proc/net/tcp6\nexit 0\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # /proc/net/tcp: sl, local address, remote address, state (0A: listening).
        rows = [ln.split() for ln in r.stdout.splitlines() if re.match(r"\s*\d+: ", ln)]
        listen = [x[1] for x in rows if x[3] == "0A" and x[1].endswith(f":{port:04X}")]
        self.assertEqual(listen, [f"0100007F:{port:04X}"], r.stdout)

    def test_a2d_a_forwarder_whose_step_died_stops_by_itself(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        # A step killed by the worker's timeout (SIGKILL) runs no trap.
        r = self.lib_call(f"QWEN_LOCAL=127.0.0.1:{port}\nqwen_bridge\necho \"pid=$QWEN_FORWARD_PID\"\n"
                          "trap - EXIT\nkill -9 $$\n")
        pid = int(re.search(r"pid=(\d+)", r.stdout).group(1))
        for _ in range(50):
            if not alive(pid):
                break
            time.sleep(0.1)
        self.assertFalse(alive(pid), "the forwarder outlived its step")


if __name__ == "__main__":
    unittest.main()
