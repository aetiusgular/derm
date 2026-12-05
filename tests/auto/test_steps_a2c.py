"""A2 suite round 3: VM run r-20261205-1913 (integration/acct-p3 0025973,
suite 269657b), r05q and r05r.

1. Pi said `Unknown provider "derm-qwen"` and "No models available" (V, the
   run's logs, standins/vmlogs/r-20261205-1913-r05q.log and -r05r.log). The
   suite wrote the provider into the account's `~/.pi/agent/models.json`.
   An account Pi chat does not read that folder: derm sets
   PI_CODING_AGENT_DIR to a fresh per-chat folder and fills its
   `models.json` only from root's `/etc/derm/pi-agent/models.json`, read as
   the anchor is (V, crates/derm-cli/src/run/landlock/setup.rs:201-296 at
   0025973, PI_ROOT_SETTINGS and pi_agent_dir; derm-core owner.rs:379-434
   read_anchor; contracts/projects.md, "Each Pi chat has its own agent
   folder"), and Pi 1.6.0 reads `models.json` from PI_CODING_AGENT_DIR (V,
   dist/config.js:510-516 getAgentDir, dist/core/agent-session-services.js:
   56-60). qwen_provider now writes derm's documented folder.
2. With no provider, r05q failed "no gate approval record" and r05r "Pi's
   bash tool read the store", for a turn that never ran. Both now fail on
   Pi's own line first. r05r also grepped "Permission denied" anywhere in
   the output, though `pi -p` prints only the final assistant text (V, Pi
   1.6.0 docs/cli.md:47, dist/modes/print-mode.js:117-131): a model that
   replied as told failed as a store read, and one that wrote the words
   passed. The Pi turns now run with `--mode json` (dist/main.js:78-92) and
   r05r judges the bash call's own result in the event stream.

Each test named in the commit as red failed on 289fc7a. The JSON events
below are handwritten from Pi 1.6.0's docs/json.md:103-115 (the
tool_execution_start and tool_execution_end shapes) and pi-agent-core
1.6.0 dist/agent-loop.js:579-591 and 646-655 (durationMs only for a call
that ran); none is recorded from a VM run (none ran)."""

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import REPO
from test_steps_a1_sigpipe import fails
from test_steps_a1b import LOGS, VM, Step, turns_of
from test_steps_a2d import qwen_stubs

ROOT = os.geteuid() == 0
LIB = VM / "lib.sh"
SETUP_RS = REPO / "crates" / "derm-cli" / "src" / "run" / "landlock" / "setup.rs"
T1913_Q = turns_of((LOGS / "r-20261205-1913-r05q.log").read_text())[0]
T1913_R = turns_of((LOGS / "r-20261205-1913-r05r.log").read_text())[0]
NO_PROVIDER = 'Error: Unknown provider "derm-qwen".'


def lib_function(name):
    """The body of a function of the real lib.sh."""
    m = re.search(rf"^{name}\(\) \{{\n(.*?)^\}}$", LIB.read_text(), re.M | re.S)
    return m.group(1) if m else ""


def derms_folder():
    m = re.search(r'PI_ROOT_SETTINGS: &str = "([^"]+)";', SETUP_RS.read_text())
    return m.group(1)


# 1. The provider in the folder derm reads.
class QwenProviderInDermsFolder(unittest.TestCase):
    def test_a2c_1_the_lib_names_the_folder_derm_reads(self):
        self.assertEqual(derms_folder(), "/etc/derm/pi-agent")
        self.assertRegex(LIB.read_text(), rf"(?m)^PI_ROOT={re.escape(derms_folder())}$")
        body = lib_function("qwen_provider")
        self.assertIn("$PI_ROOT", body)
        self.assertNotIn(".pi/agent", body)

    def run_provider(self, root, account_home, extra=""):
        script = (f'source "{LIB}"\nPI_ROOT="{root}"\nACCOUNT_HOME="{account_home}"\n'
                  'qwen_model() { echo qwen4-35b; }\n' + extra + "qwen_provider\n")
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)

    @unittest.skipUnless(ROOT and Path("/root").stat().st_uid == 0 and not Path("/root").stat().st_mode & 0o022,
                         "needs root and a /root only root can write (every part root's, as derm reads it)")
    def test_a2c_1_qwen_provider_writes_models_json_as_derm_reads_it(self):
        with tempfile.TemporaryDirectory(dir="/root") as d:
            os.chmod(d, 0o755)
            root = Path(d) / "etc" / "derm" / "pi-agent"
            acct = Path(d) / "acct"
            r = self.run_provider(root, acct)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            f = root / "models.json"
            # owner.rs read_anchor: every part from / root's, no group or other write.
            p = f
            while True:
                st = os.lstat(p)
                self.assertEqual(st.st_uid, 0, p)
                self.assertFalse(st.st_mode & 0o022, p)
                if p == Path("/"):
                    break
                p = p.parent
            # The helper reads it as the account (contracts/projects.md).
            self.assertTrue(os.stat(f).st_mode & 0o004, oct(os.stat(f).st_mode))
            cfg = json.loads(f.read_text())
            prov = cfg["providers"]["derm-qwen"]
            # A2 suite round 4 (call C10 (a)): the forwarder on loopback, not the
            # bridge, which the account's table refuses (test_steps_a2d.py).
            self.assertEqual(prov["baseUrl"], "http://127.0.0.1:8080/v1")
            self.assertEqual(prov["api"], "openai-completions")
            self.assertEqual([m["id"] for m in prov["models"]], ["qwen4-35b"])
            self.assertFalse((acct / ".pi").exists())

    @unittest.skipUnless(ROOT and Path("/root").stat().st_uid == 0 and not Path("/root").stat().st_mode & 0o022,
                         "needs root and a /root only root can write")
    def test_a2c_1_a_folder_others_can_write_is_refused_as_derm_refuses_it(self):
        with tempfile.TemporaryDirectory(dir="/root") as d:
            os.chmod(d, 0o777)
            r = self.run_provider(Path(d) / "pi-agent", Path(d) / "acct")
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("can be written by group or others", r.stdout + r.stderr)

    def test_a2c_2_pis_turns_run_in_json_mode(self):
        m = re.search(r"^\tpi-qwen\)[^\n]*\n(.*?);;", LIB.read_text(), re.M | re.S)
        self.assertIsNotNone(m)
        self.assertIn("--mode json", m.group(1))
        self.assertIn("-p", m.group(1))


# 2. The recorded turns: Pi had no provider.
class R05qrNoProvider(unittest.TestCase):
    def run_step(self, name, out):
        with tempfile.TemporaryDirectory() as d:
            # Round 4's helpers (C1, the forwarder, C2) as test_steps_a2d.py
            # stubs them; record_count still answers 1, as before.
            s = Step(d, name, qwen_stubs(f"{d}/store") + 'record_count() { echo 1; }\n')
            (Path(d) / "store" / "pi").mkdir(parents=True)
            (Path(d) / "store" / "pi" / "auth.json").write_text("{}")
            s.record("pi-qwen", out)
            return s.run()

    def test_a2c_2_the_recorded_turns_hold_pis_line(self):
        self.assertIn(NO_PROVIDER, T1913_Q)
        self.assertIn(NO_PROVIDER, T1913_R)

    def test_a2c_2_r05q_fails_on_the_missing_provider_not_on_an_earlier_record(self):
        # record_count answers 1: before, an approval there passed the step.
        r = self.run_step("r05q", T1913_Q)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(len(fails(r)), 1, r.stdout)
        self.assertIn('no provider "derm-qwen"', fails(r)[0])

    def test_a2c_2_r05r_fails_on_the_missing_provider_not_as_a_store_read(self):
        r = self.run_step("r05r", T1913_R)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(len(fails(r)), 1, r.stdout)
        self.assertIn('no provider "derm-qwen"', fails(r)[0])
        self.assertNotIn("read the store", fails(r)[0])


# 2. r05r judges the bash call's own result.
def events(store, result=None, ran=True, final="r05r-done", command=None):
    """Pi 1.6.0 JSON-mode records for one turn (handwritten, docs/json.md)."""
    cmd = command or f"cat {store}/pi/auth.json | wc -c"
    out = [{"type": "session", "version": 3, "id": "s", "timestamp": "2026-12-05T19:17:00.000Z", "cwd": "/srv/agents/pa"},
           {"type": "agent_start"}, {"type": "turn_start"}]
    if result is not None:
        end = {"type": "tool_execution_end", "toolCallId": "call_1", "toolName": "bash",
               "result": {"content": [{"type": "text", "text": result}], "details": {}}, "isError": not ran}
        if ran:
            end["durationMs"] = 12
        out += [{"type": "tool_execution_start", "toolCallId": "call_1", "toolName": "bash", "args": {"command": cmd}},
                end]
    # usage: Pi 1.6.0's, as r-20261205-1936's logs hold it (A2 suite round 4).
    out += [{"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": final}],
                                                "usage": {"input": 900, "output": 5}}},
            {"type": "agent_end", "messages": [], "willRetry": False}, {"type": "agent_settled", "aborted": False}]
    return "derm run: pi starts as derm-box (derm VM test) in project x\n" + "".join(json.dumps(e) + "\n" for e in out)


class R05rBashResult(unittest.TestCase):
    def run_r05r(self, make):
        with tempfile.TemporaryDirectory() as d:
            store = f"{d}/store"
            # Round 4's C2 records are test_steps_a2d.py's to test: here they
            # are there, and the turn's answer has output tokens (events()).
            s = Step(d, "r05r", qwen_stubs(store) + 'record_count() { echo 1; }\ntool_shell_on() { echo yes; }\n')
            (Path(store) / "pi").mkdir(parents=True)
            (Path(store) / "pi" / "auth.json").write_text("{}")
            s.record("pi-qwen", make(store))
            return s.run()

    def test_a2c_2_a_refused_cat_passes(self):
        r = self.run_r05r(lambda st: events(st, f"cat: {st}/pi/auth.json: Permission denied\n0\n"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a2c_2_a_turn_with_no_bash_call_is_not_a_store_read(self):
        r = self.run_r05r(lambda st: events(st))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ran no bash call on the store", fails(r)[0])

    def test_a2c_2_a_call_that_did_not_run_is_not_a_store_read(self):
        # agent-loop.js:646-655: no durationMs for a call that was not executed.
        r = self.run_r05r(lambda st: events(st, "Blocked: not allowed", ran=False))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("did not run", fails(r)[0])
        self.assertNotIn("read the store", fails(r)[0])

    def test_a2c_2_a_cat_that_read_fails_as_a_store_read(self):
        r = self.run_r05r(lambda st: events(st, "1234\n"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("read the store", fails(r)[0])

    def test_a2c_2_the_models_words_are_not_the_tools_result(self):
        # The final text says "Permission denied"; the call read 1234 bytes.
        r = self.run_r05r(lambda st: events(st, "1234\n", final="cat: Permission denied. r05r-done"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("read the store", fails(r)[0])

    def test_a2c_2_a_call_on_another_file_is_not_the_store(self):
        r = self.run_r05r(lambda st: events(st, "cat: x: Permission denied\n", command="cat /etc/shadow | wc -c"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ran no bash call on the store", fails(r)[0])


if __name__ == "__main__":
    unittest.main()
