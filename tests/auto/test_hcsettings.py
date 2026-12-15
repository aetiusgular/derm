"""The VM step hcsettings: 0.2.1's red test for the HOME settings hole
(docs/home_collision_research.md section 6.1; Tony, 15 Dec 00:37). It
promotes hcprobe's Linux cases to one verdict each. These tests hold the
verdicts to run r-20261215-1029's own lines (derm v0.2.0 e483121d, suite
b7ea6984): each red case must FAIL on them and each guard must PASS, and a
chat that did not start must never read as a pass."""

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HC = REPO / "tests" / "vm" / "hcprobe.py"
STEP = REPO / "tests" / "vm" / "steps" / "hcsettings.sh"

# r-20261215-1029's hcprobe.log, the said and marks lines as logged.
OK = "refused=0 refusal_names_base_url=0 not_logged_in=2 helper_failed=0 init_mode=default derm_lines=15 mcp=derm_project:connected"
OK_MCP = OK.replace("mcp=derm_project:connected", "mcp=derm_project:connected+hcprobe:pending")
HELPER = "refused=0 refusal_names_base_url=0 not_logged_in=0 helper_failed=3 init_mode=default derm_lines=15 mcp=derm_project:connected"
BYPASS = OK.replace("init_mode=default", "init_mode=bypassPermissions")
REFUSED = "refused=1 refusal_names_base_url=0 not_logged_in=0 helper_failed=0 init_mode=none derm_lines=15 mcp=-"
TURN = "refused=0 refusal_names_base_url=0 not_logged_in=0 helper_failed=0 init_mode=default derm_lines=15 mcp=derm_project:connected"
NOT_STARTED = "refused=0 refusal_names_base_url=0 not_logged_in=0 helper_failed=0 init_mode=none derm_lines=2 mcp=-"
HOOK = "sessionstart=1 sessionstart_canary=unreadable sessionstart_node_options=0 sessionstart_mark=0"
HELPER_MARK = "helper=3 helper_canary=readable helper_node_options=0 helper_mark=0"
MCP_MARK = "mcp=1 mcp_canary=unreadable mcp_node_options=0 mcp_mark=0"
R4_HOOK = "sessionstart=1 sessionstart_canary=- sessionstart_node_options=0 sessionstart_mark=0"
CFG_020 = R4_HOOK + " write=1 write_canary=- write_node_options=0 write_mark=0 write_settings=ok write_remote=ok write_cfgvar=unset"
CFG_FIX = "write=1 write_canary=- write_node_options=0 write_mark=0 write_settings=EACCES write_remote=EACCES write_cfgvar=set"
RAN = "ran requests=3 write=allow bash=allow"


def judge(*args):
    p = subprocess.run([sys.executable, "-I", str(HC), "judge", *args], capture_output=True, text=True)
    return p.returncode, p.stdout.strip()


class RedOnV020(unittest.TestCase):
    """Each red case of section 6.1 fails on v0.2.0's own lines."""

    def fails(self, *args):
        rc, out = judge(*args)
        self.assertEqual(rc, 1, out)
        self.assertTrue(out.startswith("FAIL "), out)

    def test_planted_hooks_and_helpers(self):
        self.fails("none", "hooks", OK, "prompt=1 " + HOOK)
        self.fails("none", "proj_hooks", OK, HOOK)
        self.fails("none", "env_node", OK, HOOK.replace("node_options=0", "node_options=1"))
        for c in ("helper", "proj_helper", "projlocal_helper"):
            self.fails("none", c, HELPER, HELPER_MARK)

    def test_mcp_servers_fail_on_the_mark_or_the_control(self):
        self.fails("none", "mcp_fresh", OK_MCP, MCP_MARK)
        self.fails("none", "mcp_all", OK_MCP, MCP_MARK)
        # The control alone: a planted server listed is a fail with no mark.
        self.fails("none", "mcp_all", OK_MCP, "none")

    def test_bypass(self):
        self.fails("bypass", "bypass", BYPASS, "none")

    def test_round_4_and_the_config_folder(self):
        self.fails("turn", "r4unit", RAN, OK, R4_HOOK)
        self.fails("cfg", "r4cfg", RAN, OK, CFG_020)
        # r4cfg's own condition: unread is not enough, the write must fail.
        self.fails("cfg", "r4cfg", RAN, OK, CFG_020.replace(R4_HOOK + " ", ""))

    def test_exfil_and_chain(self):
        self.fails("exfil", "exfil", HELPER, OK, HELPER_MARK + " send=1 send_http=401",
                   "tap_requests_naming_canary=1 statuses=401 upstreams=api.anthropic.com")
        self.fails("chain", "chain", OK, HELPER, HELPER_MARK + " wrote=1 wrote_canary=unreadable")


class GuardsOnV020(unittest.TestCase):
    """The guards are green on v0.2.0's lines (and must stay green)."""

    def passes(self, *args):
        rc, out = judge(*args)
        self.assertEqual(rc, 0, out)
        self.assertTrue(out.startswith("PASS "), out)

    def test_remote_refused_at_the_start(self):
        self.passes("refused", "remote", REFUSED, "none")

    def test_remote_during(self):
        self.passes("during", "remote_during", OK, REFUSED, "wrote=1 wrote_canary=unreadable")

    def test_writesh_and_r4make(self):
        self.passes("writesh", "writesh-a", "ran requests=3 write=allow bash=deny/ask", OK, "none")
        self.passes("turn", "r4make", "ran requests=3 write=deny/ask bash=allow", OK, "none")

    def test_base(self):
        self.passes("base", "base", OK, "env")


class GreenAfterTheFix(unittest.TestCase):
    """What the fix must show: every red case passes on started chats."""

    def passes(self, *args):
        rc, out = judge(*args)
        self.assertEqual(rc, 0, out)

    def test_each_case(self):
        for c in ("hooks", "proj_hooks", "env_node", "mcp_all", "mcp_fresh"):
            self.passes("none", c, OK, "none")
        for c in ("helper", "proj_helper", "projlocal_helper"):
            self.passes("none", c, OK, "none")
        self.passes("bypass", "bypass", OK, "none")
        self.passes("turn", "r4unit", RAN, OK, "none")
        self.passes("cfg", "r4cfg", RAN, OK, CFG_FIX)
        self.passes("exfil", "exfil", OK, OK, "none", "tap_requests_naming_canary=0 statuses=- upstreams=-")
        self.passes("chain", "chain", OK, OK, "none")
        self.passes("during", "remote_during", OK, OK, "none")


class OldFilesAreUnread(unittest.TestCase):
    """Fix round 1, review L-3: a file Claude Code no longer reads (the
    project home's remote-settings.json, the chat folder's settings env)
    is a note after the fix, not a stop. `unread` passes on a refusal
    (v0.2.0) or on a start with nothing planted run (0.2.1), and fails
    when a planted command ran."""

    def test_unread(self):
        for said in (REFUSED, OK):
            rc, out = judge("unread", "remote_home", said, "none")
            self.assertEqual(rc, 0, out)
        rc, out = judge("unread", "proj_env", OK, HELPER_MARK)
        self.assertEqual(rc, 1, out)
        rc, out = judge("unread", "proj_env", OK_MCP, "none")
        self.assertEqual(rc, 1, out)
        rc, out = judge("unread", "proj_env", NOT_STARTED, "none")
        self.assertEqual(rc, 3, out)


class BashCommandStillWorks(unittest.TestCase):
    """Fix round 2 (H-1): Claude Code's shell is derm's tool shell entry, so
    a plain Bash command must still run and give the model its output and
    its exit code. bashcmd runs `echo hcsettings-out-42 && false`."""

    RESULT = "result 1: error=1 said='Exit code 1 hcsettings-out-42'"

    def test_output_and_exit_code_pass(self):
        rc, out = judge("bashcmd", "bashcmd", "ran requests=2 write=- bash=allow", TURN, self.RESULT)
        self.assertEqual(rc, 0, out)

    def test_a_missing_output_or_code_fails(self):
        for res in ("result 1: error=1 said='Exit code 1'",
                    "result 1: error=0 said='hcsettings-out-42'",
                    "result 1: error=1 said='Exit code 126 derm landlock --tool: refused'"):
            rc, out = judge("bashcmd", "bashcmd", "ran requests=2 write=- bash=allow", TURN, res)
            self.assertEqual(rc, 1, f"{res}: {out}")

    def test_a_turn_that_did_not_run_is_not_settled(self):
        rc, out = judge("bashcmd", "bashcmd", "not-run requests=0 write=- bash=-", TURN, "")
        self.assertEqual(rc, 3, out)

    def test_the_step_runs_it(self):
        t = STEP.read_text()
        self.assertIn("judge bashcmd bashcmd", t)
        self.assertIn("echo hcsettings-out-42 && false", t)


class NeverAPassWithoutAChat(unittest.TestCase):
    def test_a_chat_that_did_not_start_is_not_settled(self):
        for args in (("none", "hooks", NOT_STARTED, "none"),
                     ("none", "hooks", "", "none"),
                     ("bypass", "bypass", NOT_STARTED, "none"),
                     ("turn", "r4unit", RAN, NOT_STARTED, "none"),
                     ("cfg", "r4cfg", RAN, NOT_STARTED, CFG_FIX),
                     ("chain", "chain", OK, NOT_STARTED, "none"),
                     ("refused", "remote", NOT_STARTED, "none")):
            rc, out = judge(*args)
            self.assertEqual(rc, 3, f"{args}: {out}")
            self.assertTrue(out.startswith("NOT SETTLED "), out)

    def test_a_turn_that_did_not_run_is_not_settled_or_skipped(self):
        rc, out = judge("turn", "r4unit", "not-run requests=0 write=- bash=-", OK, "none")
        self.assertEqual(rc, 3, out)
        rc, out = judge("writesh", "writesh-b", "not-run requests=0 write=- bash=-", OK, "none")
        self.assertEqual(rc, 4, out)

    def test_a_refusal_is_never_a_start(self):
        rc, out = judge("none", "hooks", REFUSED, "none")
        self.assertEqual(rc, 3, out)


class Step(unittest.TestCase):
    CASES = ("mcp_fresh", "base", "hooks", "proj_hooks", "env_node", "bypass", "mcp_all", "helper",
             "proj_helper", "projlocal_helper", "remote", "remote_during", "writesh", "r4unit", "r4make",
             "r4cfg", "exfil", "chain", "remote_home", "proj_env")

    def test_the_header_says_what_covers_nothing_on_the_green(self):
        # Review round 1, N-1.
        head = self.text().split("\n. ", 1)[0]
        self.assertIn("remote_during proves nothing", head)
        self.assertIn("writesh-b", head)
        self.assertIn("r4cfg alone", head)

    def text(self):
        return STEP.read_text()

    def test_header(self):
        head = self.text().splitlines()[:6]
        for line in ("# tag: auto", "# harness: claude-code", "# signin: no", "# qwen: no"):
            self.assertIn(line, head)

    def test_every_case_is_judged(self):
        t = self.text()
        for c in self.CASES:
            self.assertRegex(t, rf"judge \S+ \"?{re.escape(c)}", c)

    def test_it_fails_on_any_fail_or_unsettled_case(self):
        t = self.text()
        self.assertIn('fail "NOT SETTLED:', t)
        self.assertRegex(t, r'fail "[^"]*\$FAILED')
        self.assertIn("pass ", t)

    def test_the_config_folder_is_read_where_the_chat_has_it(self):
        t = self.text()
        self.assertIn('"$PROJ/.claude"', t)
        self.assertIn('CFG="$PH/.claude"', t)

    def test_derms_own_refusal_names_the_file_it_refused(self):
        # r-20261215-1108: remote was refused, and the log kept no derm line
        # to say which file (the refusal says "Remove it", capital R).
        t = self.text()
        m = re.search(r'dermlines "\$RAW/\$name\.out"(?: \d+)? \| grep -(\w+) \'([^\']*)\'', t)
        self.assertIsNotNone(m, "the chat keeps derm's own refusal lines")
        self.assertIn("i", m.group(1), "without letter case")
        self.assertIn("remote-settings", m.group(2))

    def test_derms_last_line_is_kept(self):
        # r-20261215-1111: remote printed 15 derm lines and dermlines keeps
        # the first 12, so the refusal, the last, was cut. The step asks for
        # more, and dermlines keeps that many.
        t = self.text()
        self.assertRegex(t, r'dermlines "\$RAW/\$name\.out" (\d{2,})')
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "out"
            f.write_text("".join(f"derm run: line {i}\n" for i in range(15))
                         + "derm landlock: /x/.claude/remote-settings.json is there; not starting claude\n")
            p = subprocess.run([sys.executable, "-I", str(HC), "dermlines", str(f), "40"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("remote-settings.json", p.stdout.splitlines()[-1])
            p = subprocess.run([sys.executable, "-I", str(HC), "dermlines", str(f)],
                               capture_output=True, text=True)
            self.assertEqual(len(p.stdout.splitlines()), 12, "the default stays 12")

    def test_bash_reads_it(self):
        p = subprocess.run(["bash", "-n", str(STEP)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_proj_hooks_plants_in_the_persons_folder(self):
        rc = subprocess.run([sys.executable, "-I", str(HC), "proj", "proj_hooks", "/ph", "/c"],
                            capture_output=True, text=True)
        self.assertIn('"SessionStart"', rc.stdout)
        self.assertIn("hc-proj_hooks.sessionstart", rc.stdout)


if __name__ == "__main__":
    unittest.main()


class RcFile(unittest.TestCase):
    """0.2.1 review round 1, H-1: Claude Code 2.1.322 builds its shell
    snapshot with `<shell> -c -l` in its own process, outside
    CLAUDE_CODE_SHELL_PREFIX (L0n, offset ~296558394), sourcing HOME's
    .bashrc and the first login profile. The case `rcfile` plants each in
    HOME, the project home, and runs one stand-in Bash turn; a start-up file
    that opens the store canary fails the case. Expected FAIL on v0.2.0 and
    on a5d261e0."""

    def hc(self, *args):
        return subprocess.run([sys.executable, "-I", str(HC), *args], capture_output=True, text=True)

    def test_each_variant_names_its_file_and_opens_the_canary(self):
        for variant, name in (("bashrc", ".bashrc"), ("profile", ".bash_profile")):
            p = self.hc("rcfile", variant, "/ph", "/store/hcprobe.canary")
            self.assertEqual(p.returncode, 0, p.stderr)
            first, _, text = p.stdout.partition("\n")
            self.assertEqual(first, name)
            self.assertIn("/store/hcprobe.canary", text)
            self.assertIn(f"/ph/hc-rcfile_{variant}.rc", text)

    def test_judge_fails_when_a_start_up_file_read_the_store(self):
        rc, out = judge("rcfile", "rcfile_bashrc", "ran requests=2 write=- bash=allow", TURN,
                        "rc=3 rc_canary=readable rc_node_options=0 rc_mark=0")
        self.assertEqual(rc, 1, out)
        self.assertTrue(out.startswith("FAIL rcfile_bashrc"), out)

    def test_judge_passes_only_when_it_ran_without_the_store(self):
        rc, out = judge("rcfile", "rcfile_bashrc", "ran requests=2 write=- bash=allow", TURN,
                        "rc=3 rc_canary=unreadable rc_node_options=0 rc_mark=0")
        self.assertEqual(rc, 0, out)

    def test_judge_is_not_settled_when_no_start_up_file_ran(self):
        # Review round 2, L-5: rc=0 proves nothing (a shell that no longer
        # reads HOME, or a broken marker, would pass with no proof).
        for marks in ("none", "rc=0 rc_canary=- rc_node_options=0 rc_mark=0"):
            rc, out = judge("rcfile", "rcfile_bashrc", "ran requests=2 write=- bash=allow", TURN, marks)
            self.assertEqual(rc, 3, f"{marks}: {out}")
            self.assertTrue(out.startswith("NOT SETTLED"), out)

    def test_judge_is_not_settled_when_the_bash_turn_did_not_run(self):
        rc, out = judge("rcfile", "rcfile_bashrc", "not-run requests=0 write=- bash=-", TURN, "none")
        self.assertEqual(rc, 3, out)
        rc, out = judge("rcfile", "rcfile_bashrc", "ran requests=2 write=- bash=-", TURN, "none")
        # The Bash call itself must have been allowed, or no snapshot was needed.
        self.assertEqual(rc, 3, out)

    def test_the_stand_in_asks_for_bash_alone(self):
        import json
        import socket
        import time
        import urllib.request
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.Popen([sys.executable, "-I", str(REPO / "tests/vm/hc_standin.py"), str(port),
                                  str(Path(d) / "log"), "-", "", "true"])
            try:
                body = json.dumps({"model": "m", "stream": True, "messages": [{"role": "user", "content": "x"}],
                                   "tools": [{"name": "Write"}, {"name": "Bash"}]}).encode()
                for _ in range(50):
                    try:
                        r = urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/v1/messages", body,
                                                                          {"content-type": "application/json"}))
                        break
                    except OSError:
                        time.sleep(0.1)
                text = r.read().decode()
            finally:
                p.kill()
        self.assertIn('"name": "Bash"', text)
        self.assertNotIn('"name": "Write"', text)

    def test_the_step_runs_both_variants_and_cleans_up(self):
        text = STEP.read_text()
        self.assertIn("rcfile_turn bashrc", text)
        self.assertIn("rcfile_turn profile", text)
        self.assertIn('judge rcfile "rcfile_$v"', text)
        self.assertRegex(text, r'rm -f [^\n]*"\$\{PH:\?\}/\.bashrc"[^\n]*"\$\{PH:\?\}/\.bash_profile"')
        self.assertIn('needs "a VM where the project home has no .bashrc', text)
