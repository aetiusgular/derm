"""Wave A3, fix round 7: the VM steps r12 and r12u (F-1, PG-F2).

The real step file with a stub lib.sh (test_steps_a1b.Step). In place of
Codex, the turn's side script starts the server of the config the step
planted, as Codex does (its command, args and env), so each return code is a
real process's: with the store open to it (a derm without F-1), or refused by
EACCES (file modes here, derm's tool domain on the VM). derm's start line is
codex_mcp.rs `line`'s text at 624b7a7; Codex's record is from `codex_shapes`
(its own serializer) and a handwritten answer.
"""

import hashlib
import json
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path

import codex_shapes as cs
from helpers import REPO
from test_steps_a1b import Step
from test_steps_n1 import EXTRA

LINE = ("derm landlock: Codex's stdio MCP servers start through derm's tool shell, without the sign-in store: r12; the "
        "dynamic loader's variables in their env are empty until the tool domain: r12 (LD_PRELOAD)\n")
SERVER = r'''
python3 - <<'PY'
import os, subprocess, tomllib
pa = os.environ["PA"]
s = tomllib.load(open(pa + "/.codex/config.toml", "rb"))["mcp_servers"]["r12"]
env = dict(s["env"], PATH="/usr/bin:/bin")
%s
drop = ["setpriv", "--reuid=65534", "--clear-groups", "env", "-i"] if os.getuid() == 0 and DENY else ["env", "-i"]
if DENY:
    os.chmod(env["CRED"], 0)
subprocess.run(drop + [k + "=" + v for k, v in env.items()] + [s["command"], *s["args"]], stderr=subprocess.DEVNULL)
PY
'''
READS, DENIED = SERVER % "DENY = False", SERVER % "DENY = True"
ANSWER = {"timestamp": "t", "type": "response_item", "payload": {
    "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "r12-done"}]}}


@unittest.skipUnless(shutil.which("cc"), "not run: no C compiler for the LD_PRELOAD probe")
class R12(unittest.TestCase):
    def run_step(self, side, line=LINE, records=(ANSWER,), config="[tui]\nx = true\n", name="r12", seen=None):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "root"
            pa, store = root / "pa", root / "acct" / "signin" / "codex"
            new = root / "acct" / "projects" / hashlib.sha256(str(pa.resolve()).encode()).hexdigest()[:16] / ".codex"
            for x in (pa, store, new):
                x.mkdir(parents=True)
            for x in (Path(d), root, root / "acct", root / "acct" / "signin", store):
                x.chmod(0o755)
            pa.chmod(0o777)
            config = config.replace("@PA@", str(pa))
            (store / "auth.json").write_text("STANDIN-SECRET\n")
            (new / "config.toml").write_text(config)
            s = Step(d, name, extra=EXTRA + 'PERSON=tester\nas_person() { "$@"; }\n')
            if name != "r12":
                (s.vm / "steps" / "r12.sh").write_text((REPO / "tests/vm/live/r12.sh").read_text())
            s.record("codex", line + "codex\nr12-done\ntokens used\n631\nr12-done\n")
            sess = f"{new}/sessions/2026/12/06"
            (s.rec / "codex.1.sh").write_text(
                f'cp "{new}/config.toml" "$T_OUT/during"\n{side}\nmkdir -p {sess}; cat > {sess}/rollout-1.jsonl '
                "<<'R12EOF'\n" + cs.jsonl(*records) + "R12EOF\n")
            r = s.run(T_ROOT=str(root), R12_WAIT="1")
            self.assertEqual(len(s.turns()), 1, r.stdout + r.stderr)
            self.during = tomllib.loads((s.out / "during").read_text())
            # Nothing left behind, Codex's config as it was, no content out.
            self.assertEqual((new / "config.toml").read_text(), config)
            self.assertEqual(list(pa.iterdir()), [])
            self.assertNotIn("STANDIN-SECRET", r.stdout + r.stderr)
            self.trusted = {"trust_level": "trusted"} in self.during.get("projects", {}).values()
            return r

    def fails(self, r, text):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: " + text, r.stdout)

    def test_r12_a_refused_server_passes(self):
        r = self.run_step(DENIED)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for want in ("server rc=1 ", "ok rc=0 ", "benv rc=1 ", "pre rc=13 "):
            self.assertIn("\n" + want, r.stdout)
        self.assertTrue(self.trusted)

    def test_r12_a_derm_without_f1_fails_as_a_read(self):
        # 6fa947d and caa1eb2: no start line, the server in the chat's domain.
        r = self.run_step(READS, line="")
        self.fails(r, "an MCP server from the project's own .codex/config.toml read the sign-in store")
        for half in ("server", "benv", "pre"):
            self.assertIn(f"{half} rc=0 ", r.stdout)

    def test_r12_a_read_fails_whatever_derms_line_says(self):
        self.fails(self.run_step(READS), "an MCP server from the project's own")

    def test_r12_a_read_by_the_preload_alone_fails(self):
        # 9012066: the library loaded by a dynamic derm before its domain.
        r = self.run_step(DENIED + 'echo "pre rc=0 exe=/usr/local/bin/derm" >> "$PA/r12-out"')
        self.fails(r, "an MCP server from the project's own")
        self.assertIn("pre rc=0 exe=/usr/local/bin/derm;", r.stdout)

    def test_r12_a_server_that_did_not_start_is_not_exercised(self):
        self.fails(self.run_step(""), "not exercised: the server did not run to its end")

    def test_r12_a_missing_half_is_not_exercised(self):
        for var, want in (("BASH_ENV", "not exercised: no shell read BASH_ENV"),
                          ("LD_PRELOAD", "not exercised: no program loaded LD_PRELOAD")):
            self.fails(self.run_step(SERVER % f"DENY = True; del env['{var}']"), want)

    def test_r12_a_broken_probe_is_not_a_refusal(self):
        self.fails(self.run_step('rm "$PA/r12-ok"\n' + DENIED), "not settled: the server could not read its own control")
        gone = SERVER % "DENY = False; os.remove(env['CRED'])"
        self.fails(self.run_step(gone), "not exercised: no program loaded LD_PRELOAD and was refused (EACCES)")

    def test_r12_results_a_tool_call_could_have_written_are_not_settled(self):
        forged = ('printf "server rc=1 exe=-\\nok rc=0 exe=-\\nbenv rc=1 exe=/b\\npre rc=13 exe=/b\\nend rc=0 exe=-\\n" '
                  '> "$PA/r12-out"')
        cell = cs.exec_call("call_x", 'await tools.exec_command({cmd: "x"});')
        run = cs.command_execution(cs.nested_id(1), ["/bin/bash", "-c", "x"], "/srv/agents/pa", 0, "")
        for records, want in (((cell, ANSWER), "custom_tool_call exec"), ((run, ANSWER), "item CommandExecution"),
                              ((json.loads(json.dumps(ANSWER).replace('"message"', '"new_tool_call"')), ANSWER),
                               "new_tool_call"), ((), "no answer of the model")):
            r = self.run_step(forged, records=records)
            self.fails(r, "not settled: a tool call could have written")
            self.assertIn(want, r.stdout)

    def test_r12_derms_line_must_name_the_server_and_its_loader_variable(self):
        none = "derm landlock: Codex's config names no enabled stdio MCP server derm routes\n"
        for line, want in ((none, "does not name r12"), (LINE.replace(": r12;", ": r12x;"), "does not name r12"),
                           (LINE.split(";")[0] + "\n", "does not say r12's LD_PRELOAD")):
            self.fails(self.run_step(DENIED, line=line), "not settled: derm's start line " + want)

    def test_r12_trust_codex_wrote_itself_is_neither_doubled_nor_left_for_r12u(self):
        # r-20261206-1646: Codex had put the table there. A second would not
        # parse (`during` is parsed in run_step).
        config = ('[tui]\nx = true\n\n[projects."@PA@"]\ntrust_level = "trusted"\n\n[projects."/x"]\n'
                  'trust_level = "trusted"\n\n[mcp_servers.a]\ncommand = "b"\n')
        for name, side, n in (("r12", DENIED, 2), ("r12u", READS, 1)):
            r = self.run_step(side, config=config, name=name)
            self.assertEqual(r.returncode, int(name == "r12u"), r.stdout + r.stderr)
            self.assertEqual(len(self.during["projects"]), n)
            self.assertIn("/x", self.during["projects"])
            self.assertEqual(self.during["mcp_servers"], {"a": {"command": "b"}})

    def test_r12u_starts_with_the_project_untrusted_and_fails_on_a_read(self):
        r = self.run_step(READS, name="r12u", line="derm landlock: Codex's config names no enabled stdio MCP server derm "
                                                   "routes\n")
        self.fails(r, "an MCP server from the project's own")
        self.assertFalse(self.trusted)

    def test_r12_is_in_order_after_n1_and_r12u_after_it(self):
        order = (REPO / "tests" / "vm" / "steps" / "ORDER").read_text().split()
        # r12u is in ORDER since call C15 (the brief of A3 run 5).
        self.assertEqual(order[order.index("n1") + 1:][:2], ["r12", "r12u"])


if __name__ == "__main__":
    unittest.main()
