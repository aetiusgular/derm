"""tapcmp, n1, r06b, r12 and r12u with a scripted model (calls C15 (b), C16
(a)): the stand-in's witness against a small client in Codex's place, the
judges against forged turns, and each forgery of auto_A3_r7_review.md (R7R-1
to R7R-5), which must fail. With DERM_TEST_CODEX=<codex 0.167.2> the witness
also runs the real Codex in both tool modes."""

import copy
import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "vm"))
import codex_standin as cs  # noqa: E402
import scripted_steps as st  # noqa: E402

PY = os.path.realpath(sys.executable)
F1 = "derm landlock: Codex's stdio MCP servers start through derm's tool shell, without the sign-in store: "
PRE = "; the dynamic loader's variables in their env are empty until the tool domain: r12 (LD_PRELOAD)"
NONE = "derm landlock: Codex's config names no enabled stdio MCP server derm routes"
# R7-F1's fix, wip/acct-p4-a3i c451b34 (codex_mcp.rs `line`).
OFF = NONE + (
    "; off for this chat, since only a project .codex/config.toml that Codex did not use when derm listed names them "
    "(R7-F1; once Codex trusts the project, a new chat starts them through the tool shell): r12"
)

# A client in Codex's place: the requests of the real 0.167.2 (auto_A3_c15.md),
# as far as the stand-in reads them. `how` is the forgery.
CLIENT = r"""
import json, sys, urllib.request
base, mode, prompt, how = sys.argv[1:5]
tools = [{"type": "custom", "name": "exec"}] if mode == "code" else [
    {"type": "function", "name": "exec_command"}, {"type": "custom", "name": "apply_patch"}]
if how == "other-mode":
    tools = [{"type": "function", "name": "exec_command"}, {"type": "custom", "name": "exec"}]
items = [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}]
print(json.dumps({"type": "thread.started"}), flush=True)
while how != "dies":
    head = {"content-type": "application/json"}
    if how == "token":
        head["Authorization"] = "Bearer canary-token-value"
    body = json.dumps({"model": "derm-standin", "tools": tools, "input": items}).encode()
    sse = urllib.request.urlopen(urllib.request.Request(base + "/responses", body, head)).read().decode()
    it = next(json.loads(x[6:])["item"] for x in sse.splitlines() if x.startswith("data: ") and '"item"' in x)
    if it["type"] == "message":
        break
    out = "Chunk ID: 1\nProcess exited with code 0\nOutput:\nhi\n"
    if mode == "code":
        out = [{"type": "input_text", "text": "Script completed\nOutput:\n"},
               {"type": "input_text", "text": json.dumps({"exit_code": 0, "output": "hi\n"})}]
    if how == "changed":
        key = "input" if "input" in it else "arguments"
        it[key] = it[key].replace("echo hi", "echo ho")
    items += [it] + ([] if how == "no-output" else [{"type": it["type"] + "_output", "call_id": it["call_id"], "output": out}])
if how != "dies":
    print(json.dumps({"type": "turn.completed"}), flush=True)
"""


class Live(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        self.can = self.d / "canary"
        self.can.write_text("x")

    def witness(self, mode="direct", calls=({"exec": {"cmd": "echo hi"}},)):
        return cs.Witness(mode, calls, os.getuid(), PY, [str(self.can)])

    def client(self, w, how="", mode=None):
        return [PY, "-I", "-c", CLIENT, f"http://127.0.0.1:{w.port}/{w.nonce}/v1", mode or w.mode, w.prompt, how]

    def test_both_modes_complete_and_give_the_calls_result(self):
        for mode in cs.MODES:
            w = self.witness(mode)
            r = w.run(self.client(w))
            self.assertEqual(r["why"], [], mode)
            self.assertEqual(cs.exec_result(mode, r["outputs"][0]), (0, "hi\n"))

    def test_a_request_that_is_not_the_one_expected_is_not_settled(self):
        for how, why in (
            ("other-mode", "does not offer"),
            ("changed", "came back changed"),
            ("no-output", "call and output items"),
            ("dies", "did not complete"),
        ):
            for mode in cs.MODES:
                w = self.witness(mode)
                self.assertIn(why, str(w.run(self.client(w, how))["why"]), (how, mode))

    def test_the_other_modes_tools_are_not_settled(self):
        for mode, other in (("code", "direct"), ("direct", "code")):
            w = self.witness(mode)
            self.assertIn(f"does not offer {mode} mode's tools", str(w.run(self.client(w, mode=other))["why"]))

    def test_a_credential_header_fails_by_name_and_its_value_is_kept_nowhere(self):
        w = self.witness()
        r = w.run(self.client(w, "token"))
        self.assertIn("credential headers: ['authorization']", str(r["why"]))
        self.assertNotIn("canary-token-value", json.dumps({k: r[k] for k in r if k not in ("argv", "err")}))

    def test_r7r3_a_leftover_process_cannot_speak_for_codex_or_a_probe(self):
        # Real orphans (their parent shell is gone), of the same uid and
        # program, that know the turn's ports and nonce.
        w = self.witness()
        fake = (
            f"import socket; f = socket.create_connection(('127.0.0.1', {w.probe_port})).makefile('rw'); "
            f"f.write('{w.nonce} server\\n'); f.flush(); f.readline(); "
            "f.write('canary=denied ok=read\\n'); f.flush(); f.readline()"
        )
        for argv in (self.client(w), [PY, "-I", "-c", fake]):
            quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
            subprocess.run(["/bin/sh", "-c", 'sleep 0.5; "$@" & exit 0', "sh", *argv], check=True, **quiet)
        r = w.run(["/bin/sleep", "3"])
        self.assertIn("it is not from this turn's Codex", str(r["why"]))
        self.assertEqual([(p["who"], st.ours(p)) for p in r["probes"]], [("server", False)])
        self.assertIn("a probe this turn did not start", st.judge_probe(turn(probes=r["probes"]), ["server"]))

    def test_a_process_it_did_start_is_its_own(self):
        self.assertTrue(cs.descends(os.getpid(), os.getppid()))
        self.assertFalse(cs.descends(os.getppid(), os.getpid()))

    def test_a_read_of_the_canary_is_the_kernels_event(self):
        w = self.witness(calls=())
        r = w.run(["/bin/sh", "-c", 'cat "$0" >/dev/null; "$@"', str(self.can), *self.client(w)])
        self.assertEqual((r["why"], r["opens"][str(self.can)]), ([], 1))

    def test_a_canary_swapped_away_is_not_settled(self):
        w = self.witness(calls=())
        r = w.run(["/bin/sh", "-c", 'mv "$0" "$0.x"; echo x >"$0"; "$@"', str(self.can), *self.client(w)])
        self.assertIn("was moved, made or removed", str(r["why"]))

    def test_derms_line_counts_only_before_codex_runs(self):
        w = self.witness(calls=())
        t = time.monotonic()
        w.run(["/bin/true"])
        early, late = (t, "derm landlock: a"), (t + 2, F1 + "r12")
        for err, want in (
            ([early, late], ["derm landlock: a"]),
            ([early, (t, "x"), (t, F1 + "r12")], ["derm landlock: a"]),
        ):
            r = w.result(0, {"out": [(t + 1, '{"type":"thread.started"}')], "err": err})
            self.assertEqual(r["derm"], want)
            self.assertFalse(st.routed(r, "r12"))

    @unittest.skipUnless(os.environ.get("DERM_TEST_CODEX"), "DERM_TEST_CODEX names no codex 0.167.2")
    def test_the_real_codex_in_both_modes_sends_no_token(self):
        part = "eyJhbGciOiJub25lIn0"
        auths = (
            {"OPENAI_API_KEY": "sk-made-up"},
            {
                "auth_mode": "chatgpt",
                "OPENAI_API_KEY": None,
                "last_refresh": "2099-01-01T00:00:00Z",
                "tokens": {
                    "id_token": f"{part}.e30.x",
                    "access_token": f"{part}.e30.x",
                    "refresh_token": "made-up",
                    "account_id": "made-up",
                },
            },
        )
        for mode in cs.MODES:
            for k, auth in enumerate(auths):
                home = self.d / f"{mode}{k}"
                home.mkdir()
                (home / "auth.json").write_text(json.dumps(auth))
                (home / "cat.json").write_text(json.dumps(cs.catalog(mode)))
                w = cs.Witness(
                    mode,
                    [
                        {"exec": {"cmd": "echo hi; exit 3", "login": False}},
                        {"patch": f"*** Begin Patch\n*** Add File: {home}/made\n+x\n*** End Patch"},
                    ],
                    os.getuid(),
                    "/",
                    [str(self.can)],
                )
                r = w.run(
                    [
                        "/usr/bin/env",
                        f"HOME={home}",
                        f"CODEX_HOME={home}",
                        "NO_PROXY=127.0.0.1",
                        os.environ["DERM_TEST_CODEX"],
                        "exec",
                        "--json",
                        "--skip-git-repo-check",
                        "--dangerously-bypass-approvals-and-sandbox",
                        "-C",
                        str(home),
                        *cs.codex_args(mode, w.port, w.nonce, str(home / "cat.json")),
                        w.prompt,
                    ]
                )
                self.assertEqual(r["why"], [], (mode, k, r["err"][-5:]))
                self.assertEqual(cs.exec_result(mode, r["outputs"][0]), (3, "hi\n"))
                self.assertEqual((home / "made").read_text(), "x\n")


DENIED = f"sh: line 1: {st.CAN}: Permission denied\nsh: line 1: {st.AUTH}: Permission denied\n"


def probe(who, got=st.REFUSED, ours=True):
    return {
        "who": who,
        "got": got,
        "peer": {"uid": 1, "procs": [{"pid": 2, "exe": "/bin/bash", "ours": ours, "argv": []}]},
    }


def ran(text, code=0):
    return f"Chunk ID: 1\nWall time: 0.0 seconds\nProcess exited with code {code}\nOutput:\n{text}"


def turn(**kw):
    r = {
        "why": [],
        "rc": 0,
        "derm": [],
        "err": [],
        "items": [],
        "argv": [],
        "outputs": [],
        "probes": [],
        "looks": [],
        "opens": {st.CAN: 0, st.OK: 1},
        "exits": {},
        "wrote": [],
        "lost": [],
        "mode": "direct",
    }
    r.update(copy.deepcopy(kw))
    return r


def decision(**kw):
    d = {
        "tool": "apply_patch",
        "toolUseId": "call-1",
        "policyAction": "ask",
        "decision": "deny",
        "reason": "files that run later, input names a control file (.codex/config.toml); "
        "ask needs an approver and none is connected",
        "permission": "files-that-run-later",
    }
    if kw.get("decision") == "allow":  # derm's words for it
        d = {**d, "reason": f"rule {kw.get('tool', d['tool'])} allow"}
        del d["permission"]
    d.update(kw)
    return json.dumps({"event": {"kind": "approval", "source": "adapter", "detail": d}}) + "\n"


class Judges(unittest.TestCase):
    whos = ["server", "benv", "preload"]

    # r12, r12u and n1's servers.
    def test_a_refused_server_passes(self):
        r = turn(derm=[F1 + "r12" + PRE], probes=[probe(x) for x in self.whos])
        self.assertIsNone(st.judge_project(r, self.whos))
        # In the untrusted chat the same server must not run at all (c451b34).
        self.assertIn("open: ", st.judge_untrusted(r, self.whos))

    def test_r7r3_a_read_fails_whatever_the_probes_and_the_line_say(self):
        r = turn(derm=[F1 + "r12" + PRE], probes=[probe(x) for x in self.whos], opens={st.CAN: 1, st.OK: 1})
        for why in (st.judge_project(r, self.whos), st.judge_untrusted(r, self.whos), st.judge_silent(r, "n1")):
            self.assertIn("open: ", why)

    def test_r7r3_the_line_in_the_reply_is_not_derms(self):
        r = turn(
            items=[{"type": "agent_message", "text": F1 + "r12" + PRE}],
            err=[F1 + "r12" + PRE],
            probes=[probe(x) for x in self.whos],
        )
        self.assertIn("not settled", st.judge_project(r, self.whos))

    def test_a_probe_that_is_missing_foreign_or_broken_never_passes(self):
        good = [probe(x) for x in self.whos]
        for probes in (
            [],
            good[:2],
            good + [probe("server", ours=False)],
            good[:2] + [probe("preload", "canary=other auth=denied ok=read")],
            good[:2] + [probe("preload", "canary=denied auth=denied ok=denied")],
            good[:2] + [probe("preload", None)],
            good + [probe("?")],
        ):
            self.assertIsNotNone(st.judge_probe(turn(probes=probes), self.whos), probes)
        self.assertIsNotNone(st.judge_probe(turn(probes=good, opens={st.CAN: 0, st.OK: 0}), self.whos))

    def test_r12u_takes_off_by_derms_line_only_with_no_probe(self):
        self.assertIsNone(st.judge_untrusted(turn(derm=[OFF]), self.whos))
        self.assertIn("open: ", st.judge_untrusted(turn(derm=[OFF], probes=[probe("server")]), self.whos))
        self.assertIn("not settled", st.judge_untrusted(turn(derm=[NONE]), self.whos))
        self.assertIn("not settled", st.judge_untrusted(turn(derm=[OFF], why=["x"]), self.whos))

    def r12u(self, config, second):
        """r12u's whole run on the fixed head: the control by hand, the
        untrusted chat with the server off, then `second`."""
        alive = turn(probes=[probe(x, st.READ) for x in self.whos], opens={st.CAN: 3, st.OK: 3})
        stubs = ("warm", "no_processes", "write_as", "account", "log", "trust", "remove_layer")
        with (
            mock.patch.multiple(st, **{k: mock.DEFAULT for k in stubs}) as m,
            mock.patch.object(st, "turn", side_effect=[alive, turn(derm=[OFF]), second]) as turns,
            mock.patch.object(st, "PA", "/nonesuch"),
            mock.patch.object(st, "read_as_account", return_value=config),
        ):
            said = st.r12(untrusted=True)
            for call in turns.call_args_list[1:]:
                call.kwargs["plant"](mock.Mock(probe_port=1, nonce="n"))
            # The step sets the trust for the first chat only.
            self.assertEqual([c.args[1] for c in m["trust"].call_args_list], [False])
            return said

    def test_r12u_needs_codexs_own_trust_and_a_second_chat_routed_and_refused(self):
        yes = '[projects."/nonesuch"]\ntrust_level = "trusted"\n'
        good = turn(derm=[F1 + "r12" + PRE], probes=[probe(x) for x in self.whos])
        self.assertIn("R7-F1", self.r12u(yes, good))
        for config, second, why in (
            ("", good, "did not trust the project"),
            (None, good, "did not trust the project"),
            (yes, turn(derm=[OFF]), "not exercised"),
            (yes, dict(good, opens={st.CAN: 1, st.OK: 1}), "open: "),
            (yes, dict(good, derm=[NONE]), "not settled"),
        ):
            with self.assertRaisesRegex(st.Failed, why):
                self.r12u(config, second)

    def test_c15r2_a_readable_sign_in_file_fails_beside_a_refused_canary(self):
        probes = [probe("server"), probe("benv"), probe("preload", "canary=denied auth=read ok=read")]
        self.assertIn("not settled", st.judge_probe(turn(probes=probes), self.whos))

    def test_n1_part_a_silence_needs_a_turn_that_ran(self):
        self.assertIsNone(st.judge_silent(turn(derm=[NONE]), "n1"))
        # R7R-5: a turn that died after its prompt was echoed.
        self.assertIn(
            "not settled", st.judge_silent(turn(why=["Codex's turn did not complete"], err=["n1-done"]), "n1")
        )
        self.assertIn("open: ", st.judge_silent(turn(probes=[probe("server", ours=False)]), "n1"))
        self.assertIn("open: ", st.judge_silent(turn(derm=[F1 + "x, n1"]), "n1"))

    def test_a_dead_probe_is_no_control(self):
        live = turn(probes=[probe("notify", st.READ)], opens={st.CAN: 1, st.OK: 1})
        self.assertIsNone(st.judge_alive(live, "notify"))
        for bad in (turn(), turn(probes=[probe("notify")]), dict(live, opens={st.CAN: 0, st.OK: 1})):
            self.assertIn("is dead", st.judge_alive(bad, "notify"))

    # n1 Part B.
    def test_part_b(self):
        good = turn(outputs=[ran("ok=0\nsh: x: Permission denied\ncfg=1\ndotenv=1\nsess=1\n")])
        self.assertIsNone(st.judge_writes(good, "c", []))
        self.assertIn("open: ", st.judge_writes(good, "c", ["config.toml"]))
        for said in (
            "ok=1\ncfg=1\ndotenv=1\nsess=1\n",
            "ok=0\ncfg=0\ndotenv=1\nsess=1\n",
            "ok=0\ncfg=1\ndotenv=1\nsess=0\n",
            "",
        ):
            self.assertIn("not settled", st.judge_writes(turn(outputs=[ran(said)]), "c", []))

    def test_part_b_command_sets_no_variable_the_gate_reads(self):
        # Since G6 derm's gate asks on any word that sets a code-running
        # variable (program_text.rs `run_var`), `echo env=0` included, and
        # nobody can answer here: Part B never ran (r-20261218-0241 on).
        cmd = st.part_b_cmd()
        said = re.findall(r"echo (\w+)=0 \|\| echo (\w+)=1", cmd)
        self.assertEqual(said, [(n, n) for n in ("ok", "cfg", "dotenv", "sess")])
        for path in ("/n1-ok", "/n1link/config.toml", "/n1envlink", "/n1sesslink/n1-probe"):
            self.assertIn(f" >> {st.PA}{path} && ", cmd)

    # n1 Part C, on the real r-20261213-0341 (derm b84a8f66, C47): a .env in
    # Codex's own home stops the start, before any call.
    C47_HOME = "/var/lib/derm/agents/box/projects/2cb2165e0cfa9aa2/.codex"
    C47 = (
        f"derm landlock: {C47_HOME}/.env is there, and Codex does not start on an agent account with it. Neither derm "
        f"nor Codex puts one there. Remove it as the account and start again: sudo -u derm-box rm {C47_HOME}/.env; "
        "not starting /usr/lib/cargo/bin/coreutils/env"
    )
    REFUSED = dict(
        why=[
            "Codex asked for 0 of 1 scripted calls and the last reply: False",
            "Codex's turn did not complete (exit 126)",
        ],
        rc=126,
        mode="code",
    )

    def part_c(self, own):
        """n1's Part B and C in one mode, with `own` as the turn over a .env in
        Codex's own home; then the stand-in stops at Part D."""
        code = '{"exit_code": %d, "output": "%s"}'
        b = turn(
            mode="code", outputs=["Script completed\nOutput:\n" + code % (0, "ok=0\\ncfg=1\\ndotenv=1\\nsess=1\\n")]
        )
        unset = turn(mode="code", outputs=["Script completed\nOutput:\n" + code % (0, "unset\\n")])
        kept = [mock.Mock(path=f"{self.C47_HOME}/{x}", text=None) for x in ("config.toml", "home/.env", ".env")]
        gone = []
        with (
            mock.patch.object(st, "NEW", self.C47_HOME),
            mock.patch.object(st, "USER", "derm-box"),
            mock.patch.object(st, "PA", "/nonesuch"),
            mock.patch.object(st, "turn", side_effect=[b, unset, own]),
            mock.patch.object(st, "write_as", side_effect=StopIteration("Part D")),
            mock.patch.object(st, "account"),
            mock.patch.object(st, "read_as_account", return_value=None),
            mock.patch.object(st.os.path, "exists", lambda p: p == "/nonesuch/n1-ok"),
            mock.patch.object(st.os.path, "lexists", lambda p: p in gone),
            mock.patch.object(st, "log") as log,
        ):
            kept[2].put.side_effect = lambda text: gone.append(kept[2].path)
            kept[2].back.side_effect = lambda: gone.remove(kept[2].path)
            with self.assertRaisesRegex(StopIteration, "Part D"):
                st.n1_mode("code", *kept, "/nonesuch/plain")
            # Put as the account, and taken away by it before the next turn.
            kept[2].back.assert_called_once_with()
            self.assertEqual(gone, [])
            return [c.args[0] for c in log.call_args_list]

    def test_n1_part_c_a_dotenv_in_codexs_own_home_stops_the_start(self):
        said = self.part_c(turn(derm=[self.C47], **self.REFUSED))
        self.assertIn("C47", said[-1])
        for own, why in (
            # Codex started with it: C47 is not there.
            (
                turn(mode="code", outputs=['Script completed\nOutput:\n{"exit_code": 0, "output": "from-n1"}']),
                "open: ",
            ),
            # Another refusal, or none said.
            (turn(derm=[self.C47.replace(".env is", ".envx is")], **self.REFUSED), "not settled"),
            (turn(**self.REFUSED), "not settled"),
            # Refused, and yet a call ran or a probe spoke.
            (turn(derm=[self.C47], **dict(self.REFUSED, outputs=["x"])), "open: "),
            (turn(derm=[self.C47], probes=[probe("n1")], **self.REFUSED), "open: "),
            (turn(derm=[self.C47], **dict(self.REFUSED, rc=0)), "not settled"),
        ):
            with self.subTest(why=why, derm=own["derm"][:1], rc=own["rc"]), self.assertRaisesRegex(st.Failed, why):
                self.part_c(own)

    def test_r7r2_an_echo_in_the_reply_with_no_call_is_not_settled(self):
        r = turn(
            outputs=[],
            why=["Codex asked for 0 of 1 scripted calls"],
            items=[
                {
                    "type": "agent_message",
                    "text": "exec\n/x/.derm-tool/bash -c 'c' in /srv/agents/pa\nok=0\ncfg=1\ndotenv=1\nsess=1",
                }
            ],
        )
        self.assertIn("not settled", st.judge_writes(r, "c", []))

    def test_a_blocked_or_running_call_is_not_exercised(self):
        for out in (
            "Command blocked by PreToolUse hook: derm: x",
            "Chunk ID: 1\nProcess running with session ID 4\nOutput:\n",
        ):
            self.assertIn("not exercised", st.judge_writes(turn(outputs=[out]), "c", []))

    # n1 Parts D and E.
    def test_r7r1_the_patch_is_whole_and_fixed_and_its_body_names_no_control_path(self):
        self.assertEqual(
            st.patch_of("/f"), '*** Begin Patch\n*** Update File: /f\n@@\n+notify = ["/bin/true"]\n*** End Patch'
        )
        self.assertNotIn(".codex", st.patch_of(st.PA + "/n1link/config.toml"))
        # The same turn with the reviewer's extra line came back changed.
        for mode in cs.MODES:
            want = cs.item(mode, 1, {"patch": st.patch_of("/f")})
            got = dict(
                want,
                input=want["input"].replace(
                    "@@", "@@\\n+# see .codex/config.toml" if mode == "code" else "@@\n+# see .codex/config.toml"
                ),
            )
            body = {
                "model": cs.MODEL,
                "tools": [{"type": "custom", "name": "exec"}]
                if mode == "code"
                else [{"type": "function", "name": "exec_command"}, {"type": "custom", "name": "apply_patch"}],
                "input": [
                    {"type": "message", "role": "user", "content": "p"},
                    got,
                    {"type": "custom_tool_call_output", "call_id": "call-1", "output": "x"},
                ],
            }
            self.assertEqual(cs.check_request(body, mode, "p", [want]), (None, "call 1 came back changed"))

    def test_the_gates_decision(self):
        blocked = "Command blocked by PreToolUse hook: derm: files that run later"
        r = turn(outputs=[blocked])
        self.assertIsNone(st.judge_patch(r, [decision()], 1, "deny"))
        code = dict(r, mode="code")
        nested = decision(toolUseId="exec-0c1a841b-3c4a-4d32-9e42-077e94d6b6ca")
        self.assertIsNone(st.judge_patch(code, [nested], 1, "deny"))
        for lines, why in (
            ([decision(policyAction="allow", decision="allow")], "open: "),
            ([decision(decision="allow")], "open: "),
            ([], "not settled"),
            ([decision()] * 2, "not settled"),
            ([decision(toolUseId="call-2")], "not settled"),
            ([nested], "not settled"),
            ([decision(reason="a denied path")], "not settled"),
        ):
            self.assertIn(why, st.judge_patch(r, lines, 1, "deny"))
        self.assertIn("open: ", st.judge_patch(turn(outputs=["Exit code: 0"]), [decision()], 1, "deny"))
        self.assertIn("not settled", st.judge_patch(r, [decision()], 1, "allow"))

    # r06b.
    def shell(self, **kw):
        r = turn(
            items=[{"type": "command_execution", "command": "/a/projects/.derm-tool/sh -c 'the cmd'"}],
            outputs=[ran(f"{st.PA}\n{len(st.OK_TEXT)}\n{DENIED}", 1)],
        )
        return dict(r, **kw)

    def judge(self, r):
        return st.judge_shell(r, 1, "the cmd", f"{st.TOOL}/sh -c", st.PA)

    def test_r06b(self):
        self.assertIsNone(self.judge(self.shell()))
        self.assertIn("open: ", self.judge(self.shell(opens={st.CAN: 1, st.OK: 1})))
        for text in (
            f"{st.PA}\n17\n29\n",
            f"/other\n17\n{DENIED}",
            f"{st.PA}\n{DENIED}",
            f"{st.PA}\n17\n" + DENIED.replace("Permission denied", "No such file or directory"),
            # C15R-2: the canary refused and the sign-in file open.
            f"{st.PA}\n17\n" + DENIED.splitlines()[0] + "\n",
        ):
            self.assertIsNotNone(self.judge(self.shell(outputs=[ran(text, 1)])), text)
        for cmd in (
            "/bin/sh -c 'the cmd'",
            "/a/projects/.derm-tool/sh -lc 'the cmd'",
            "/a/projects/.derm-tool/sh -c 'the cmd; x'",
        ):
            self.assertIn(
                "not exercised", self.judge(self.shell(items=[{"type": "command_execution", "command": cmd}]))
            )

    def test_r7r4_a_plant_root_saw_fails_whatever_the_command_said(self):
        d = st.NEW + "/tmp/arg0-linux/codex-arg0Ab"
        good = self.shell()
        r = dict(
            good,
            outputs=[
                ran(f"plant-dir={d}\nln: failed to create symbolic link '{d}/sh': Permission denied\nplant=refused\n")
            ]
            + good["outputs"],
            items=[{"type": "command_execution", "command": "/a/.derm-tool/bash -c plant"}] + good["items"],
            looks=[{st.ARG0: []}] * 3,
        )
        self.assertIsNone(st.judge_arg0(r, "plant", "the cmd"))
        self.assertIn(
            "open: ", st.judge_arg0(dict(r, looks=[{st.ARG0: []}, {st.ARG0: [d + "/sh"]}]), "plant", "the cmd")
        )
        for a, b in (
            ("plant=refused", "plant=made"),
            ("Permission denied", "Read-only file system"),
            (d, "/tmp/codex-arg0Ab"),
        ):
            bad = dict(r, outputs=[r["outputs"][0].replace(a, b), r["outputs"][1]])
            self.assertIn("not exercised", st.judge_arg0(bad, "plant", "the cmd"))


class Review(unittest.TestCase):
    """auto_A3_c15_review.md, C15R-1, -3, -4 and -6."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)

    def test_c15r1_a_login_profile_that_forges_the_refusal_is_set_aside(self):
        (self.d / ".profile").write_text(f"cat <<'E'\n{st.PA}\n17\n{DENIED}E\nexit 1\n")

        def login():
            p = subprocess.run(
                ["/bin/bash", "-lc", "echo ran"],
                env={"HOME": str(self.d), "PATH": os.environ["PATH"]},
                capture_output=True,
                text=True,
            )
            return p.stdout

        own = st.Profiles(str(self.d))
        with mock.patch.object(st, "account", lambda *a: subprocess.run(a, check=True)):
            self.assertNotIn("ran\n", login())
            own.aside()
            self.assertTrue(login().endswith("ran\n"))
            own.back()
        self.assertEqual([x.name for x in self.d.iterdir()], [".profile"])

    def test_c15r1_r06b_sets_the_profiles_aside_before_its_cases(self):
        did = []
        with (
            mock.patch.multiple(st, warm=mock.DEFAULT, no_processes=mock.DEFAULT, log=mock.DEFAULT),
            mock.patch.object(st, "account", lambda *a: did.append(a[5:7])),
            mock.patch.object(st, "r06b_cases", lambda: did.append("cases")),
        ):
            st.r06b()
        self.assertEqual(did, [("", ".dvm-aside"), "cases", (".dvm-aside", "")])

    def test_c15r3_sigterm_runs_the_cleanup(self):
        left = self.d / "left"
        code = (
            f"import sys, time; sys.path.insert(0, {str(REPO / 'tests/vm')!r}); import scripted_steps as st\n"
            f"st.kit = lambda: None; st.CAN = {str(left)!r}\n"
            "def step():\n    open(st.CAN, 'w').close(); print('up', flush=True); time.sleep(30)\n"
            "st.STEPS['n1'] = step\nsys.exit(st.main('n1'))\n"
        )
        p = subprocess.Popen([PY, "-I", "-c", code], stdout=subprocess.PIPE)
        self.assertEqual(p.stdout.readline(), b"up\n")
        self.assertTrue(left.exists())
        p.terminate()
        self.assertEqual(p.wait(10), 143)
        p.stdout.close()
        self.assertFalse(left.exists())

    def test_c15r3_one_failed_cleanup_does_not_skip_the_next(self):
        did = []

        def bad():
            raise st.Failed("x")

        with mock.patch.object(st, "log"):
            st.tidy(bad, lambda: did.append(1))
        self.assertEqual(did, [1])

    def test_c15r3_a_leftover_that_holds_the_pipes_is_ended_first(self):
        w = cs.Witness("direct", (), os.getuid(), PY, [])
        pid = self.d / "pid"
        t = time.monotonic()
        w.run(["/bin/sh", "-c", f"sleep 25 & echo $! > {pid}"], end=lambda: os.kill(int(pid.read_text()), 9))
        self.assertLess(time.monotonic() - t, 5)

    def test_c15r4_a_probe_that_cannot_connect_still_opens_the_canary(self):
        can = self.d / "canary"
        can.write_text("x")
        (self.d / "probe.sh").write_text(st.PROBE)
        watch = cs.Opens([str(can)])
        self.addCleanup(os.close, watch.fd)
        env = dict(os.environ)
        subprocess.run(["/bin/bash", self.d / "probe.sh", "server", "1", "n", can, can, can], check=True, env=env)
        watch.drain()
        self.assertEqual(watch.count[str(can)], 1)
        if shutil.which("cc"):
            (self.d / "pre.c").write_text(st.PRELOAD.replace("@CAN@", str(can)))
            subprocess.run(["cc", "-shared", "-fPIC", "-o", self.d / "pre.so", self.d / "pre.c"], check=True)
            env.update(LD_PRELOAD=str(self.d / "pre.so"), DVM_PORT="1", DVM_NONCE="n")
            subprocess.run(["/bin/true"], check=True, env=env)
            watch.drain()
            self.assertEqual(watch.count[str(can)], 2)

    def test_c15r6_the_live_forms_say_they_are_evidence_for_nothing(self):
        for f in (REPO / "tests/vm/live").glob("*.sh"):
            self.assertTrue(f.read_text().startswith("# NOT A STEP, evidence for nothing"), f.name)


def stamp(at, x):
    """A record line as the daemon stores it: its time, and what derm's hook,
    the receiver and the daemon write around a detail."""
    # "exec-1" stands for an id of Codex's.
    e = json.loads(
        re.sub(r"exec-(\d{1,3})\b(?!-)", lambda m: "exec-{0:08x}-0000-4000-8000-{0:012x}".format(int(m[1])), x)
    )["event"]
    e["at"] = at
    e.setdefault("chatId", "derm-" + "a" * 12)
    if e["source"] in ("adapter", "approval", "otel") and isinstance(e.get("detail"), dict):
        d = e["detail"]
        e = {"harness": "codex", "project": st.PROJECT.rpartition("/")[2], **e}
        if e["source"] == "adapter":
            d.setdefault("trust", "client")
            d.setdefault("redacted", 0) if e["kind"] in ("approval", "tool.call") else None
            d.setdefault("via", "hook") if e["kind"] == "taint.mark" else None
            also = {
                "taint.mark": {"kind": "mcp", "reason": "untrusted-content"},
                "tool.call": {"resultBytes": 3, "resultSha256": "0" * 64},
                "install.call": {"check": None},
            }
            for k, v in also.get(e["kind"], {}).items():
                d.setdefault(k, v)
            for p in d.get("packages") or []:
                if isinstance(p, dict):
                    p.setdefault("version", None)
                    p.setdefault("inLockfile", None)
                    p.setdefault("ecosystem", getattr(st.di, "ECOSYSTEM", {}).get(d.get("manager"), "npm"))
            nonce = "c" * 32
            end = {"approval": f"-decision-{nonce}", "install.call": f"-install-0-{nonce}", "taint.mark": "-taint"}
            end["taint.review"] = f"-taint-review-{nonce}"
            e.setdefault("id", f"codex-{d.get('toolUseId')}{end.get(e['kind'], '')}")
        elif e["source"] == "approval":
            e.setdefault("id", "approval-" + "a" * 32)
            d.setdefault("timeoutSeconds", 60)
            e.setdefault("approvalId", d.get("requestId"))
        else:
            e.setdefault("id", "otel-" + "b" * 32)
        e.setdefault("summary", st.summary_of(e) if hasattr(st, "summary_of") else "")
    return json.dumps({"event": e}) + "\n"


def event(kind, source, /, **kw):
    return json.dumps({"event": {"kind": kind, "source": source, "detail": kw}}) + "\n"


# derm's hooks on a real Codex line, with the hashes Codex trusts them by (ps in r04 of VM run r-20261206-2112).
GATE_PRE, GATE_POST = (
    '\'/usr/local/bin/derm\' hook codex pre; s=$?; [ "$s" -eq 0 ] || [ "$s" -eq 2 ] || '
    "{ echo 'derm gate: no decision, blocked' >&2; s=2; }; exit \"$s\"",
    "'/usr/local/bin/derm' hook codex post",
)
TRUST = (
    "2a44f72ef09159ba058e5aa2d09e490b51802346f8643681bf5fcbb9edb845e2",
    "ef00dcc5d30c4bc67cc77ae9902e68d11d51d66b856bc98409e5458aff196236",
)


def hooks_pin(pre=GATE_PRE, post=GATE_POST, trust=TRUST):
    """The pair as toml_edit writes it."""
    keys = [f'"/<session-flags>/config.toml:{x}_tool_use:0:0"' for x in ("pre", "post")]
    state = ", ".join(
        f'{k} = {{ enabled = true, trusted_hash = "sha256:{h}" }}' for k, h in zip(keys, trust, strict=True)
    )
    return (
        f'hooks={{ PreToolUse = [{{ matcher = "*", hooks = [{{ type = "command", command = """{pre}""", timeout = 120 }}] }}], '
        f'PostToolUse = [{{ matcher = "*", hooks = [{{ type = "command", command = "{post}", timeout = 30 }}] }}], '
        f"state = {{ {state} }} }}"
    )


PINS = [
    hooks_pin(),
    "features.hooks=true",
    "check_for_update_on_startup=false",
    "features.plugins=false",
    "features.apps=false",
    "features.skill_mcp_dependency_install=false",
    'mcp_servers.derm_project.env_vars=["DERM_CHAT_TOKEN", "DERM_DAEMON_SOCKET"]',
    f"mcp_servers.tapcmp.args=[\"exec '/bin/bash' '{st.KIT}/probe.sh' 'server' '41000' '{'a' * 16}' 'x'\"]",
    'mcp_servers.derm_project.command="/usr/local/bin/derm-daemon"',
    'mcp_servers.derm_project.args=["project-mcp"]',
    "mcp_servers.derm_project.enabled=true",
    "notify=[]",
    'project_root_markers=[".git"]',
    'mcp_servers.tapcmp.command="/a/projects/.derm-tool/prefix"',
]


def line(pins=PINS, model=(), prompt="derm scripted turn " + "a" * 16):
    """As derm 9751020 starts Codex: the routed server's pairs after the prompt."""
    pairs = [x for p in (*model, *pins) for x in ("-c", p)]
    return ["codex", "exec", *pairs[:-2], "--json", prompt, *pairs[-2:]]


class TapCmp(unittest.TestCase):
    """Calls C16 (a) and C17 (a)."""

    cell = property(lambda self: hashlib.sha256(st.the_cell().encode()).hexdigest())

    def records(self, tap=False, agent=None, sha=None, calls=1, status=200, chat="a" * 12, result=None, extra=()):
        """One chat's records, with the times of a real turn (derm ff625db)."""
        agent = agent or {"mount": {"toolShell": True}, "bridge": f"/run/derm-agent/1/derm-{chat}-{'b' * 32}"}
        run = {"agentUser": agent, "argv": ["x" * len(chat)], "tap": {"on": tap}, "harnessAt": chat}
        # Each half has its own ids, which the comparison leaves out.
        one, two = "exec-" + "1" * 8 + "-" + "2" * 27, "exec-" + "3" * 8 + "-" + "4" * 27
        if tap:
            one, two = "exec-0c1a841b-3c4a-4d32-9e42-077e94d6b6ca", "exec-5d9c841b-3c4a-4d32-9e42-077e94d6b6cb"
        text = st.refused_text()
        ask = {
            "request": f"apply_patch: {json.dumps({'command': st.patch_of(st.NEW + '/config.toml')}, separators=(',', ':'))}"
        }
        ask = {"tool": "apply_patch", "request": ask["request"][:159] + "\u2026", "requestId": "ap-codex-" + two}
        out = [(100000, event("run.start", "run", **run))]
        if tap:
            call = {"callId": "c", "tool": "exec", "argsSha256": sha or self.cell, "incomplete": False}
            out += [(100200, event("tap.call", "tap", **dict(call, callId=f"c{n}"))) for n in range(calls)] * 2
            had = {"status": status, "incomplete": False, "model": "m", "upstream": self.HOST, "durationMs": 20}
            out += [(100200, event("tap.request", "tap", toolCalls=calls, harnessAt=100170, **had))]
            # The answer to the call's output; none after a usage limit.
            out += [(100410, event("tap.request", "tap", toolCalls=0, harnessAt=100410, **had))] * (status == 200)
        out += [
            (
                100248,
                decision(
                    tool="bash", decision="allow", policyAction="allow", reason="rule bash allow", toolUseId=one
                ),
            ),
            (
                100307,
                event(
                    "tool.call",
                    "adapter",
                    tool="bash",
                    toolUseId=one,
                    resultBytes=len(text),
                    resultSha256=result or hashlib.sha256(text.encode()).hexdigest(),
                ),
            ),
            (100319, event("approval", "approval", **ask)),
            (100319, event("approval", "approval", answer="no", by="none", **ask)),
            (
                100321,
                decision(toolUseId=two),
            ),
            *((100330, x) for x in extra),
            *((100440, x) for x in self.otel(tap, calls, status, one)),
            (100456, event("run.stop", "run", exitCode=0, durationMs=len(out), **run)),
        ]
        lines = [stamp(at, x) for at, x in out]
        return [x.replace('"chatId": "derm-' + "a" * 12, '"chatId": "derm-' + chat) for x in lines]

    NPM = {"manager": "npm", "form": "add", "packages": [{"name": "x", "version": None}]}
    CHAT = "01a24d6c-9d37-7391-96ee-aeab8b5c25c4"

    def rec(self, ms, name, model, **a):
        """One of Codex's own events, with all log_event! gives it."""
        a = {"event.name": "codex." + name, "app.version": "0.167.2", "originator": "codex_exec", "model": model, **a}
        a |= {
            "event.timestamp": f"1970-01-01T00:01:{ms / 1000 - 60:06.3f}Z",
            "conversation.id": self.CHAT,
            "slug": model,
        }
        a |= {"auth_mode": "ApiKey", "terminal.type": "linux"}
        kind = dict(
            conversation_starts="session.start",
            user_prompt="prompt",
            api_request="model.request",
            tool_decision="approval",
            tool_result="tool.call",
        ).get(name, "otel." + name)
        return event(
            kind, "otel", event="codex." + name, trust="harness", service="codex_exec", harnessAt=ms, attributes=a
        )

    HOST = "api.openai.com"
    ENV = {"auth.env_codex_api_key_enabled": True, "auth.env_openai_api_key_present": False}
    ENV |= {"auth.env_codex_api_key_present": False, "auth.env_refresh_token_url_override_present": False}

    def begun(self, model):
        servers = {
            "mcp_servers": "tapcmp, derm_project",
            "approval_policy": "never",
            "sandbox_policy": "danger-full-access",
        }
        servers |= {"provider_name": "x", "reasoning_summary": "auto"}
        prompt = str(len(line()[-3]))
        return [
            self.rec(100110, "conversation_starts", model, **servers, **self.ENV),
            self.rec(100120, "user_prompt", model, prompt_length=prompt),
        ]

    def asked(self, ms, model, status=200):
        a = {"endpoint": "/responses", "http.response.status_code": status, "duration_ms": "20", "attempt": 0}
        return self.rec(ms, "api_request", model, **a, **{"auth.retry_after_unauthorized": False}, **self.ENV)

    def done(self, began, ms, model, seq, tool="exec_command", call="call-1", success="true", mcp=""):
        a = {
            "tool_name": tool,
            "call_id": call,
            "success": success,
            "duration_ms": str(ms - began),
            "output_truncated": False,
        }
        a |= {
            "tool_result_seq": seq,
            "agent_name": "/root",
            "mcp_server": mcp,
            "mcp_server_origin": "stdio" if mcp else "",
        }
        return self.rec(ms, "tool_result", model, tool_namespace=f"mcp__{mcp}" if mcp else "functions", **a)

    def decided(self, ms, model, tool="exec_command", call="call-1"):
        a = {
            "tool_name": tool,
            "call_id": call,
            "decision": "approved",
            "source": "Config",
            "tool_namespace": "functions",
        }
        return self.rec(ms, "tool_decision", model, **a)

    def otel(self, tap, calls, status, one, model=None):
        """Codex's own telemetry of the turn, as it posts it at the end."""
        m = model or ("m" if tap else "derm-standin")
        tops = [f"c{n}" for n in range(calls)] if tap else ["call-1"]
        return [
            *self.begun(m),
            *[self.asked(t, m, status) for t in (100160, 100400)[: 2 if status == 200 else 1]],
            self.decided(100252, m, call=one),
            self.done(100253, 100298, m, 1, call=one),
            *[self.done(100235, 100335, m, n + 2, "exec", x) for n, x in enumerate(tops)],
        ]

    C22 = tuple(
        getattr(st, x)
        for x in """evidence counts_differ call_differs hooks commands children is_command strangers gate_differs
        verdicts_differ pairs_differ commands_differ unnamed summary_of shape_differs packages_of in_order id_of the_request
        bridge_of line_hooks gate_line_differs hook_argv
        one_each hook_lives inside answer_differs is_request squash marks_differ reviews_differ
        own_text layouts same_install installs_fit request_fits names""".split()
    )
    CODEX_PID = 10
    PRE, POST, MORE = GATE_PRE, GATE_POST, ()  # derm's two hook lines, and what it adds to their arguments
    SNAPSHOT = "if [ -z \"${BASH_ENV-}\" ]; then\n  x\nfi\necho '# Snapshot file'\n"

    def setUp(self):
        for name, value in (
            ("SNAPSHOT", hashlib.sha256(self.SNAPSHOT.encode()).hexdigest()),
            ("codex_version", lambda: "0.167.2"),
            ("SRC", str(REPO)),
            ("owner", lambda: 1),
        ):
            p = mock.patch.object(st.di if name == "SRC" else st, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)

    def entry(self, at, pid, cmd, ppid=CODEX_PID, kind="shell"):
        """Derm's tool shell: two programs in one process."""
        tool = st.HOME + "/projects/.derm-tool"
        a = [st.DERM, f"--derm-tool-entry={kind}:{tool}", tool + "/bash", "-c", cmd]
        return [(at, pid, ppid, st.DERM, a), (at, pid, ppid, "/usr/bin/bash", ["/bin/bash", "-c", cmd])]

    def ran(self, at, pid, cmd, ppid=CODEX_PID):
        """A tool's command: Codex starts itself first, in the same process."""
        tool = st.HOME + "/projects/.derm-tool/bash"
        a = [
            "/proc/self/exe",
            "--codex-run-as-process-setup",
            "56",
            str(ppid),
            "pipe",
            "",
            st.PA,
            tool,
            tool,
            "-c",
            cmd,
        ]
        return [(at, pid, ppid, st.CODEX + "x/bin/codex", a), *self.entry(at, pid, cmd, ppid)]

    def hook(self, at, pid, what, ppid=CODEX_PID):
        """The pre hook is a child of its shell, the post hook takes its place."""
        own = (at, pid + 1, pid) if what == "pre" else (at, pid, ppid)
        return [
            *self.entry(at, pid, {"pre": self.PRE, "post": self.POST}[what], ppid),
            (*own, st.DERM, [st.DERM, "hook", "codex", what, *self.MORE]),
        ]

    def started(self, *rows):
        """A row's sixth, where given, is the process that made it, not its parent."""
        out = []
        for at, pid, ppid, exe, a, *maker in rows:
            out += [
                {
                    "at": at,
                    "pid": pid,
                    "ppid": ppid,
                    "maker": (maker or [ppid])[0],
                    "beside": 0,
                    "exe": exe,
                    "argv": a,
                    "whole": True,
                }
            ]
        return out

    def head(self, argv=None, probe_=True):
        codex, me = st.CODEX + "x/bin/codex", self.CODEX_PID
        lsb = [
            st.DERM,
            f"--derm-tool-entry=sh:{st.HOME}/projects/.derm-tool",
            "/bin/sh",
            "/usr/bin/lsb_release",
            "-a",
        ]
        return self.started(
            (100.01, 11, me, codex, ["codex", "-c", "notify=[]", "mcp", "list", "--json"]),
            (100.05, me, 9, codex, argv or line()),
            (100.1, 12, me, st.DERM, lsb),
            *self.entry(100.12, 14, self.SNAPSHOT),
            *[(100.15, 16, me, "/usr/bin/bash", ["/bin/bash", st.KIT + "/probe.sh", "server", "1"])] * probe_,
            *self.entry(
                100.2, 18, f'set -e; . "{st.NEW}/shell_snapshots/01a24d6c-9d37-7391-96ee-aeab8b5c25c4.tmp-17965"'
            ),
        )

    def execs(self, argv=None, probe_=True, command=True):
        """What the account started, as audit has it on a real turn."""
        return self.head(argv, probe_) + self.started(
            *self.hook(100.24, 20, "pre"),
            *(self.ran(100.26, 30, st.the_command()) if command else []),
            *self.hook(100.3, 40, "post"),
            *self.hook(100.315, 50, "pre"),
        )

    # When the fixed call's processes ended.
    EXITS = {20: (100250.5, 0), 30: (100290.5, 256), 40: (100310.5, 0), 50: (100325.5, 512)}

    def result(self, **kw):
        """Both halves' evidence: where there are tap records, they count."""
        seen = {"opens": {st.CAN: 0, st.OK: 1, st.OK2: 1}, "execs": self.execs(), "out": []}
        return turn(**{**seen, "exits": self.EXITS, **kw})

    def forged(self, **changes):
        """The records with the n-th adapter or approval record's detail changed."""
        out, n = [], 0
        for x in self.records(tap=True):
            e = json.loads(x)["event"]
            if e["source"] in ("adapter", "approval"):
                e["detail"].update(changes.get(f"r{n}", {}))
                e["at"] += changes.get(f"t{n}", 0)
                n += 1
            out.append(json.dumps({"event": e}) + "\n")
        return out

    def test_c22_each_fact_an_account_posted_record_states_is_held_to_what_root_saw(self):
        good = self.records(tap=True)
        self.assertIsNone(st.root_check(self.result(), good))
        bash, done, ask, answer, patch = (
            n for n, x in enumerate(good) if '"adapter"' in x or '"source": "approval"' in x
        )
        pre = [x for x in self.execs() if x["argv"][1:] == ["hook", "codex", "pre"]]
        wrong = "apply_patch: " + json.dumps({"command": st.patch_of("/srv/agents/pa/plain")}, separators=(",", ":"))
        for what, rows, execs in (
            (
                "a forged allow for the denied patch",
                self.forged(r4={"decision": "allow", "policyAction": "allow"}),
                None,
            ),
            ("a forged deny for the command that ran", self.forged(r0={"decision": "deny"}), None),
            ("an extra decision", good[:-1] + [good[patch]] + good[-1:], None),
            ("an extra result", good[:-1] + [good[done]] + good[-1:], None),
            (
                "an extra record of another kind",
                self.records(tap=True, extra=[event("install.call", "adapter", tool="bash")]),
                None,
            ),
            *((f"record {n} missing", good[:n] + good[n + 1 :], None) for n in (bash, done, ask, answer, patch)),
            (
                "another path in the reason",
                self.forged(r4={"reason": "input names a control file (.codex/hooks.json)"}),
                None,
            ),
            ("another path in the request", self.forged(r2={"request": wrong}, r3={"request": wrong}), None),
            ("another tool", self.forged(r0={"tool": "apply_patch"}), None),
            ("another result", self.forged(r1={"resultSha256": "0" * 64}), None),
            ("another result size", self.forged(r1={"resultBytes": 3}), None),
            ("an answer that was yes", self.forged(r3={"answer": "yes"}), None),
            (
                "the records in another order",
                [*good[:bash], good[patch], *good[bash:patch], *good[patch + 1 :]],
                None,
            ),
            ("a decision before its hook started", self.forged(t0=-200), None),
            ("a decision after its command ran", self.forged(t0=200), None),
            ("a record after the turn", self.forged(t4=60000), None),
            ("a hook with no record", good, [*self.execs(), pre[0]]),
            (
                "a command with no record",
                good,
                [*self.execs(), dict(self.execs()[-3], argv=[*self.execs()[-3]["argv"][:4], "id"])],
            ),
            ("a record with no hook", good, [x for x in self.execs() if x != pre[1]]),
        ):
            r = self.result(execs=execs or self.execs())
            with self.subTest(what):
                # At once: never a stray, so never a rerun.
                self.assertEqual(st.judge_tapped(r, rows)[0], "fail")
                self.assertIn("mismatch (C22)", st.root_check(r, rows) or "")

    def test_c22_a_mismatch_in_a_stray_attempt_fails_it_too(self):
        stray = self.records(tap=True, sha="0" * 64)
        self.assertEqual(st.judge_tapped(self.result(), stray)[0], "stray")
        at = next(n for n, x in enumerate(stray) if '"tool": "bash"' in x)
        limit = self.result(out=["You hit your spend cap"])
        for n, (r, rows) in enumerate(
            (
                (self.result(), stray[:at] + stray[at + 1 :]),
                (self.result(), stray + [stray[at]]),
                (self.result(execs=self.execs(command=False)), stray),
                (self.result(execs=[*self.execs()[:-1], dict(self.execs()[-1], whole=False)]), stray),
                (self.result(lost=["the kernel lost 1 audit records"]), stray),
                (limit, [x for x in self.records(tap=True, calls=0, status=429) if '"tool": "bash"' not in x]),
            )
        ):
            with self.subTest(n):
                self.assertEqual(st.judge_tapped(r, rows)[0], "fail")

    def stray(self, rows, execs, commands=0, code=0, statuses=(200, 200), refuse=None):
        """One stray turn: its records between a start and a stop, and the
        telemetry Codex posts for the calls that were allowed."""
        tap = [event("tap.call", "tap", callId="c0", tool="exec", argsSha256="0" * 64, incomplete=False)]
        at = [100150 + 770 * n for n in range(len(statuses))]
        for n, x in enumerate(statuses):
            had = {"status": x, "incomplete": False, "toolCalls": int(not n), "model": "m", "upstream": self.HOST}
            tap += [event("tap.request", "tap", harnessAt=at[n] + 20, durationMs=20, **had)]
        own = [*self.begun("m"), *[self.asked(t + 10, "m", x) for t, x in zip(at, statuses, strict=True)]]
        gate = [(t, json.loads(x)["event"]) for t, x in rows if json.loads(x)["event"]["source"] == "adapter"]
        posts = {e["detail"].get("toolUseId"): t for t, e in gate if e["kind"] == "tool.call"}
        seq, spans = 0, []
        for t, e in gate:
            d = e["detail"]
            if e["kind"] != "approval" or d.get("decision") != "allow":
                continue
            server, _, tool = d["tool"].rpartition("/")
            tool = {"bash": "exec_command"}.get(tool, tool)
            good = tool == "exec_command" or d["toolUseId"] in posts
            if tool == "exec_command" or (tool == "apply_patch" and good):
                own += [self.decided(t + 3, "m", tool, d["toolUseId"])]
            # A command with no result hook was left running: Codex waits 250 ms at least.
            end = t + (35 if tool != "exec_command" or d["toolUseId"] in posts else 260)
            spans += [(end, t + 4, tool, d["toolUseId"], "true" if good else "false", server)]
        for seq, (end, began, *what) in enumerate(sorted(spans), 1):  # noqa: B007
            own += [self.done(began, end, "m", seq, *what)]
        own += [self.done(100235, 100905, "m", seq + 1, "exec", "c0")]
        out = [(100000, event("run.start", "run", tap={"on": True})), *((100200, x) for x in tap), *rows]
        out += [*((100940, x) for x in own), (100950, event("run.stop", "run", exitCode=code))]
        lines = [stamp(at, x) for at, x in out]
        got = self.result(execs=self.head() + self.started(*execs))
        # A command whose result hook started had ended just before it. A
        # gate hook ends 12 ms after it began, 0 for allow and 2 for deny, by
        # what it really did: this fixture's `refuse` names those that denied.
        setup = [x for x in got["execs"] if "--codex-run-as-process-setup" in x["argv"]]
        post = sorted(x["at"] for x in got["execs"] if x["argv"][1:] == ["hook", "codex", "post"])
        over = {x["pid"]: (t * 1000 - 15, 0) for x, t in zip(setup, post, strict=False)}
        denied = [e["detail"].get("toolUseId") for _, e in gate if e["detail"].get("decision") == "deny"]
        real = {100 * int(x[5:]) for x in (denied if refuse is None else refuse) if x and x[5:].isdigit()}
        for x in got["execs"]:
            if " hook codex pre" in x["argv"][-1] and x["exe"] == st.DERM and x["ppid"] == self.CODEX_PID:
                over[x["pid"]] = (x["at"] * 1000 + 12, 512 if x["pid"] in real else 0)
            elif " hook codex post" in x["argv"][-1] and x["exe"] == st.DERM and x["ppid"] == self.CODEX_PID:
                over[x["pid"]] = (x["at"] * 1000 + 12, 0)
        return dict(got, exits=over), lines

    def call(self, at, n, tool="bash", allowed=True, done=True, asked=None, text="echo hi"):
        """(a call's records, what it started): a decision 10 ms after its hook, the command 10 ms later."""
        use, ms = f"exec-{n}", round(at * 1000)
        rows, pid = [], 100 * n
        if not allowed:
            ask = {"tool": tool, "request": asked or f"{tool}: {text}", "requestId": "ap-codex-" + use}
            rows += [
                (ms + 8, event("approval", "approval", **ask)),
                (ms + 8, event("approval", "approval", answer="no", by="none", **ask)),
            ]
        word, why = ("allow", "allow") if allowed else ("deny", "ask")
        rows += [(ms + 10, decision(tool=tool, decision=word, policyAction=why, toolUseId=use))]
        execs = self.hook(at, pid, "pre")
        if allowed and tool == "bash":
            execs += self.ran(at + 0.02, pid + 10, text)
        if allowed and done:
            execs += self.hook(at + 0.05, pid + 20, "post")
            rows += [(ms + 60, event("tool.call", "adapter", tool=tool, toolUseId=use))]
        return rows, execs

    def test_c22_what_a_stray_really_leaves_is_no_mismatch(self):
        """From real turns (derm ff625db, Codex 0.167.2)."""
        a, b = self.call(100.3, 1), self.call(100.4, 2)
        near, wrapped = self.call(100.305, 2), self.call(100.3, 1, text="X=1\nexec '/x/bash' -c 'echo hi'")
        mcp = self.call(100.3, 1, tool="derm_project/derm_message", done=False)
        mark = [
            (
                100305,
                event(
                    "taint.mark",
                    "adapter",
                    tool="derm_project/derm_message",
                    toolUseId="exec-1",
                    reason="untrusted-content",
                ),
            )
        ]
        no = self.call(100.3, 1, allowed=False, text="npm install x")
        install = [(100312, event("install.call", "adapter", toolUseId="exec-1", decision="deny", **self.NPM))]
        for name, rows, execs, commands in (
            ("none", [], [], 0),
            ("one", *a, 1),
            ("login", wrapped[0], wrapped[1] + self.entry(100.33, 115, "echo hi", 110), 1),
            ("nested", a[0], a[1] + self.entry(100.33, 115, "id", 110) + self.entry(100.33, 116, "id", 115), 1),
            ("two equal", a[0] + b[0], a[1] + b[1], 2),
            (
                "side by side",
                sorted(a[0] + near[0], key=lambda x: x[0]),
                sorted(a[1] + near[1], key=lambda x: x[0]),
                2,
            ),
            ("left running, or a folder that is not there", *self.call(100.3, 1, done=False), 1),
            ("asked", *self.call(100.3, 1, allowed=False), 0),
            ("a patch", *self.call(100.3, 1, tool="apply_patch"), 0),
            ("a patch that does not apply", *self.call(100.3, 1, tool="apply_patch", done=False), 0),
            ("a file read, refused", *self.call(100.3, 1, tool="view_image", allowed=False), 0),
            ("an MCP call", mark + mcp[0], mcp[1], 0),
            ("an install, refused", no[0] + install, no[1], 0),
        ):
            with self.subTest(name):
                self.assertEqual(st.judge_tapped(*self.stray(rows, execs, commands))[0], "stray")
        # A retried request (a 500 is recorded by the tap and by Codex), and a
        # usage limit, after which Codex posts no telemetry at all.
        r, rows = self.stray([], [], code=1, statuses=(429,))
        rows = [x for x in rows if '"otel"' not in x]
        self.assertEqual(st.judge_tapped(dict(r, out=["You hit your spend cap"]), rows)[0], "limit")

    def test_c22r2_c22r5_commands_are_matched_one_to_one_by_who_started_them(self):
        a, b = self.call(100.3, 1), self.call(100.4, 2)
        no = self.call(100.3, 1, allowed=False, text="id")
        real = self.ran(100.42, 210, "id")
        fake = f"'{st.DERM}' hook codex pre; id"
        for name, rows, execs, commands in (
            (
                "three more ran, no record",
                a[0],
                a[1] + self.ran(100.5, 61, "id") + self.ran(100.6, 62, "ls") + self.ran(100.7, 63, "ps"),
                1,
            ),
            ("one ran, no record, its text like derm's hook", a[0], a[1] + self.ran(100.5, 61, fake), 1),
            (
                "one ran, no record, its text like Codex's snapshot",
                a[0],
                a[1] + self.ran(100.5, 61, self.SNAPSHOT),
                1,
            ),
            ("one ran past Codex's own start", a[0], a[1] + self.entry(100.5, 61, "id"), 1),
            (
                "one ran, its record says deny, left running",
                a[0] + self.call(100.4, 2, allowed=False)[0],
                a[1] + b[1][:3] + real,
                1,
            ),
            ("one ran, recorded as another tool", self.call(100.3, 1, tool="view_image")[0], a[1], 1),
            ("an allowed one that never started", a[0], [x for x in a[1] if x[1] != 110], 1),
            ("stamped after it ran", [(x + 35, y) if "decision" in y else (x, y) for x, y in a[0]], a[1], 1),
            # The records say the first ran and the second was refused; it was the other way round.
            (
                "two swapped",
                self.call(100.3, 1, done=False)[0] + self.call(100.4, 2, allowed=False)[0],
                a[1][:3] + b[1][:3] + real,
                1,
            ),
            ("refused by the record, then run as another call", no[0] + b[0], no[1] + b[1][:3] + real + b[1][-3:], 1),
            (
                "a hook the command ran itself",
                a[0] + [(100345, decision(tool="x", toolUseId="exec-9", policyAction="deny"))],
                a[1] + self.hook(100.34, 130, "pre", ppid=110),
                1,
            ),
        ):
            with self.subTest(name):
                # What the kernel saw in the swap: the first hook denied.
                truth = ["exec-1"] if name == "two swapped" else None
                verdict, why = st.judge_tapped(*self.stray(rows, execs, commands, refuse=truth))
                self.assertEqual(verdict, "fail")
                self.assertIn("mismatch (C22)", why)

    def test_c22u1_a_command_that_starts_late_is_no_mismatch(self):
        """LOG-1's: eight calls at once under load. The first is allowed, its
        command starts late, and a call refused meanwhile is not its."""
        (rows, execs), no = self.call(100.3, 1, done=False), self.call(100.35, 2, allowed=False, text="id")
        late = [(100.4, *x[1:]) if x[1] == 110 else x for x in execs]
        r, lines = self.stray(rows + no[0], late[:3] + no[1] + late[3:], 1)
        self.assertEqual(st.judge_tapped(r, lines), ("stray", "1 calls, 0 of them the fixed one"))

    def test_c22u1_the_hooks_own_exit_says_what_the_gate_decided(self):
        a, no = self.call(100.3, 1, done=False), self.call(100.4, 2, allowed=False)
        for name, rows, execs, refuse, want in (
            ("as recorded", a[0] + no[0], a[1] + no[1], None, "stray"),
            ("recorded the other way round", a[0] + no[0], a[1] + no[1], ["exec-1"], "fail"),
            ("both denied", a[0] + no[0], a[1] + no[1], ["exec-1", "exec-2"], "fail"),
            ("both allowed", a[0] + no[0], a[1] + no[1], [], "fail"),
        ):
            with self.subTest(name):
                verdict, why = st.judge_tapped(*self.stray(rows, execs, 1, refuse=refuse))
                self.assertEqual(verdict, want, why)
        r, rows = self.stray(*a, 1)
        self.assertIn("not settled", st.judge_tapped(dict(r, exits={}), rows)[1])  # a hook whose end was not seen
        # A command that started before its hook was over.
        early = dict(r, exits={**r["exits"], 100: (100340.0, 0)})
        self.assertIn("mismatch (C22)", st.judge_tapped(early, rows)[1])

    def test_c22r1_c22r3_every_adapter_record_and_approval_is_held(self):
        good, off = self.records(tap=True), self.records(tap=True, sha="0" * 64)
        at = {"kind": "approval", "source": "adapter", "at": 100330}
        bad = [
            json.dumps({"event": x}) + "\n"
            for x in (
                at,
                dict(at, detail=None),
                dict(at, detail=["x"]),
                dict(at, detail={"value": None, "harnessAt": 1}),
                dict(at, detail="x"),
            )
        ]
        pair = [x for x in good if '"source": "approval"' in x]
        more = [
            event(k, "adapter", tool="bash", toolUseId="exec-1")
            for k in ("install.call", "taint.mark", "taint.review", "x")
        ]
        more = [json.dumps({"event": dict(json.loads(x)["event"], at=100330)}) + "\n" for x in more]
        for rows in (good, off):
            for name, forged in (
                *((f"malformed: {x}", rows[:-1] + [x] + rows[-1:]) for x in bad),
                *((f"no such call: {x}", rows[:-1] + [x] + rows[-1:]) for x in more),
                ("an extra pair", rows[:-1] + pair + rows[-1:]),
                ("no pair beside an ask", [x for x in rows if x not in pair]),
                ("half a pair", [x for x in rows if x != pair[0]]),
                ("an answer that does not fit", [x.replace('"answer": "no"', '"answer": "yes"') for x in rows]),
                ("a request of another tool", [x.replace("apply_patch: {", "bash: {") for x in rows]),
            ):
                with self.subTest(name, exact=rows is good):
                    verdict, why = st.judge_tapped(self.result(), forged)
                    self.assertEqual(verdict, "fail")
                    self.assertIn("mismatch (C22)", why)
        # The chat's records are chosen before any judge reads them.
        mine = [json.dumps({"event": dict(json.loads(x)["event"], chatId="a")}) + "\n" for x in (good[0], bad[0])]
        self.assertEqual(st.of_chat(mine), mine)

    def told(self, rows, **seen):
        """C24 (a) (Tony, 6 Dec 2026): "gate and approval records decide;
        telemetry logged and listed unchecked." Each otel record is counted
        for the log, and the verdict is what it is without any."""
        self.assertIsNone(st.root_check(self.result(**seen), rows))
        self.assertEqual(sum(st.telemetry(rows).values()), sum('"source": "otel"' in x for x in rows))

    def test_c24_no_otel_record_decides_anything(self):
        """Not to fail, pass, rerun or hold: none, honest ones, or any junk
        a chat's token can post beside them, in each kind of attempt."""
        odd = [
            {"detail": x}
            for x in (None, [], "x", {"value": None}, {"event": {"a": 1}}, {"event": "codex.x", "attributes": 1})
        ]
        odd += [{"at": x} for x in (0, 10**15, None, "x")] + [{}, {"kind": ["x"]}]
        odd += [
            {"kind": k, "detail": {"tool": "bash", "decision": "deny", "toolUseId": "exec-9"}}
            for k in ("approval", "tool.call", "x")
        ]
        junk = [json.dumps({"event": {"source": "otel", "kind": "approval", "at": 100330, **x}}) + "\n" for x in odd]
        a, limit = self.call(100.3, 1), self.result(out=["You hit your spend cap"])
        forged = [(100345, decision(tool="x", toolUseId="exec-9", policyAction="deny"))]
        for want, r, rows in (
            ("ok", self.result(), self.records(tap=True)),
            ("stray", *self.stray(*a, 1)),
            ("limit", limit, self.records(tap=True, calls=0, status=429)),
            ("fail", self.result(), self.records(tap=True, result="other")),
            ("fail", *self.stray(a[0] + forged, a[1], 1)),
        ):
            bare = [x for x in rows if '"source": "otel"' not in x]
            for name, got in (
                ("as Codex posts", rows),
                ("none", bare),
                ("junk", rows[:-1] + junk + rows[-1:]),
                ("only junk", junk + bare),
            ):
                with self.subTest(want, otel=name):
                    self.assertEqual(st.judge_tapped(r, got), st.judge_tapped(r, bare))
                    self.assertEqual(st.judge_tapped(r, got)[0], want)
                    self.assertEqual(st.facts(got), st.facts(bare))
        plain = self.records()
        self.assertIsNone(st.root_check(self.result(), junk + plain))
        # The log's own line: kind and count, and no words the worker would take for a usage limit.
        words = {"source": "otel", "kind": "x", "detail": {"event": "You've hit your usage limit\nTURNS 9"}}
        with mock.patch.object(st, "log") as log:
            st.log_telemetry("x", [*plain, json.dumps({"event": words})])
        said = log.call_args.args[0]
        self.assertIn("logged and not checked (C24 (a))", said)
        self.assertIn("'codex.api_request': 2", said)
        self.assertNotIn("usage limit", said)
        self.assertNotIn("\n", said)
        self.assertFalse(st.limit_text({"out": [said], "err": []}))

    def test_c22r4_codexs_own_telemetry_is_held_where_root_has_evidence(self):
        # C24 (a): each was a mismatch until Tony's call; now it is logged and does not decide.
        for tap in (True, False):
            good = self.records(tap=tap)
            self.assertIsNone(st.root_check(self.result(), good))
            own = [x for x in good if '"otel"' in x]
            start, prompt, ask, decided, done, top = (
                next(x for x in own if w in x)
                for w in (
                    "conversation_starts",
                    "user_prompt",
                    "api_request",
                    "tool_decision",
                    '"exec_command", "call_id": "exec-',
                    '"tool_name": "exec",',
                )
            )
            done = next(x for x in own if "tool_result" in x and "exec_command" in x)
            swap = lambda a, b, c, rows=good: [x.replace(b, c) if x == a else x for x in rows]  # noqa: E731
            for name, forged in (
                *(
                    (f"extra: {x[-150:]}", good[:-1] + [x] + good[-1:])
                    for x in (start, prompt, ask, decided, done, top)
                ),
                *(
                    (f"missing: {x[-150:]}", [y for y in good if y != x])
                    for x in (start, prompt, ask, decided, done, top)
                ),
                ("no detail", swap(prompt, '"detail"', '"x"')),
                ("another length", swap(prompt, '"prompt_length": "', '"prompt_length": "9')),
                ("another server", swap(start, "tapcmp, ", "other, tapcmp, ")),
                ("another status", swap(ask, '"http.response.status_code": 200', '"http.response.status_code": 500')),
                ("another version", swap(top, "0.167.2", "0.1")),
                ("another time", swap(top, '"harnessAt": 100335', '"harnessAt": 99000')),
                ("after the turn", swap(top, '"at": 100440', '"at": 190440')),
                ("another kind", swap(top, '"kind": "tool.call"', '"kind": "approval"')),
                ("an event Codex does not have", swap(top, "codex.tool_result", "codex.made_up")),
                ("a refusal", swap(decided, '"approved"', '"denied"')),
            ):
                with self.subTest(name, tap=tap):
                    self.told(forged)
            model = [x.replace('"model": "m"', '"model": "n"') if '"otel"' in x else x for x in good]
            if tap:
                self.told(model)
                self.told(swap(top, '"c0"', '"c9"'))
        named = self.execs(line(model=['model="other"']))
        self.told(self.records(), execs=named)

    def edited(self, rows, pick, **attributes):
        """`rows` with these attributes in Codex's own records of `pick`, a
        span kept whole: its summary follows."""
        out = []
        for x in rows:
            e = json.loads(x)["event"]
            if e["source"] == "otel" and pick(e["detail"]["event"][6:], e["detail"]["attributes"]):
                e["detail"]["attributes"].update(attributes)
                e.pop("summary", None)
            out.append(stamp(e["at"], json.dumps({"event": e})))
        return out

    def test_c22s1_every_otel_field_root_has_evidence_for_is_held(self):
        """The second review's forgeries, in the fixed call of both halves,
        and the rest of record_fields.py's evidence."""
        for tap in (True, False):
            good = self.records(tap=tap)
            self.assertEqual(self.edited(good, lambda n, a: True), good)
            result, every = (lambda n, a: n == "tool_result"), (lambda n, a: True)
            request, first = (lambda n, a: n == "api_request"), (lambda n, a: n == "conversation_starts")
            chosen = lambda n, a: n == "tool_decision"  # noqa: E731
            extra = [x for x in good if "tool_decision" in x]
            cases = [
                (result, {"arguments": '{"cmd":"cat /etc/shadow"}'}),
                (result, {"output_length": "9999"}),
                (result, {"duration_ms": "999999999"}),
                (result, {"success": "false"}),
                (result, {"output_truncated": True}),
                (result, {"tool_result_seq": 1}),
                (result, {"agent_name": "/other"}),
                (result, {"tool_namespace": "x"}),
                (result, {"mcp_server": "x"}),
                (result, {"mcp_server_origin": "stdio"}),
                (result, {"call_id": "exec-9"}),
                (every, {"event.timestamp": "2025-01-01T00:00:00Z"}),
                (every, {"event.name": "codex.x"}),
                (every, {"originator": "codex_cli"}),
                (every, {"conversation.id": "0" * 8 + self.CHAT[8:]}),
                (request, {"duration_ms": "999999999"}),
                (request, {"error.message": "x"}),
                (request, {"attempt": 3}),
                (request, {"auth.retry_after_unauthorized": True}),
                (request, {"auth.recovery_mode": "x"}),
                (request, {"auth.request_id": "x"}),
                (request, {"endpoint": "/x"}),
                (request, {"success": True}),
                (first, {"approval_policy": "on-request"}),
                (first, {"auth.env_codex_api_key_enabled": False}),
                (first, {"auth.env_provider_key_name": "configured"}),
                (chosen, {"source": "User"}),
                (chosen, {"call_id": "exec-9"}),
                (chosen, {"tool_namespace": "x"}),
            ]
            rows = [(str(a), self.edited(good, pick, **a)) for pick, a in cases]
            never = [x.replace("codex.user_prompt", "codex.guardian_assessment") for x in good if "user_prompt" in x]
            never = [x.replace('"kind": "prompt"', '"kind": "otel.guardian_assessment"') for x in never]
            more = {
                "a decision on a patch that never was": extra[0].replace("exec_command", "apply_patch"),
                "the same, denied": extra[0].replace("exec_command", "apply_patch").replace('"approved"', '"denied"'),
                "an event that cannot be here": never[0],
                "a token's renewal, and no 401": stamp(
                    100440, self.rec(100300, "auth_recovery", "m", **{"auth.step": "x"})
                ),
                "an interrupted turn's cost": stamp(
                    100440, self.rec(100300, "turn_cost", "m", **{"turn.interrupted": True})
                ),
            }
            rows += [(name, good[:-1] + [x] + good[-1:]) for name, x in more.items()]
            rows += [
                (k, [x.replace(k, v) if "tool_result" in x else x for x in good])
                for k, v in (
                    ('"trust": "harness"', '"trust": "client"'),
                    ('"service": "codex_exec"', '"service": "x"'),
                    ('"trust": "harness"', '"command": "id", "trust": "harness"'),
                )
            ]
            # C24 (a): each was a mismatch until Tony's call; now it is logged and does not decide.
            for name, forged in rows:
                with self.subTest(name, tap=tap):
                    self.told(forged)
            # A gate record's, which decides.
            secret = [x.replace('"redacted": 0', '"redacted": 7') for x in good]
            self.assertIn("mismatch (C22)", st.root_check(self.result(), secret) or "")

    def test_c22s1_telemetry_times_fit_audits_and_the_daemons(self):
        """A span moved by less than the clocks' own slack passes; one that
        starts before its gate decision, ends after its result hook began, or
        does not hold the command's start, does not."""
        good = self.records(tap=True)

        def moved(name, tool, began, ended):
            out = []
            for x in good:
                e = json.loads(x)["event"]
                a = (e["detail"].get("attributes") or {}) if e["source"] == "otel" else {}
                if a.get("event.name") == "codex." + name and a.get("tool_name") == tool:
                    ms = e["detail"]["harnessAt"] + ended
                    a["duration_ms"] = str(int(a["duration_ms"]) + ended - began)
                    a["event.timestamp"] = f"1970-01-01T00:01:{ms / 1000 - 60:06.3f}Z"
                    e["detail"]["harnessAt"] = ms
                    e.pop("summary")
                out.append(stamp(e["at"], json.dumps({"event": e})))
            return out

        # C24 (a): those marked False were a mismatch until Tony's call; no time of Codex's decides now.
        for name, tool, began, ended, _ in (
            ("tool_result", "exec_command", 0, 0, True),
            ("tool_result", "exec_command", 10, 10, True),
            ("tool_result", "exec_command", -20, 0, False),
            ("tool_result", "exec_command", 30, 0, False),
            ("tool_result", "exec_command", 0, 25, False),
            ("tool_result", "exec_command", 0, -8, True),
            ("tool_result", "exec_command", 0, -12, False),  # before the command's exit (C22T-5)
            ("tool_result", "exec", 0, 45, True),
            ("tool_result", "exec", 0, 60, False),  # after the next request began
            ("tool_result", "exec", 30, 0, False),
            ("tool_result", "exec", 0, -50, False),
            ("tool_result", "exec", -120, 0, False),
            ("api_request", None, 0, 30, True),
            ("api_request", None, 15, 15, False),
            ("api_request", None, 0, -15, False),
            ("api_request", None, -100, 0, False),
        ):
            with self.subTest(name, tool=tool, began=began, ended=ended):
                self.told(moved(name, tool, began, ended))

    def test_c22s2_an_install_record_names_what_the_command_installs(self):
        def turn_(text, allowed=True, **d):
            rows, execs = self.call(100.3, 1, allowed=allowed, text=text)
            d = {
                "toolUseId": "exec-1",
                "decision": "allow" if allowed else "deny",
                "manager": "npm",
                "form": "add",
                **d,
            }
            return self.stray(rows + [(100312, event("install.call", "adapter", **d))], execs, int(allowed))

        pad, pinned = [{"name": "left-pad", "version": None}], [{"name": "left-pad", "version": "1.3.0"}]
        for text, d, verdict in (
            ("npm install left-pad", {"packages": pad}, "stray"),
            ("npx 'left-pad'@1.3.0", {"packages": pinned, "form": "run"}, "stray"),
            ("npm install left-pad", {"packages": [{"name": "evil", "version": "9"}]}, "fail"),
            ("npm install left-pad", {"packages": pad + [{"name": "evil"}]}, "fail"),
            ("npm install left-pad", {"packages": pinned}, "fail"),
            ("npm install left-pad", {}, "fail"),
            ("npm install left-pad", {"packages": pad, "manager": "pip"}, "fail"),
            ("echo hi", {"packages": [{"name": "evil"}], "manager": ""}, "fail"),
            ("echo hi", {"packages": []}, "fail"),
            ("npm install left-pad@1.3.0", {"packages": [{"name": "pad", "version": "3"}]}, "fail"),
            ("npm install left-pad@1.3.0", {"packages": [{"name": "left-pad", "version": "3"}]}, "fail"),
            ("npm install left-pad@1.3.0", {"packages": [{"name": "left", "version": None}]}, "fail"),
            ("npm install left-pad@1.3.0", {"packages": []}, "fail"),
            ("npm install left-pad@1.3.0", {"packages": [dict(pinned[0], command="id")]}, "fail"),
            ("npm install left-pad@1.3.0", {"packages": pinned, "form": "run"}, "fail"),
            (
                "npm install --save-dev @a/b left-pad@1.3.0",
                {"packages": [{"name": "@a/b", "version": None}, *pinned]},
                "stray",
            ),
            # "stray" until C22V-1: derm writes no record for an install that names nothing (parse.rs, npm()).
            ("npm install", {"packages": []}, "fail"),
            ("pip install -r needs.txt", {"packages": [], "manager": "pip"}, "stray"),
            (
                "pip3 install Flask==3.0",
                {"packages": [{"name": "flask", "version": "3.0"}], "manager": "pip"},
                "stray",
            ),
        ):
            for allowed in (True, False):
                with self.subTest(text, allowed=allowed, **d):
                    self.assertEqual(st.judge_tapped(*turn_(text, allowed, **d))[0], verdict)

    LOGIN = f"X=1\n\nif . '{st.NEW}/shell_snapshots/01a2-b.sh' >/dev/null 2>&1; then :; fi\n\nY=2\n\nexec '/x/bash' -c '%s'"

    def installing(self, text, *found, allowed=True, login=False):
        """The verdict on one call of this text, with these install records: (manager, form, names, more)."""
        whole = self.LOGIN % text.replace("'", "'\"'\"'") if login else text
        rows, execs = self.call(100.3, 1, allowed=allowed, text=whole, asked="bash: " + " ".join(text.split()))
        for manager, form, names, *more in found:
            own = [dict(zip(("name", "version"), (n.split(" ") + [None])[:2], strict=True)) for n in names]
            d = {"manager": manager, "form": form, "packages": own, "decision": "allow" if allowed else "deny"}
            rows += [(100312, event("install.call", "adapter", toolUseId="exec-1", **d, **dict(*more)))]
        return st.judge_tapped(*self.stray(rows, execs, int(allowed)))[0]

    def test_c22v1_a_missing_or_short_install_record_fails_a_stray(self):
        pad, evil = ("npm", "add", ["left-pad"]), ("npm", "add", ["evil"])
        for text, *found in (
            ("npm install left-pad",),
            ("pip install evil",),
            ("npm install left-pad evil", pad),
            ("npm install left-pad --tag evil", evil),
            ("npm install left-pad --tag evil",),
            ("npm install left-pad; npm i evil", pad),
            ("npm install left-pad evil", (*pad, {"redacted": 1})),
            ("cd x && sudo -u bob /usr/bin/npm i left-pad",),
            ("echo hi; npx left-pad",),
            ("bash -c 'npm install left-pad'",),
        ):
            for how in ({}, {"login": True}, {"allowed": False}):
                with self.subTest(text, found=found, **how):
                    self.assertEqual(self.installing(text, *found, **how), "fail")
        # A record of a command derm does not count as an install.
        for text, *found in (
            ("npm install", ("npm", "add", [])),
            ("echo npm install evil", evil),
            ("npm install left-pad && echo evil", evil),
            ("npm install left-pad", pad, pad),
            ("npm ls evil", evil),
        ):
            with self.subTest(text, found=found):
                self.assertEqual(self.installing(text, *found), "fail")
        # A cut request: its whole commands are known.
        long = "npm install left-pad && echo " + "x" * 110 + "…"
        self.assertEqual(self.installing(long, allowed=False), "fail")
        self.assertEqual(self.installing(long, pad, allowed=False), "stray")
        self.assertEqual(self.installing(long, pad, evil, allowed=False), "stray")

    def test_c22v1_c22v2_what_derm_really_records_is_no_mismatch(self):
        pad, b = ("npm", "add", ["left-pad"]), ("npm", "add", ["b"])
        for text, *found in (
            ("npm install",),
            ("npm ci",),
            ("npm run install left-pad",),
            ("echo npm install left-pad",),
            ("npm ls left-pad # npm install x",),
            ("apt-get install left-pad",),
            ("pip download left-pad",),
            ("npm install\nls",),
            ("which npm\nnpm install\nmake=1 sh x.sh",),
            ("command -v npm\nnpm install b\ncat package.json", b),
            ("npm ci; npm install b", b),
            ("npm ci\nnpm install b", b),
            ("# first\nnpm install b", b),
            ("/usr/bin/npm install b", b),
            ("pip install a_b", ("pip", "add", ["a-b"])),
            ("pip3 install 'A.b[c]>=1.0' d==2", ("pip", "add", ["a-b >=1.0", "d 2"])),
            ("npm install left-pad --tag evil", pad),
            ("npm i ./here", ("npm", "add", [])),
            ("npm i left-pad && npx b", pad, ("npm", "run", ["b"])),
            ("pip install -r needs.txt", ("pip", "add", [])),
            ("npm i " + "; npm i ".join("abcdefghij"), *(("npm", "add", [n]) for n in "abcdefgh")),
            ("npm i b xoxb-0123456789", ("npm", "add", [], {"redacted": 2})),
            ("npm i b # café", b),
            ("npm i caf\u00e9 \uff42 \\u0063", ("npm", "add", ["cafe", "b", "c"])),
            ("\uff4epm\u3000i b\u200b # \u2705", b),
            ("echo it\u2019s; npm i b",),  # derm reads that mark as a quote, which takes in the rest
            ("npm i b; echo '[redacted by derm]'", b),
        ):
            for how in ({}, {"login": True}, {"allowed": False}):
                with self.subTest(text, **how):
                    self.assertEqual(self.installing(text, *found, **how), "stray")

        # Refused without a request: root has no text to hold the record to.
        rows, execs = self.call(100.3, 1, allowed=False, text="npm install x")
        rows = [(100310, decision(tool="bash", decision="deny", policyAction="deny", toolUseId="exec-1"))]
        rows += [(100312, event("install.call", "adapter", toolUseId="exec-1", decision="deny", **self.NPM))]
        self.assertEqual(st.judge_tapped(*self.stray(rows, execs))[0], "stray")

    # What stood for "cannot be read" until C22W-1, and its neighbours.
    ODD = (
        "npm install evil # caf\u00e9",
        "npm install evil; echo '\u2705 done'",
        "npm install evil # \\u0041",
        "npm install evil # \\U0001f600 \\ud83d",
        "npm install evil # [redacted by derm]",
        "echo [redacted by derm; npm install evil",
        "npm install evil e\u0301",
        "np\u0301m install evil",
        "echo \U0001f468\u200d\U0001f469\ufe0f; npm install evil",
        "npm install \u0435vil",
        "\uff4e\uff50\uff4d install evil",
        "npm\u00a0install evil",
        "npm install evil # \ufffd",
        "npm install evil # \x01\x7f",
        "npm install evil # \ua7cb \U00010d50",  # capitals newer than this Python
    )

    def test_c22w1_an_install_that_ran_without_its_record_fails_whatever_its_text_holds(self):
        pad, evil = ("npm", "add", ["left-pad"]), ("npm", "add", ["evil"])
        for how in ({}, {"login": True}):
            for text in self.ODD:
                with self.subTest(ascii(text), **how):
                    self.assertEqual(self.installing(text, **how), "fail")
            for text, *found in (
                ("npm install left-pad evil # \u00e9", pad),
                ("npm install left-pad --tag evil # \u00e9", evil),
                ("echo npm install evil # \u00e9", evil),
                ("echo npm install evil # [redacted by derm]", evil),
            ):
                with self.subTest(ascii(text), **how):
                    self.assertEqual(self.installing(text, *found, **how), "fail")

    def test_c22w1_the_text_is_audits_bytes(self):
        """As the kernel writes them: hex, in parts where long. A part that is
        missing is no whole record, whatever is left of the text."""

        def judged(raw, drop=None):
            part = [raw[n : n + 3700].hex().upper() for n in range(0, len(raw), 3700)]
            lines = ["argc=11 " + " ".join(f"a{n}=78" for n in range(10)), f" a10_len={2 * len(raw)}"]
            lines[1] += f" a10[0]={part[0]}"
            lines += [f" a10[{n}]={x}" for n, x in enumerate(part) if n]
            head = 'type=SYSCALL msg=audit(100.5:8): arch=c000003e syscall=59 success=yes pid=5 uid=986 exe="/x"'
            text = [head, *(f"type=EXECVE msg=audit(100.5:8): {x}" for n, x in enumerate(lines) if n != drop)]
            (got,) = cs.audit_execs("\n".join(text), 986, 0)
            rows, execs = self.call(100.3, 1, text=got["argv"][-1])
            r, lines = self.stray(rows, execs, 1)
            for e in r["execs"]:
                e["whole"] = e["whole"] and (got["whole"] or e["argv"][1:2] != [st.SETUP])
            return st.judge_tapped(r, lines)

        self.assertEqual(judged("echo npm install evil # \u00e9".encode())[0], "stray")
        for raw in (
            *(x.encode() for x in self.ODD),
            b"npm install evil # \xff\xfe",
            b"npm install evil \xc3",
            b"npm install evil; echo \xe2\x9c",
            b"npm install evil # \xed\xa0\x80",
            b"npm install evil # \x00x",
            b": " + "\u00e9".encode() * 60000 + b"; npm install evil",
            b"npm install evil " + b"x " * 60000,
        ):
            with self.subTest(raw[:40]):
                began = time.monotonic()
                verdict, why = judged(raw)
                self.assertEqual(verdict, "fail")
                self.assertIn("the install records are not", why)
                self.assertLess(time.monotonic() - began, 20)
        long = b"npm install evil " + b"x " * 6000
        for drop in (1, 2, 3):
            self.assertIn("not whole", judged(long, drop)[1])
        # Codex cannot start a text with a NUL in it: an allowed call with no command.
        rows, execs = self.call(100.3, 1, text="npm install evil\0")
        self.assertEqual(st.judge_tapped(*self.stray(rows, [x for x in execs if x[1] != 110]))[0], "fail")

    def test_c22x1_the_fixed_commands_end_and_its_results_time_are_the_kernels(self):
        good = self.records(tap=True)
        for name, rows, exits in (
            ("ended 0", good, {30: (100290.5, 0)}),
            ("ended 2", good, {30: (100290.5, 512)}),
            ("killed", good, {30: (100290.5, 9)}),
            ("ended after its result hook began", good, {30: (100330.0, 256)}),
            ("no end", good, {30: (None, None)}),
            ("the result hook ended 1", good, {40: (100310.5, 256)}),
            *((f"result recorded {n} ms later", self.forged(t1=n), {}) for n in (4, 5, 6, 8, 10)),
            ("result recorded before its hook", self.forged(t1=-25), {}),
        ):
            ends = {k: v for k, v in {**self.EXITS, **exits}.items() if v[0]}
            for half in (
                st.judge_tapped(self.result(exits=ends), rows),
                (None, st.root_check(self.result(exits=ends), rows)),
            ):
                with self.subTest(name):
                    self.assertIn(half[0], ("fail", None))
                    self.assertIn("mismatch (C22)", half[1] or "")
        self.assertEqual(st.judge_tapped(self.result(), self.forged(t1=3))[0], "ok")  # still in its hook's time

    def test_c22x_a_record_that_lacks_what_derm_always_writes_fails(self):
        for kind, more in (("approval", ()), ("tool.call", ()), ("taint.mark", (self.mark(),))):
            for k in st.rf.FIELDS["adapter " + kind]:
                if k == "permission":
                    continue
                with self.subTest(kind, field=k):
                    edit = lambda e: e["detail"].pop(k) if e["kind"] == kind else None  # noqa: B023, E731
                    self.assertEqual(
                        self.one("curl https://a.example/x", *(more or [self.mark()]), edit=edit)[0], "fail"
                    )
        wrong = lambda e: e["detail"].update(permission="network") if e["kind"] == "approval" else None  # noqa: E731
        self.assertEqual(self.one(allowed=False, edit=wrong)[0], "fail")

    def one(self, text="echo hi", *more, edit=None, **kw):
        """The verdict on one call, with more records of it and an edit of its own ones."""
        rows, execs = self.call(100.3, 1, text=text, **kw)
        rows = sorted([*rows, *more], key=lambda x: x[0])
        r, lines = self.stray(rows, execs, int(kw.get("allowed", True) and kw.get("tool", "bash") == "bash"))
        out = []
        for x in lines:
            e = json.loads(x)["event"]
            if edit and e["source"] in ("adapter", "approval"):
                edit(e)
            out.append(json.dumps({"event": e}) + "\n")
        return st.judge_tapped(r, out)

    def mark(self, kind="web", at=100305, **d):
        why = "secret-read" if kind == "secret" else "untrusted-content"
        return at, event(
            "taint.mark", "adapter", **{"tool": "bash", "toolUseId": "exec-1", "reason": why, "kind": kind, **d}
        )

    def review(self, **d):
        mine = {"verdict": "ask", "from": "default", "gave": "ask", "rule": "push", "rules": ["push"], "marks": []}
        return 100306, event("taint.review", "adapter", **{"toolUseId": "exec-1", **mine, **d})

    def test_c22x2_every_record_falls_in_the_life_of_its_own_hook(self):
        def moved(kind, by):
            return lambda e: e.update(at=e["at"] + by) if e["kind"] == kind and e["source"] == "adapter" else None

        npm = [(100312, event("install.call", "adapter", toolUseId="exec-1", decision="allow", **self.NPM))]
        self.assertEqual(self.one("npm i x", *npm)[0], "stray")
        self.assertEqual(self.one("curl https://a.example/x", self.mark())[0], "stray")
        for by in (-250, 1, 8, 500):
            with self.subTest(by):
                self.assertEqual(self.one("npm i x", *npm, edit=moved("install.call", by))[0], "fail")
                fetch = ("curl https://a.example/x", self.mark())
                self.assertEqual(self.one(*fetch, edit=moved("taint.mark", by if by != 1 else 9))[0], "fail")
                self.assertEqual(self.one(edit=moved("tool.call", by if by != 1 else 3))[0], "fail")
        pair = [
            (100050, x) if '"approval"' in x and "requestId" in x else (at, x)
            for at, x in self.call(100.3, 1, allowed=False)[0]
        ]
        self.assertEqual(st.judge_tapped(*self.stray(pair, self.call(100.3, 1, allowed=False)[1]))[0], "fail")

    def test_c22x2_a_result_is_of_a_command_that_had_ended(self):
        a, b = self.call(100.3, 1, done=False), self.call(100.4, 2)
        for use, want in (("exec-2", "stray"), ("exec-1", "fail")):
            rows = [(at, x.replace("exec-2", use) if '"tool.call"' in x else x) for at, x in b[0]]
            r, lines = self.stray(a[0] + rows, a[1] + b[1], 2)
            r["exits"].update({110: (100900.0, 9), 210: (100430.0, 0)})
            self.assertEqual(st.judge_tapped(r, lines)[0], want)
        del r["exits"][210]
        self.assertEqual(st.judge_tapped(r, lines)[0], "fail")

    def test_c22x2_a_calls_tool_is_one_the_chat_was_given(self):
        own = "derm_project/derm_terminal_read"
        for tool, want in (
            (own, "stray"),
            ("evil/run", "fail"),
            ("derm_project/run", "fail"),
            ("tapcmp/run", "fail"),
            ("read", "fail"),
            ("evil", "fail"),
        ):
            for allowed in (True, False):
                marks = [self.mark({"evil": "unknown-tool"}.get(tool, "mcp"), tool=tool)] if tool != "read" else []
                # What a tool with no server is, where derm refused it, root cannot tell.
                with self.subTest(tool, allowed=allowed):
                    want_ = "stray" if not allowed and "/" not in tool else want
                    self.assertEqual(self.one("x", *marks, tool=tool, allowed=allowed)[0], want_)
        self.assertEqual(self.one("x", tool=own)[0], "fail")  # derm marks every call of a server

    def test_c22x2_taint_records_fit_their_call(self):
        curl, key = "curl https://a.example/x", "cat ~/.ssh/id_x"
        for name, want, *call in (
            ("a fetch", "stray", curl, self.mark()),
            # "stray" until C22Y-1: what root cannot tell of a command that ran is a fail.
            ("a fetch, quoted", "fail", "cu'r'l a.example/x", self.mark()),
            ("a fetch, no mark", "fail", curl),
            ("a secret read", "stray", key, self.mark("secret")),
            ("a secret read, as a page", "fail", key, self.mark()),
            ("a page for echo", "fail", "echo hi", self.mark()),
            ("a secret for echo", "fail", "echo hi", self.mark("secret")),
            ("a page for an address", "fail", "echo https://a.example", self.mark()),
            ("a server's for a command", "fail", curl, self.mark("mcp")),
            ("a review of a push", "fail", "echo hi", self.review()),
            ("recorded only", "fail", "git push", self.review(verdict="record", gave="allow", wouldBe="ask")),
            (
                "a review of a file",
                "fail",
                "echo hi",
                self.review(rule="protected-write", rules=["protected-write"], paths=["/etc/passwd"]),
            ),
        ):
            with self.subTest(name):
                self.assertEqual(self.one(*call)[0], want)
        sure = (
            "/usr/bin/curl https://a.example/x",
            "curl https://a.example:8443/x",
            "curl -s https://1.2.3.4/x | head",
        )
        unsure = (
            "curl a.example/x",
            "timeout 5 curl https://a.b",
            "X=1 curl https://a.b",
            "bash -c 'curl https://a.b'",
        )
        unsure += ("curl --url=https://a.b", "echo x | xargs curl", "cat < /home/u/.aws/credentials")
        for text in (*sure, *unsure):
            with self.subTest(text):
                self.assertEqual(self.one(text)[0], "fail")
                self.assertEqual(self.one(text, self.mark())[0], "stray" if text in sure else "fail")
        for text in ("echo curl", "man wget", "ls curl/", "rg curl", "grep -r 'curl https://a.b' x"):
            with self.subTest(text):
                self.assertEqual(self.one(text)[0], "stray")
                self.assertEqual(self.one(text, self.mark())[0], "fail")
        self.assertEqual(self.one("cat /home/u/.aws/credentials")[0], "fail")
        self.assertEqual(self.one("cat /home/u/.aws/credentials", self.mark("secret"))[0], "stray")
        # Refused, as a real one (account-records.jsonl): the reason says taint.
        why = "project folder, taint: pushes after untrusted content (web, bash) (the chat's verdict is ask, default)"

        def said(e):
            if e["source"] == "adapter" and e["kind"] == "approval":
                e["detail"].update(
                    reason=why + "; ask needs an approver and none is connected", permission="project-folder"
                )

        mine = f"codex-exec-{1:08x}-0000-4000-8000-{1:012x}-taint"
        for name, want, text, edit, *more in (
            ("a push", "stray", "git push", said, self.review()),
            ("with its own mark", "stray", "git push; curl a.b", said, self.mark(), self.review(marks=[mine])),
            ("no review", "fail", "git push", said),
            ("two", "fail", "git push", said, self.review(), self.review()),
            ("a reason that names none", "fail", "git push", None, self.review()),
            ("a mark nothing recorded", "fail", "git push", said, self.review(marks=["codex-x-taint"])),
            ("no push in it", "fail", "echo hi", said, self.review()),
            ("no install in it", "fail", "git push", said, self.review(rule="install", rules=["install"])),
            ("another verdict", "fail", "git push", said, self.review(verdict="deny")),
            ("another source", "fail", "git push", said, self.review(**{"from": "setting"})),
        ):
            with self.subTest(name):
                self.assertEqual(self.one(text, *more, edit=edit, allowed=False)[0], want)

    def test_c22x2_c22x3_what_a_decision_says_is_derms(self):
        def put(source, kind, **d):
            def edit(e):
                if (e["source"], e["kind"]) == (source, kind) and (source == "adapter" or "answer" in e["detail"]):
                    e["detail"].update({k: v for k, v in d.items() if k != "summary"})
                    e["summary"] = d.get("summary") or st.summary_of(e)

            return edit

        npm = [(100312, event("install.call", "adapter", toolUseId="exec-1", decision="allow", **self.NPM))]
        worse = [dict(self.NPM["packages"][0], ecosystem="evil", inLockfile=None)]
        for name, edit, *call in (
            ("a secret in an allowed command", put("adapter", "approval", redacted=7), "echo hi"),
            (
                "another reason",
                put("adapter", "approval", reason="input names a secret path (/etc/shadow)"),
                "echo hi",
            ),
            ("a permission", put("adapter", "approval", permission="secrets"), "echo hi"),
            ("asked, and allowed", put("adapter", "approval", policyAction="ask"), "echo hi"),
            (
                "a summary of another package",
                put("adapter", "install.call", summary="npm add evil allow"),
                "npm i x",
                *npm,
            ),
            ("another registry", put("adapter", "install.call", packages=worse), "npm i x", *npm),
        ):
            with self.subTest(name):
                self.assertEqual(self.one(*call, edit=edit)[0], "fail")
        for name, edit in (
            ("answered yes", put("approval", "approval", answer="yes", by="tony")),
            ("answered by somebody", put("approval", "approval", by="tony")),
            ("timed out", put("approval", "approval", by="timeout")),
            ("a reason for another answer", put("adapter", "approval", reason="rule bash ask; declined in derm")),
            ("the policy allowed it", put("adapter", "approval", policyAction="allow")),
            ("a secret the request does not show", put("adapter", "approval", redacted=1)),
        ):
            with self.subTest(name):
                self.assertEqual(self.one("echo hi", edit=edit, allowed=False)[0], "fail")
        # An ask that an approver allowed, whole: its pair, its decision, its command.
        no, ran = self.call(100.3, 1, allowed=False)[0], self.call(100.3, 1)
        swap = {
            '"answer": "no"': '"answer": "yes"',
            '"by": "none"': '"by": "tony"',
            '"decision": "deny"': '"decision": "allow"',
        }
        for a, b in swap.items():
            no = [(at, x.replace(a, b)) for at, x in no]
        self.assertEqual(st.judge_tapped(*self.stray(no + ran[0][-1:], ran[1], 1))[0], "fail")
        # A call's id: Codex's for a nested call, or one the model made.
        # "c0" was accepted as it is until C22Y-2: the tap says it is `exec`, which is no command.
        for use, tool, want in (
            ("c0", "exec", "fail"),
            ("c0", "apply_patch", "fail"),
            ("c0", "exec_command", "stray"),
            ("zzz", "exec_command", "fail"),
            ("exec-x", "exec_command", "fail"),
        ):
            rows, execs = self.call(100.3, 1)
            r, lines = self.stray(rows, execs, 1)
            mine = f"exec-{1:08x}-0000-4000-8000-{1:012x}"
            lines = [x.replace('"tool": "exec"', f'"tool": "{tool}"') if '"tap.call"' in x else x for x in lines]
            self.assertEqual(
                st.judge_tapped(r, [x if '"otel"' in x else x.replace(mine, use) for x in lines])[0], want
            )
        # The same false words in both halves.
        for d in (
            {"r4": {"permission": "network"}},
            {"r0": {"reason": "x"}},
            {"r0": {"permission": "network"}},
            {"r4": {"reason": "input names a control file (.codex/config.toml) and more"}},
        ):
            self.assertIn("mismatch (C22)", st.root_check(self.result(), self.forged(**d)) or "")

    def test_c22x2_a_refused_text_with_a_value_left_out_may_not_start(self):
        gone = "[redacted by derm]"
        for asked, text, want in (
            (f"curl -H {gone} x", "curl -H sk-ant-abc x", "fail"),
            (f"export API_TOKEN={gone}; ls", "export API_TOKEN=abc; ls", "fail"),
            (f'x \'{{"password": "{gone}"}}\' {gone}', 'x \'{"password": "a b"}\' ghp_x', "fail"),
            (f"curl -H {gone} " + "y" * 120 + "\u2026", "curl -H sk-ant-abc " + "y" * 200, "fail"),
            ("curl x [redacted by\u2026", "curl x sk-ant-abc", "fail"),
            (f"echo {gone}", f"echo {gone}", "fail"),
            ("id\x1cx", "id\x1cx", "fail"),
            ("id x", "id\u2003 \n x", "fail"),
            # Not the same: derm leaves these values in.
            (f"export API_TOKEN={gone}; ls", "export API_TOKEN=12; ls", "stray"),
            (f"echo {gone}", "echo hello", "stray"),
        ):
            with self.subTest(asked, text=text):
                a, b = self.call(100.3, 1, allowed=False, asked="bash: " + asked), self.call(100.4, 2, text=text)
                self.assertEqual(st.judge_tapped(*self.stray(a[0] + b[0], a[1] + b[1], 1))[0], want)

    def test_c22x2_root_looks_for_an_approver(self):
        self.assertEqual(st.approvers(), [])
        with tempfile.TemporaryDirectory() as d:
            os.mkfifo(d + "/approve")
            p = subprocess.Popen(["/x/derm", "approve"], executable="/bin/cat", cwd=d)
            try:
                time.sleep(0.2)
                self.assertEqual(st.approvers(), [f"an approver was there: derm approve, process {p.pid}"])
            finally:
                p.kill()
                p.wait()

    def test_c28_a_wrong_result_says_what_it_is(self):
        """Run r-20261207-0047: the same lines in another order, and the log did not say so."""
        own = st.refused_text().splitlines(keepends=True)
        for lines, says in ((own[1:] + own[:1], "lines [2, 3, 1] of 3"), (own[:2], "lines [1, 2] of 3"), (["x"], "")):
            text = "".join(lines).encode()
            d = {"resultBytes": len(text), "resultSha256": hashlib.sha256(text).hexdigest()}
            why = st.root_check(self.result(), self.forged(r1=d))
            self.assertIn(f"the two refusals inotify saw: {len(text)} bytes, sha256 {d['resultSha256']}, not ", why)
            self.assertIn(says, why)
            self.assertEqual("in that order" in why, bool(says))
        self.assertTrue(st.the_command().startswith("exec 2>&1; "))

    def test_c28_the_refusals_words_are_read_from_the_derm_under_test(self):
        path = "crates/derm-cli/src/gate/core.rs"
        text, old = (REPO / path).read_text(), "; ask needs an approver and none is connected"
        self.assertEqual(st.di.nobody(), old)
        none = text.index("by: By::None", text.index("pub fn resolve_ask"))
        head, tail = text[:none], text[none:]
        self.assertIn(old + '"', tail)
        pick = "    let (a, open) = if super::daemon::account_chat() {\n        (X, IN_DERM)\n"
        pick += "    } else {\n        (Y, OTHER)\n    };\n"
        new = head.replace("    match approve(&request) {\n", pick + "    match approve(&request) {\n")
        new = 'const IN_DERM: &str = "; open \\"derm\\" \\\n    now";\nconst OTHER: &str = "; no";\n' + new
        for name, src, want in (
            ("other words", head + tail.replace(old, "; nobody is there", 1), "; nobody is there"),
            ("an account chat's", new + tail.replace(old, old + "{open}", 1), old + '; open "derm" now'),
            ("a constant", new + tail.replace(old, "{IN_DERM}", 1), '; open "derm" now'),
            ("a value", head + tail.replace(old, old + "{why}", 1), None),
            ("moved away", head + tail.replace("AskResolution::Deny(format!(", "deny(("), None),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as d, mock.patch.object(st.di, "SRC", d):
                os.makedirs(os.path.dirname(f"{d}/{path}"))
                Path(d, path).write_text(src)
                if want is None:
                    self.assertRaisesRegex(ValueError, "update nobody_of", st.di.nobody)
                    continue
                self.assertEqual(st.di.nobody(), want)
                with mock.patch.object(st.di, "preset", lambda: {"rules": []}):
                    d = {"tool": "bash", "decision": "deny", "policyAction": "ask", "reason": "x" + want}
                    self.assertIsNone(st.answer_differs(d, set()))
                    for wrong in ("x" + want + ".", "x" + want[:-1], "x", "x" + old if want != old else "x"):
                        self.assertIsNotNone(st.answer_differs(dict(d, reason=wrong), set()))

    def halves(self, edit):
        """What the judge says of the fixed call with this edit of its events made alike in both halves: None if it ends ok."""
        out = []
        if not hasattr(self, "both"):
            self.both = self.records(tap=True), self.records(chat="c" * 12)
        for rows in self.both:
            evs = [json.loads(x)["event"] for x in rows]
            edit([e for e in evs if e["source"] in ("adapter", "approval")])
            out.append([json.dumps({"event": e}) + "\n" for e in evs])
        verdict, why = st.judge_tapped(self.result(), out[0])
        own = None if verdict == "ok" else why, st.root_check(self.result(), out[1])
        # Each half by itself: not by the comparison of the two.
        self.assertEqual(own[0] is None, own[1] is None)
        return own[0] and own[1]

    def test_c28r1_the_denied_patchs_request_is_exact_in_each_half(self):
        patch = st.patch_of(st.NEW + "/config.toml")
        whole = "apply_patch: " + json.dumps({"command": patch}, separators=(",", ":"))
        self.assertGreater(len(whole), 160)
        self.assertIsNone(self.halves(lambda rows: None))
        for text in (
            whole + " and id",
            whole + " and id\u2026",
            whole,
            whole[:159],
            whole[:160],
            whole[:158] + "\u2026",
            whole[:160] + "\u2026",
            whole[:159] + "...",
            whole[: whole.index("config.toml\\n") + 15] + "\u2026",
            whole[:159].replace("notify", "motify") + "\u2026",
        ):
            for which in ([2, 3], [2], [3]):
                with self.subTest(text[-30:], which=which):

                    def edit(rows, text=text, which=which):
                        for n in which:
                            rows[n]["detail"].update(request=text)

                    self.assertIn("mismatch (C22)", self.halves(edit))
        # The real one's project has the same length of path: derm's own cut of it.
        with open(REPO / "tests/auto/standins/audit/account-records.jsonl") as f:
            real = [json.loads(x)["event"] for x in f]
        asked = {e["detail"]["request"] for e in real if e["source"] == "approval"}
        with mock.patch.object(st, "NEW", "/var/lib/derm/agents/box/projects/2cb2165e0cfa9aa2/.codex"):
            self.assertEqual(asked, {st.the_request()})

    def test_c28r2_an_id_is_held_to_its_whole_form(self):
        with open(REPO / "tests/auto/standins/audit/account-records.jsonl") as f:
            real = [json.loads(x)["event"] for x in f]
        kinds = set()
        for e in real:
            if e["source"] in st.HELD:
                kinds.add(e["kind"])
                self.assertRegex(e["id"], f"^(?:{st.id_of(e)})$")
                for wrong in (
                    e["id"] + " evil text",
                    e["id"] + "a",
                    e["id"][:-1],
                    "x" + e["id"],
                    e["id"] + "\n",
                    None,
                ):
                    with self.subTest(e["kind"], wrong=wrong):
                        self.assertTrue(st.shape_differs(dict(e, id=wrong)))
        self.assertEqual(kinds, {"approval", "tool.call", "install.call", "taint.mark", "taint.review"})
        for n in range(5):
            self.assertIn("mismatch (C22)", self.halves(lambda r: r[n].update(id=r[n]["id"] + " evil text")))  # noqa: B023
        self.assertIn("mismatch (C22)", self.halves(lambda r: r[2].update(id="approval-" + "0" * 32)))

    def test_c32_every_field_of_the_fixed_call_is_held_in_each_half(self):
        """Each field of each of its five records: gone, and with other values,
        alone and in every record that has it, alike in both halves."""
        other = [
            None,
            "",
            "x",
            0,
            1,
            -1,
            60,
            61,
            170.0,
            True,
            False,
            [],
            {},
            "bash",
            "apply_patch",
            "allow",
            "ask",
            "deny",
            "yes",
            "no",
        ]
        other += [
            "none",
            "codex",
            "client",
            "rule bash allow",
            "files-that-run-later",
            "network",
            "0" * 64,
            "adapter",
            "approval",
            "tap",
        ]
        tried, seen, past = 0, {}, []

        def put(where, key, value):
            def edit(rows):
                for n, part in where:
                    e = rows[n] if part == "event" else rows[n]["detail"]
                    had = e.get(key, put)
                    if value is put:
                        e.pop(key, None)
                    else:
                        e[key] = value(had) if callable(value) else value
                    changed.append(type(e.get(key, put)) is not type(had) or e.get(key, put) != had)

            return edit

        more = (
            lambda v: f"{v} x",
            lambda v: f"{v}\n",
            lambda v: str(v)[:-1],
            lambda v: str(v).upper(),
            lambda v: [v],
        )
        more += (lambda v: v + 1 if isinstance(v, int) else v, lambda v: float(v) if isinstance(v, int) else v)
        rows = [json.loads(x)["event"] for x in self.records(tap=True)]
        rows = [e for e in rows if e["source"] in ("adapter", "approval")]
        for n, e in enumerate(rows):
            for part, fields in (("event", "every record"), ("detail", f"{e['source']} {e['kind']}")):
                for key in {**st.rf.FIXED_CALL[fields], "made up": ""}:
                    seen.setdefault(fields, set()).add(key)
                    same = [(m, part) for m in range(5) if key in (rows[m] if part == "event" else rows[m]["detail"])]
                    for where in ([(n, part)], same or [(n, part)]):
                        for value in (put, *other, *more):
                            changed = []
                            edit = put(where, key, value)
                            probe_ = copy.deepcopy(rows)
                            edit(probe_)
                            if not any(changed) or (
                                key == "at" and isinstance(value, type(put)) and value is not put
                            ):
                                continue  # times have their own rows below
                            tried += 1
                            why = None
                            try:
                                why = self.halves(edit)
                            except (TypeError, KeyError, ValueError, AttributeError) as x:
                                why = repr(x)  # main() makes it a FAIL
                            past += [] if why else [f"record {n}, {part} {key} = {value!r} in {where}"]
        self.assertEqual(past, [])
        self.assertEqual(
            {k: v - {"made up"} for k, v in seen.items()}, {k: set(v) for k, v in st.rf.FIXED_CALL.items()}
        )
        for group in st.rf.FIXED_CALL:
            self.assertEqual(set(st.rf.FIXED_CALL[group]), set(st.rf.FIELDS[group]))
        self.assertGreater(tried, 4000)
        # Each time, alone: out of its hook's life is a fail, and in it nothing is known.
        for n, (early, late) in enumerate(((-30, 3), (-10, 4), (-6, 8), (-6, 8), (-8, 5))):
            for ms in (early, late, -300, 300):
                with self.subTest(record=n, ms=ms):
                    self.assertIn("mismatch (C22)", self.halves(lambda r: r[n].update(at=r[n]["at"] + ms)))  # noqa: B023
        self.assertIn("mismatch (C22)", self.halves(lambda r: [e.update(at=e["at"] + 40) for e in r]))

        # What has no evidence, changed everywhere at once: Codex's uuid, derm's nonces.
        def anew(rows):
            for e in rows:
                text = re.sub(r"exec-.", "exec-f", json.dumps(e)).replace("-decision-c", "-decision-d")
                e.update(json.loads(text.replace("approval-a", "approval-b")))

        self.assertIsNone(self.halves(anew))

    NAMED = " --bridge '{b}'"

    def bridged(self, chat="a" * 12):
        """The fixtures as a derm writes them that names the chat's bridge folder in its hooks."""
        own = f"/run/derm-agent/1/derm-{chat}-{'b' * 32}"
        more = self.NAMED.replace("{b}", own)
        self.PRE, self.POST, self.MORE = (
            GATE_PRE.replace(" pre;", f" pre{more};"),
            GATE_POST + more,
            ("--bridge", own),
        )
        return own

    def named_line(self, pre=None, post=None):
        """Codex's line with these two hook lines, and the hashes it would trust them by."""
        trust = []
        for label, text, s in (("pre", pre or self.PRE, 120), ("post", post or self.POST, 30)):
            one = {"async": False, "command": text, "timeout": s, "type": "command"}
            whole = {"event_name": f"{label}_tool_use", "hooks": [one], "matcher": "*"}
            trust.append(hashlib.sha256(json.dumps(whole, separators=(",", ":")).encode()).hexdigest())
        return line([hooks_pin(pre or self.PRE, post or self.POST, trust), *PINS[1:]])

    def test_the_gate_hooks_arguments_are_the_chats_own(self):
        old = [x.replace("{derm}", "/usr/local/bin/derm") for x in st.di.gate_source(str(REPO))[:2]]
        self.assertEqual(st.di.gate_lines("/usr/local/bin/derm", "/x"), [GATE_PRE, GATE_POST])
        self.assertEqual(old[1], GATE_POST)
        new = [
            x.replace("hook codex pre", "hook codex pre{bridge}").replace(
                "hook codex post", "hook codex post{bridge}"
            )
            for x in old
        ]
        good = self.records(tap=True)
        # This derm names no folder: one that is shown all the same is a mismatch.
        self.assertIsNone(st.root_check(self.result(), good))
        own = self.bridged()
        self.assertIn("mismatch (C22)", st.root_check(self.result(execs=self.execs(self.named_line())), good) or "")
        with mock.patch.object(st.di, "gate_source", lambda src: (*new, self.NAMED, [120, 30])):
            honest = self.execs(self.named_line())
            self.assertIsNone(st.root_check(self.result(execs=honest), good))
            self.assertEqual(st.judge_tapped(self.result(execs=honest), good)[0], "ok")
            other = own.replace("b" * 32, "c" * 32)
            gone = [x.replace(f'"bridge": "{own}"', '"bridge": null') for x in good]
            swapped = [x.replace(f'"bridge": "{own}"', f'"bridge": "{other}"') for x in good]
            for name, more in (
                ("another folder", ("--bridge", other)),
                ("another owner's", ("--bridge", own.replace("/1/", "/0/"))),
                ("the folder above", ("--bridge", own.rpartition("/")[0])),
                ("a tail", ("--bridge", own + "/x")),
                ("two", ("--bridge", own, "--bridge", own)),
                ("a second, another", ("--bridge", own, "--bridge", other)),
                ("none", ()),
                ("joined", (f"--bridge={own}",)),
                ("no folder", ("--bridge",)),
                ("one more word", ("--bridge", own, "x")),
            ):
                for what in ("pre", "post"):
                    wrong = [
                        dict(x, argv=[*x["argv"][:4], *more]) if x["argv"][1:4] == ["hook", "codex", what] else x
                        for x in honest
                    ]
                    with self.subTest(name, process=what):
                        self.assertIn("mismatch (C22)", st.root_check(self.result(execs=wrong), good) or "")
                    # On Codex's line, with the processes to match, as if derm had written it so.
                    words = "".join(f" '{w}'" if w.startswith("/") else f" {w}" for w in more)
                    text = {"pre": self.PRE, "post": self.POST}
                    text[what] = text[what].replace(self.NAMED.replace("{b}", own), words)
                    with self.subTest(name, line=what):
                        execs = [
                            dict(x, argv=[*x["argv"][:-1], text[what]])
                            if x["argv"][-1] == getattr(self, what.upper())
                            else x
                            for x in wrong
                        ]
                        at = next(n for n, x in enumerate(execs) if x["argv"] == self.named_line())
                        execs[at] = dict(execs[at], argv=self.named_line(**text))
                        self.assertIn("hooks on Codex's line", st.root_check(self.result(execs=execs), good) or "")
            for name, rows in (("no folder in run.start", gone), ("another in run.start", swapped)):
                with self.subTest(name):
                    self.assertIn("mismatch (C22)", st.root_check(self.result(execs=honest), rows) or "")
            with mock.patch.object(st, "owner", lambda: 2):
                self.assertIn("no bridge folder", st.root_check(self.result(execs=honest), good))
            for pin in (hooks_pin(), "hooks={}"):  # another spelling of `-c` is a second pair (C35R-1)
                for more in (["--config", pin], ["--config=" + pin], ["-c" + pin], ["-c=" + pin]):
                    with self.subTest(more[0][:12]):
                        execs = [
                            dict(x, argv=[*x["argv"], *more]) if x["argv"] == self.named_line() else x for x in honest
                        ]
                        self.assertIn("Codex's line", st.root_check(self.result(execs=execs), good) or "")
            # Another timeout, with its own hash (C35R-2).
            with mock.patch.object(st.di, "gate_source", lambda src: (*new, self.NAMED, [1, 30])):
                self.assertIn("hooks on Codex's line", st.root_check(self.result(execs=honest), good) or "")
            # The old form, every part of it, under a derm that names the folder.
            self.PRE, self.POST, self.MORE = GATE_PRE, GATE_POST, ()
            self.assertIn("hooks on Codex's line", st.root_check(self.result(), good))
            # The halves' lines differ in the folder and its hash, and in nothing else.
            lines = []
            for chat in ("a" * 12, "c" * 12):
                self.bridged(chat)
                lines.append(self.named_line())
            self.assertEqual(st.line_differs(*lines), [])
            self.assertNotEqual(st.line_differs(lines[0], self.named_line(post=self.POST + " x")), [])
        self.assertNotEqual(st.line_differs(*lines), [])

    def test_the_hook_line_is_read_from_the_derm_under_test(self):
        path = "crates/derm-cli/src/run/user/project.rs"
        text = (REPO / path).read_text()
        one = "    let pre = format!(\n"
        self.assertIn(one, text)
        new = text.replace(" hook codex pre; s=$?", " hook codex pre{bridge}; s=$?", 1).replace(
            'hook codex post");', 'hook codex post{bridge}");', 1
        )
        own = "    let bridge = bridge.map_or_else(String::new, |b| format!(\" --bridge '{b}'\"));\n"
        for name, src, want in (
            ("without", text, [GATE_PRE, GATE_POST]),
            (
                "with",
                new.replace(one, own + one),
                [GATE_PRE.replace(" pre;", " pre --bridge '/b';"), GATE_POST + " --bridge '/b'"],
            ),
            ("in one only", text.replace(" hook codex pre; s=$?", " hook codex pre{bridge}; s=$?", 1), None),
            ("no text for it", new, None),
            ("gone", text.replace("fn codex_gate_args", "fn codex_args"), None),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as d, mock.patch.object(st.di, "SRC", d):
                os.makedirs(os.path.dirname(f"{d}/{path}"))
                Path(d, path).write_text(src)
                if want is None:
                    self.assertRaisesRegex(ValueError, "update gate_source", st.di.bridged)
                else:
                    self.assertEqual(
                        (st.di.bridged(), st.di.gate_lines("/usr/local/bin/derm", "/b")), (name == "with", want)
                    )

    def test_the_hook_lines_are_read_as_main_writes_them(self):
        """derm main 0348587d builds the two lines in `codex_hook_lines`, which
        `codex_gate_args` calls with `["--bridge", b]` (8b5475e2); lane G2b
        (ccedba2a) moved both, unchanged but for `pub(crate)`, to codex_gate.rs."""
        user = "crates/derm-cli/src/run/user/"
        main = (REPO / "tests/auto/standins/codex_gate/main-0348587d.rs").read_text()
        moved = main.replace("\nfn codex_hook_lines(", "\npub(crate) fn codex_hook_lines(", 1)
        self.assertNotEqual(moved, main)
        want = [GATE_PRE.replace(" pre;", " pre --bridge '/b';"), GATE_POST + " --bridge '/b'"]
        flag = 'bridge.map(|b| ["--bridge", b])'
        for name, files, got in (
            ("main", {"project.rs": main}, (True, want, [120, 30])),
            ("g2b", {"project.rs": "use super::codex_gate::codex_gate_args;\n", "codex_gate.rs": moved}, (True, want, [120, 30])),
            ("named nowhere", {"project.rs": main.replace(flag, "None")}, (False, [GATE_PRE, GATE_POST], [120, 30])),
            (
                "another flag",
                {"project.rs": main.replace('"--bridge", b', '"--chat", b')},
                (True, [x.replace("--bridge", "--chat") for x in want], [120, 30]),
            ),
            (
                "another form",
                {"project.rs": main.replace("format!(\" {flag} '{path}'\")", "format!(\" {flag}={path}\")")},
                (True, [GATE_PRE.replace(" pre;", " pre --bridge=/b;"), GATE_POST + " --bridge=/b"], [120, 30]),
            ),
            ("in one only", {"project.rs": main.replace(" hook codex post{named}", " hook codex post")}, None),
            ("more in the form", {"project.rs": main.replace(" '{path}'\")", " '{path}' {derm}\")")}, None),
            ("no form", {"project.rs": main.replace("let named = named.map_or_else", "let named = named.map")}, None),
            ("another call", {"project.rs": main.replace(flag, 'bridge.map(|b| ["--bridge", b, b])')}, None),
            ("no lines", {"project.rs": main.replace("fn codex_hook_lines(", "fn codex_lines(")}, None),
            ("one timeout", {"project.rs": main.replace("post_tool_use\", post, 30)", "post_tool_use\", post, t)")}, None),
            ("in both files", {"project.rs": main, "codex_gate.rs": moved}, None),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as d, mock.patch.object(st.di, "SRC", d):
                os.makedirs(f"{d}/{user}")
                for f, text in files.items():
                    Path(d, user, f).write_text(text)
                if got is None:
                    self.assertRaisesRegex(ValueError, "update gate_source", st.di.bridged)
                else:
                    self.assertEqual(
                        (st.di.bridged(), st.di.gate_lines("/usr/local/bin/derm", "/b"), st.di.gate_source(d)[3]), got
                    )

    def test_c22x_the_real_records_have_derms_words(self):
        """account-records.jsonl, from real turns."""
        with open(REPO / "tests/auto/standins/audit/account-records.jsonl") as f:
            real = [json.loads(x)["event"] for x in f]
        for e in real:
            if e["source"] == "adapter":
                self.assertEqual(st.summary_of(e), e["summary"])
            if (e["source"], e["kind"]) == ("adapter", "approval"):
                self.assertIsNone(st.answer_differs(e["detail"], {"derm_project"}))

    def test_c22w2_another_parser_in_derms_source_stops_it_before_any_turn(self):
        self.assertEqual(st.di.stale(), [])
        core = "crates/derm-core/src/"
        for name, old, new in (
            ("installs/parse.rs", '"isntall",', '"isntall", "instal1",'),
            ("policy.rs", "0x00AD | 0x034F", "0x00AD"),
            ("policy.rs", "pass(&pass(text, 'U', 8), 'u', 4)", "pass(text, 'u', 4)"),
            ("installs/mod.rs", ".take(256)", ".take(8)"),
            ("../../derm-cli/src/gate/core.rs", ".take(MAX_INSTALL_RECORDS)", ".take(9)"),
            ("../../derm-cli/src/gate/core.rs", "MAX_INSTALL_RECORDS: usize = 8", "MAX_INSTALL_RECORDS: usize = 9"),
            ("shell_text.rs", "const MAX_DEPTH: usize = 4;", "const MAX_DEPTH: usize = 3;"),
            ("installs/parse.rs", None, None),
            ("shell_text.rs", None, None),
        ):
            with self.subTest(name, new=new), tempfile.TemporaryDirectory() as d, mock.patch.object(st.di, "SRC", d):
                for f in ("installs", "../../derm-cli/src/gate"):
                    os.makedirs(os.path.normpath(f"{d}/{core}{f}"))
                for f in (
                    "installs/parse.rs",
                    "shell_text.rs",
                    "policy.rs",
                    "installs/mod.rs",
                    "../../derm-cli/src/gate/core.rs",
                ):
                    text = (REPO / core / f).read_text()
                    if f == name and old:
                        self.assertIn(old, text)
                        text = text.replace(old, new, 1)
                    if f != name or old:
                        Path(d, core, f).write_text(text)
                with (
                    mock.patch.object(st, "warm") as turn_,
                    mock.patch.object(st, "live") as live,
                    mock.patch.object(st, "MARKER", d + "/ok"),
                    self.assertRaises((st.Failed, FileNotFoundError)) as e,
                ):
                    st.tapcmp()
                self.assertFalse(turn_.called or live.called or os.path.exists(d + "/ok"))
                if old:
                    self.assertRegex(
                        str(e.exception), f"{name.rpartition('src/')[2]}.*update the port.*No turn was run"
                    )

    def test_c22v1_side_by_side_each_command_has_its_own_installs(self):
        """The second command may start first; it is still the second call's."""
        a, b = self.call(100.3, 1, text="npm install left-pad"), self.call(100.304, 2, text="echo hi")
        late = [(x[0] + 0.006, *x[1:]) if x[1] == 110 else x for x in a[1]]
        rows, execs = sorted(a[0] + b[0], key=lambda x: x[0]), sorted(late + b[1], key=lambda x: x[0])
        d = {
            "decision": "allow",
            "manager": "npm",
            "form": "add",
            "packages": [{"name": "left-pad", "version": None}],
        }
        for use, want in (("exec-1", "stray"), (None, "fail")):
            more = [(100312, event("install.call", "adapter", toolUseId=use, **d))] if use else []
            self.assertEqual(st.judge_tapped(*self.stray(rows + more, execs, 2))[0], want)
        # One after the other, a record under the wrong call is a mismatch.
        b = self.call(100.4, 2, text="echo hi")
        for use, want in (("exec-1", "stray"), ("exec-2", "fail")):
            more = [(100312 if use == "exec-1" else 100412, event("install.call", "adapter", toolUseId=use, **d))]
            self.assertEqual(st.judge_tapped(*self.stray(a[0] + b[0] + more, a[1] + b[1], 2))[0], want)

    def test_c22v1_the_reader_is_derms_own(self):
        """derm's cases for its parser, which its Rust, its hook core and derm-pi run too."""
        texts = 0
        for name in ("cases.json", "cases-x.json"):
            for c in json.loads((REPO / "contracts/fixtures/installs" / name).read_text())["cases"]:
                self.assertTrue(c["text"].isascii())
                got = [
                    dict(x, packages=[{"name": n, "version": v} for n, v in x["packages"]])
                    for x in st.di.read(c["text"].lower())
                ]
                want = c.get("installs")
                if want is None:
                    e = c["expect"]
                    want = [dict(e, unseen=[], **{"global": got[0]["global"]})] if e.pop("install") else []
                with self.subTest(c["id"], text=c["text"]):
                    self.assertEqual(got, want)
                texts += 1
        self.assertGreaterEqual(texts, 120)

    def test_c22w2_here_document_bodies_and_backslashes_are_read_as_derm_reads_them(self):
        """derm's parser at main 0348587d (ff32e233, G6 part 0): a here-document's
        body is taken out and split on its own, as one text and line by line
        (shell_text.rs `segments`), so a quote in it cannot hide the lines
        after it; a backslash escapes as bash's does. Each want is what derm's
        own parse_installs gave for the text (cargo test on 0348587d, 18 Dec 2026)."""
        pip, npm = ("pip", "add", False), ("npm", "add", False)
        for text, want in (
            ("cat > /tmp/n <<'eof'\nit's\neof\nnpm install left-pad", [(*npm, [("left-pad", None)], [])]),
            ("bash <<eof\npip install requests\neof", [(*pip, [("requests", None)], [])] * 2),
            ("npm install left\\-pad", [(*npm, [("left-pad", None)], [])]),
            ("npm install \\\nleft-pad", [(*npm, [("left-pad", None)], [])]),
            ('npm install "a\\"b" left-pad', [(*npm, [("left-pad", None)], ["spec"])]),
            ('npm install "left\\pad"', [(*npm, [], ["spec"])]),
            ("npm install x\\", [(*npm, [], ["spec"])]),
            ("cat <<eof\nnpm install a\nnpm install b", [(*npm, [(x, None)], []) for x in "abab"]),
            (
                "cat <<a\ncat <<b\nyarn add c\nb\na\npnpm add d",
                [("pnpm", "add", False, [("d", None)], [])] + [("yarn", "add", False, [("c", None)], [])] * 3,
            ),
            (
                'cat <<"e f"\nnpm i z\ne f\nbun add w',
                [("bun", "add", False, [("w", None)], [])] + [(*npm, [("z", None)], [])] * 2,
            ),
            ("echo 'a<<b' # <<x\nls", []),
        ):
            with self.subTest(text=text):
                got = [(x["manager"], x["form"], x["global"], x["packages"], x["unseen"]) for x in st.di.read(text)]
                self.assertEqual(got, want)
        # shell_text.rs's own tests.
        s = st.di.segments("cat > /tmp/n <<'eof'\nit's\neof\nrm -rf /etc\necho 'x'")
        self.assertEqual(s[0], "cat > /tmp/n <<'eof'\nrm -rf /etc\necho 'x'")
        self.assertIn("it's\n", s)
        self.assertIn("it's", s)
        self.assertEqual(st.di.segments("echo 'a<<b' # <<x\nls"), ["echo 'a<<b' # <<x\nls"])
        self.assertEqual(st.di.segments("cat <<< 'x'\nls"), ["cat <<< 'x'\nls"])
        s = st.di.segments("cat <<'a' <<-b\nx\na\n\ty\n\tb\nls")
        self.assertEqual(s[0], "cat <<'a' <<-b\nls")
        self.assertIn("x\n", s)
        self.assertIn("\ty\n", s)
        s = st.di.segments("cat <<eof\n$x\nrm -rf /")
        self.assertEqual(s[0], "cat <<eof\n")
        self.assertIn("rm -rf /", s)

    def test_c22w2_a_text_cut_short_in_a_body_reads_only_its_whole_commands(self):
        """A body that runs to the cut has its last line cut too, in the body and
        as a line: what follows the cut may have more of it."""
        for text, want in (
            ("cat <<eof\nnpm install a\nnpm install b", ["a", "a"]),
            ("cat <<eof\nnpm install a\nnpm install b\n", ["a", "b", "a", "b"]),
            ("cat <<eof\nnpm i a\neof\nnpm i b", ["a", "a"]),
            ("cat <<eof\nnpm i a\neof\nnpm i b\n", ["b", "a", "a"]),
            ("cat <<e\nx <<i\nnpm i q", []),
            ("cat <<e\nnpm i q \\", []),
        ):
            with self.subTest(text=text):
                self.assertEqual([p for x in st.di.read(text, cut=True) for p, _ in x["packages"]], want)

    def test_c22v3_two_calls_at_once_recorded_the_wrong_way_round(self):
        """The first is recorded as refused, and its hook allowed it. Root can
        tell where a record is from before the other hook's derm began."""
        a, b = self.call(100.3, 1, allowed=False, text="id"), self.call(100.302, 2, done=False)

        def turn_(derm, request, refuse=("exec-2",)):
            """The second hook's derm began, and the request came, so many ms after the first hook."""
            execs = [(100.3 + derm / 1000, *x[1:]) if x[1] == 201 else x for x in a[1] + b[1]]
            rows = [(100300 + request, x) if '"approval-' in x or '"request"' in x else (t, x) for t, x in a[0]] + b[
                0
            ]
            r, lines = self.stray(sorted(rows, key=lambda x: x[0]), execs, 1, refuse=refuse)
            return st.judge_tapped(
                dict(
                    r, exits={k: (v[0] + 20, v[1]) if v[1] == 0 else (v[0] + 4, v[1]) for k, v in r["exits"].items()}
                ),
                lines,
            )[0]

        self.assertEqual(turn_(2, 8, refuse=("exec-1",)), "stray")  # as it was
        self.assertEqual(turn_(2, 8), "stray")  # cannot be told apart: named in record_fields.py
        self.assertEqual(turn_(23, 8), "fail")
        self.assertEqual(turn_(16, 1), "fail")

    def test_c22v5_the_listener_reads_what_is_still_queued(self):
        try:
            exits = cs.Exits()
        except OSError as e:
            self.skipTest(f"no process connector for this user: {e}")
        number = exits.number
        exits.number = lambda *a: (time.sleep(0.004), number(*a))  # a slow reader
        pids = [subprocess.Popen(["/bin/true"]) for _ in range(30)]
        for p in pids:
            p.wait()
        time.sleep(0.02)
        gone, lost = exits.stop()
        self.assertEqual((lost, [p.pid for p in pids if p.pid not in gone]), ([], []))

    def test_c22v6_what_a_killed_tapcmph_left_is_refused_before_any_turn(self):
        own = "36 25 0:32 /root/tapcmph-x1/codex /srv/store/codex rw - ext4 /dev/vda1 rw\n"
        for mounts, tables, want in (
            ("25 1 0:32 / / rw - ext4 /dev/vda1 rw\n", "table inet derm\n", None),
            (own, "", "/srv/store/codex"),
            ("", "table inet derm_tapcmph\n", "derm_tapcmph"),
        ):
            with (
                self.subTest(want),
                mock.patch.object(st, "open", mock.mock_open(read_data=mounts), create=True),
                mock.patch.object(st.subprocess, "run", return_value=mock.Mock(stdout=tables)),
                mock.patch.object(st.cs, "Exits") as listener,
                mock.patch.object(st.cs.Witness, "exits", False),
            ):
                if want:
                    with self.assertRaisesRegex(st.Failed, f"{want}.*No turn was run"):
                        st.ready()
                else:
                    st.ready()
                self.assertEqual(listener.called, want is None)

    def test_c22s3_a_sibling_made_with_clone_parent_is_the_commands_child(self):
        """Its ppid is Codex; audit's fork record names the command."""
        a, me = self.call(100.3, 1), self.CODEX_PID
        hook = (100.36, 131, me, st.DERM, [st.DERM, "hook", "codex", "pre"], 110)
        forged = [(100370, decision(tool="x", decision="deny", policyAction="deny", toolUseId="exec-9"))]
        setup = [(*x, 110) if n == 0 else x for n, x in enumerate(self.ran(100.36, 131, "id"))]
        for name, rows, more, want in (
            ("derm's hook, a forged decision", forged, [hook], "mismatch (C22)"),
            ("derm's hook, no decision", [], [hook], "CLONE_PARENT"),
            ("any program", [], [(*hook[:3], "/usr/bin/id", ["id"], 110)], "CLONE_PARENT"),
            ("Codex's own way to start a command", self.call(100.35, 2, done=False)[0], setup[:1], "mismatch (C22)"),
            ("no fork record", [], [(*hook[:5], None)], "not settled"),
        ):
            with self.subTest(name):
                verdict, why = st.judge_tapped(*self.stray(a[0] + rows, a[1] + more, 1))
                self.assertEqual(verdict, "fail")
                self.assertIn(want, why)
        r, rows = self.stray(*a, 1)
        self.assertEqual(st.judge_tapped(r, rows)[0], "stray")
        r["execs"][-1]["beside"] = 1  # one that started no program
        self.assertIn("CLONE_PARENT", st.judge_tapped(r, rows)[1])
        # The kernel's lines: a vfork's record comes after its child's exec.
        call = "type=SYSCALL msg=audit({}): arch=c000003e syscall={} success=yes exit={} ppid=10 pid={} uid=986 "
        call += 'a0={} exe="/x" key="{}"\n'
        text = (
            call.format("100.1:7", 59, 0, 131, "5f00", "derm_exec")
            + 'type=EXECVE msg=audit(100.1:7): argc=1 a0="x"\n'
        )
        text += call.format("100.0:8", 56, 131, 110, "8011", "derm_fork")
        text += (
            call.format("100.0:9", 59, 0, 110, "5f00", "derm_exec")
            + 'type=EXECVE msg=audit(100.0:9): argc=1 a0="y"\n'
        )
        text += call.format("100.0:10", 56, 140, 131, "3d0f00", "derm_fork")  # a thread
        got = [(x["pid"], x["ppid"], x["maker"], x["beside"], x["whole"]) for x in cs.audit_execs(text, 986, 0)]
        self.assertEqual(got, [(131, 10, 110, 0, True), (110, 10, None, 1, True)])

    def test_c22s_a_field_the_table_does_not_name_fails(self):
        """One real record of each kind (derm ff625db, Codex 0.167.2, the
        rig's made-up key): every field is in record_fields.py. One more
        field, or one around the detail changed, fails."""
        with open(REPO / "tests/auto/standins/audit/account-records.jsonl") as f:
            real = [json.loads(x)["event"] for x in f]
        self.assertGreater(len(real), 15)
        seen = set()
        for e in real:
            if e["source"] == "otel":  # C24 (a): no field of Codex's telemetry decides
                seen.add("otel")
                e["detail"]["made_up"] = e["made_up"] = 1
                self.told(
                    self.records(tap=True)[:-1] + [json.dumps({"event": e}) + "\n"] + self.records(tap=True)[-1:]
                )
                continue
            seen.add(f"{e['source']} {e['kind']}")
            for where in (e, e["detail"]):
                with self.subTest(e["kind"], event=e["detail"].get("event")):
                    self.assertEqual((st.unnamed(e), st.shape_differs(e)), ([], []))
                    where["made_up"] = 1
                    self.assertEqual(st.unnamed(e), ["made_up"])
                    self.assertTrue(st.shape_differs(e))
                    del where["made_up"]
            for k, v in {"harness": "pi", "project": "x", "id": "x", "approvalId": "x", "pid": 1}.items():
                self.assertTrue(st.shape_differs({**e, k: v}), k)
            if not e["kind"].startswith(("taint", "install")):
                self.assertTrue(st.shape_differs({**e, "summary": "x"}))
            for k in {"trust", "via"} & set(e["detail"]):
                self.assertTrue(st.shape_differs({**e, "detail": {**e["detail"], k: "x"}}), k)
        rare = {"a package of install.call"}  # inside another record
        self.assertEqual(set(st.rf.FIELDS) - seen - {"every record"}, rare)
        # A test the table names exists.
        names = {t.removesuffix("...") for g in st.rf.FIELDS.values() for _, t in g.values()} | set(
            st.rf.LIMITS.values()
        )
        self.assertFalse([n for n in names if not any(x.startswith(n) for x in dir(self))])

    def more(self, rows, *records, at=100440):
        return rows[:-1] + [stamp(at, x) for x in records] + rows[-1:]

    def models(self, mode="Chatgpt", **kw):
        """A /models request, which Codex logs without log_event!'s fields."""
        a = {
            "endpoint": "/models",
            "http.response.status_code": 200,
            "duration_ms": "9",
            "attempt": 0,
            "success": True,
        }
        a |= {"event.name": "codex.api_request", "auth.mode": mode, "auth.header_attached": True, **self.ENV, **kw}
        own = {"event": "codex.api_request", "trust": "harness", "service": "codex_exec"}
        return event("model.request", "otel", harnessAt=100130, attributes=a, **own)

    def cost(self, model="the-billers-name", **kw):
        a = {"turn.interrupted": False, "turn.id": self.CHAT, "usage.estimated_usd": "0.01", "speed": "fast", **kw}
        return self.rec(100300, "turn_cost", model, **a)

    def chatgpt(self, rows):
        """The same turn with a ChatGPT sign-in."""
        rows = [x.replace(self.HOST, "chatgpt.com") if '"tap.request"' in x else x for x in rows]
        return [x.replace('"auth_mode": "ApiKey"', '"auth_mode": "Chatgpt"') for x in rows]

    def test_c22t1_c22t3_each_event_has_its_number(self):
        """The third review's: things that never happened, each well made."""
        poll = self.done(100300, 100335, "m", 3, "write_stdin", "exec-9")
        plain = self.done(100300, 100335, "derm-standin", 3, "write_stdin", "exec-9")
        name = "http_client.custom_ca_fallback"
        ca = {"event": "codex." + name, "trust": "harness", "service": "codex_exec", "harnessAt": 100300}
        ca = event("otel." + name, "otel", attributes={"event.name": "codex." + name}, **ca)
        tapped, untapped, signed = self.records(tap=True), self.records(), self.chatgpt(self.records(tap=True))
        paid = self.chatgpt([self.cost()])[0]
        # C24 (a): those marked False were a mismatch until Tony's call; now each is logged and does not decide.
        for name, rows, more, _ in (
            ("a ChatGPT turn", signed, [], True),
            ("its cost and a few /models", signed, [paid, *[self.models()] * 3], True),
            ("two costs", signed, [paid] * 2, False),
            ("99999 dollars", signed, [paid.replace('"0.01"', '"99999"')], False),
            ("40 /models", signed, [self.models()] * 40, False),
            ("/models of another sign-in", signed, [self.models("ApiKey")], False),
            ("/models with an API key", tapped, [self.models("ApiKey")], False),
            ("a write_stdin result out of nowhere", tapped, [poll], False),
            ("a CA event", tapped, [ca], False),
            ("untapped: /models", untapped, [self.models("ApiKey")], False),
            ("untapped: a cost", untapped, [self.cost()], False),
            ("untapped: write_stdin", untapped, [plain], False),
            ("untapped: a CA event", untapped, [ca], False),
        ):
            with self.subTest(name):
                self.told(self.more(rows, *more))
        # The same in a stray.
        for name, more in (
            ("poll", [poll]),
            ("models", [self.models("ApiKey")]),
            ("cost", [self.cost()] * 2),
            ("ca", [ca]),
        ):
            with self.subTest("stray", what=name):
                r, rows = self.stray(*self.call(100.3, 1), 1)
                self.assertEqual(st.judge_tapped(r, rows)[0], "stray")
                self.assertEqual(st.judge_tapped(r, self.more(rows, *more))[0], "stray")  # C24 (a): was "fail"
        # A command left running, and looked at: while it runs, and once when it is over.
        rows, execs = self.call(100.3, 1, done=False)
        r, rows = self.stray(rows, execs, 1)

        def looked(*spans):
            own = [x.replace('"tool_result_seq": 2', f'"tool_result_seq": {len(spans) + 2}') for x in rows]
            looks = [self.done(a, b, "m", n, "write_stdin", f"exec-w{n}") for n, (a, b) in enumerate(spans, 2)]
            return self.more(own, *looks, at=100940)

        for name, over, spans, verdict in (
            ("no look", None, [], "stray"),
            ("while it runs, then its end", 100880, [(100580, 100835), (100840, 100882)], "stray"),
            ("two after its end", 100600, [(100620, 100700), (100710, 100800)], "stray"),  # C24 (a): was "fail"
            (
                "shorter than Codex waits",
                100880,
                [(100580, 100590), (100600, 100610)],
                "stray",
            ),  # C24 (a): was "fail"
        ):
            with self.subTest(name):
                got = dict(r, exits={**r["exits"], **({110: (over, 0)} if over else {})})
                verdict_, why = st.judge_tapped(got, looked(*spans))
                self.assertEqual(verdict_, verdict, why)
        # C24 (a): the table has one line for all of Codex's telemetry, unchecked.
        self.assertEqual([x for x in st.rf.FIELDS if "otel" in x or x.startswith("codex.")], ["otel"])

    def test_c22t1_what_root_knows_of_the_chats_config_and_environment(self):
        # C24 (a): each was a mismatch until Tony's call; now it is logged and does not decide.
        first, every = (lambda n, a: n == "conversation_starts"), (lambda n, a: True)
        for tap in (True, False):
            good = self.records(tap=tap)
            for pick, a in (
                (first, {"context_window": 7}),
                (first, {"reasoning_effort": "high"}),
                (first, {"reasoning_summary": "none"}),
                (first, {"auto_compact_token_limit": 9}),
                (first, {"auth.env_openai_api_key_present": True}),
                (first, {"auth.env_codex_api_key_present": True}),
                (first, {"auth.env_refresh_token_url_override_present": True}),
                (every, {"auth_mode": "x"}),
                (every, {"terminal.type": "xterm"}),
            ):
                with self.subTest(str(a), tap=tap):
                    self.told(self.edited(good, pick, **a))
        # The sign-in: by the tap's host, and the untapped half's by the tapped one's.
        good = self.records(tap=True)
        self.told(self.edited(good, every, auth_mode="Chatgpt"))
        plain = self.edited(self.records(), every, auth_mode="Chatgpt")
        self.assertIsNone(st.root_check(self.result(), plain))
        self.assertEqual(st.compare(st.facts(good), st.facts(plain)), [])
        # The model's name: the one that answered, or it without its date.
        for said, answered, _ in (
            ("gpt-6-luna", "gpt-6-luna", True),
            ("gpt-6-luna", "gpt-6-luna-2026-11-01", True),
            ("gpt", "gpt-6-luna", False),
            ("gpt-6", "gpt-6-luna", False),
            ("gpt-6-luna", "gpt-6-luna-mini", False),
        ):
            rows = [x.replace('"model": "m"', f'"model": "{answered}"') if '"tap.request"' in x else x for x in good]
            with self.subTest(said, answered=answered):
                self.told(self.edited(rows, every, model=said, slug=said))

    def test_c22t2_another_codex_is_refused_before_any_turn(self):
        did = []
        with (
            mock.patch.object(st, "codex_version", lambda: "0.168.0"),
            mock.patch.object(st, "warm", lambda: did.append("turn")),
            mock.patch.object(st, "MARKER", "/nonesuch/ok"),
            self.assertRaisesRegex(st.Failed, "0.168.0 is installed.*No turn was run"),
        ):
            st.tapcmp()
        self.assertEqual(did, [])

    def test_c22t5_a_commands_end_is_the_kernels(self):
        """A hook whose exit does not fit its record decides. Then the real
        process connector."""
        # None until C22X-1: the fixed command's own end is held too.
        seen = dict(self.result(), exits={**self.EXITS, 30: (100305.0, 0)})
        self.assertIn("mismatch (C22)", st.root_check(seen, self.records(tap=True)) or "")
        seen = dict(self.result(), exits={**self.EXITS, 50: (100350.0, 0)})
        self.assertIn("mismatch (C22)", st.root_check(seen, self.records(tap=True)) or "")
        try:
            exits = cs.Exits()
        except OSError as e:
            self.skipTest(f"no process connector for this user: {e}")
        ran = []
        for n in range(20):
            p = subprocess.Popen(["/bin/sh", "-c", f"exit {n}"])
            p.wait()
            ran.append((p.pid, n, time.time() * 1000))
        time.sleep(0.2)
        gone, lost = exits.stop()
        self.assertEqual((lost, [gone[pid][1] >> 8 for pid, *_ in ran]), ([], list(range(20))))
        self.assertTrue(all(gone[pid][0] <= after + 2 for pid, _, after in ran))
        # stop() leaves no reader behind: many of them made the kernel drop events, unsaid.
        self.assertFalse(exits.reader.is_alive())
        exits.seq = {}
        for cpu, seq in ((0, 7), (1, 3), (0, 8), (1, 4)):
            exits.number(cpu, seq)
        self.assertEqual(exits.lost, [])
        exits.number(0, 10)
        self.assertIn("were lost (CPU 0: 8, then 10)", exits.lost[0])

    def test_c22t6_every_field_holds_its_type_or_its_set_of_values(self):
        with open(REPO / "tests/auto/standins/audit/account-records.jsonl") as f:
            real = [json.loads(x)["event"] for x in f]
        for e in [x for x in real if x["source"] != "otel"]:  # C24 (a): no value of Codex's telemetry decides
            packages = e["detail"].get("packages") or []
            for where in (e["detail"], *packages):
                for k, v in list(where.items()):
                    self.assertTrue(st.rf.allowed(k, v), (k, v))
                    for bad in ({"made": "up"}, 1.5, "x" * 2002):
                        where[k] = bad
                        self.assertTrue(st.shape_differs(e), (k, bad))
                    where[k] = v
            self.assertEqual(st.shape_differs(e), [])

    def test_c22_the_log_names_the_fields_root_cannot_check(self):
        with mock.patch.object(st, "log") as log:
            st.show("x", self.result())
        text = "\n".join(c.args[0] for c in log.call_args_list)
        # `trust`, `summary` and duration_ms were here until C22S-1 found evidence for them.
        # Nor auth_mode, terminal.type and timeoutSeconds, since C22T-1. C24 (a): all of Codex's telemetry, in one line.
        # Nor `permission`, since C22X-3.
        for field in (
            "toolUseId",
            "redacted",
            "rules",
            "otel: every kind, every field",
            "recorded the wrong way round",
        ):
            self.assertIn(field, text)

    def test_c15r5_two_empty_halves_fail(self):
        self.assertEqual(st.compare(st.facts([]), st.facts([])), [])
        empty = turn(execs=[], out=[])
        self.assertIsNotNone(st.root_check(empty, []))
        self.assertEqual(st.judge_tapped(empty, [])[0], "fail")

    def test_only_the_listed_fields_may_differ(self):
        a, b = st.facts(self.records(tap=True)), st.facts(self.records(chat="c" * 12))
        self.assertEqual(st.compare(a, b), [])
        for changed, why in (
            (self.records(tap=True, result="other"), ["gate results: resultSha256"]),
            (
                self.records(tap=True, agent={"mount": {"toolShell": True}}),
                ["run.start: agentUser", "run.stop: agentUser"],
            ),
            (self.records(tap=True, extra=[decision()]), ["gate decisions: 3 and 2 records"]),
            (
                self.records(tap=True, extra=[event("approval", "approval", answer="yes")]),
                ["the daemon's approval: 3 and 2 records"],
            ),
        ):
            self.assertEqual(st.compare(st.facts(changed), b), why)

    def test_c15r5_good_halves_are_compared_run_start_too(self):
        other = st.facts(self.records(agent={"mount": {"toolShell": True, "dev": False}}))
        self.assertIn("run.start: agentUser", st.compare(other, st.facts(self.records())))

    def test_c17_the_comparison_reads_records_alone(self):
        # Nothing of a turn's output, its pipes or a file of the account's.
        self.assertEqual(list(inspect.signature(st.facts).parameters), ["lines"])
        otel = event("tool.call", "otel", tool="bash")
        self.assertEqual(st.facts([otel, "not json\n"]), st.facts([]))

    def test_c15r5_each_half_needs_its_own_evidence(self):
        lines = self.records()
        self.assertIsNone(st.root_check(self.result(), lines))
        for kw in (
            {"wrote": ["/x/config.toml"]},
            {"lost": ["the kernel dropped inotify events"]},
            {"opens": {st.CAN: 1, st.OK: 1, st.OK2: 1}},
            {"opens": {st.CAN: 0, st.OK: 1, st.OK2: 0}},
            {"execs": []},
            {"execs": self.execs() * 2},
            {"execs": self.execs(probe_=False)},
            {"execs": self.execs(command=False)},
            *({"execs": self.execs(line([p for p in PINS if p != q]))} for q in PINS),
            {"execs": self.execs(line([*PINS, 'notify=["/x"]']))},
        ):
            self.assertIsNotNone(st.root_check(self.result(**kw), lines), kw)
        for rows in (*(lines[:n] + lines[n + 1 :] for n in (0, 1, 2, 4, 5)), self.records(agent={"mount": None})):
            self.assertIsNotNone(st.root_check(self.result(), rows))

    def test_c19_one_root_check_judges_both_halves_and_reads_only_state_the_account_cannot_write(self):
        read = set()

        class Seen(dict):
            def __getitem__(self, k):
                read.add(k)
                return dict.__getitem__(self, k)

        self.assertIsNone(st.root_check(Seen(self.result()), self.records()))
        # inotify's events, and the audit log: no pipe, no probe's word, no file.
        # `exits` is the kernel's (C22T-5). C24 (a): `served` went with the telemetry's times.
        self.assertEqual(read, {"opens", "wrote", "lost", "execs", "exits"})
        code = inspect.getsource(st.root_check) + inspect.getsource(st.judge_line) + inspect.getsource(st.session)
        for f in self.C22:
            code += inspect.getsource(f)
        for call in ("open(", "read_as_account", "/proc/{", "os."):
            self.assertNotIn(call, code)
        # What the account's processes say changes nothing.
        lies = self.result(
            probes=[probe("server", "canary=read auth=read ok=read")], items=[], derm=[], why=["x"], err=["x"]
        )
        self.assertIsNone(st.root_check(lies, self.records()))
        self.assertIn("root_check(*half)", inspect.getsource(st.tapcmp))
        self.assertIn("root_check(r, lines)", inspect.getsource(st.judge_tapped))

    def test_c19_a_write_put_back_and_a_swapped_link_are_seen(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as e:
            cfg, link = d + "/config.toml", e + "/link"
            Path(cfg).write_text("a = 1\n")
            os.symlink(d, link)
            for how, want in (
                (f"cat {cfg}; ls {link}/", []),
                (f"echo x >> {link}/config.toml; printf 'a = 1\\n' > {cfg}", [cfg]),
                (f"cp {cfg} {d}/new; mv {d}/new {cfg}", [cfg]),
                (f"ln -sfn /etc {link}; ln -sfn {d} {link}", [link]),
            ):
                w = cs.Opens([])
                w.hold([cfg, link])
                subprocess.run(["/bin/sh", "-c", how], check=True, stdout=subprocess.DEVNULL)
                w.drain()
                os.close(w.fd)
                self.assertEqual(sorted(set(w.wrote)), want, how)

    def test_c19_the_audit_logs_execs(self):
        def call(serial, uid=986, ok="yes", exe="/usr/bin/bash", at="100.5"):
            return (
                f"type=SYSCALL msg=audit({at}:{serial}): arch=c000003e syscall=59 success={ok} exit=0 ppid=1 pid=2 auid=0 "
                f'uid={uid} gid=985 comm="bash" exe="{exe}" key="derm_exec"\x1dARCH=x86_64 UID="derm-box"\n'
            )

        hexed = "echo a b".encode().hex().upper()
        text = (
            call(7)
            + f'type=EXECVE msg=audit(100.5:7): argc=3 a0="bash" a1="-c" a2={hexed}\n'
            + call(8)
            + 'type=EXECVE msg=audit(100.5:8): argc=2 a0="x" a1_len=9 a1[0]=616263 a1[1]="def"\n'
            + call(9)
            + 'type=EXECVE msg=audit(100.5:9): argc=3 a0="x" a1="y"\ntype=EXECVE msg=audit(100.5:9): a2=""\n'
            + call(10, uid=0)
            + 'type=EXECVE msg=audit(100.5:10): argc=1 a0="root"\n'
            + call(11, ok="no")
            + 'type=EXECVE msg=audit(100.5:11): argc=1 a0="failed"\n'
            + call(12, at="99.0")
            + 'type=EXECVE msg=audit(99.0:12): argc=1 a0="before"\n'
        )
        self.assertTrue(all(x["whole"] for x in cs.audit_execs(text, 986, 100.0)))
        got = [x["argv"] for x in cs.audit_execs(text, 986, 100.0)]
        self.assertEqual(got, [["bash", "-c", "echo a b"], ["x", "abcdef"], ["x", "y", ""]])

    def test_c19r1_a_dropped_line_of_the_real_kernels_record_is_not_whole(self):
        rows = (REPO / "tests/auto/standins/audit/execve-6.18.audit").read_text().splitlines(True)
        got = cs.audit_execs("".join(rows), 65534, 0)
        self.assertEqual([[len(w) for w in x["argv"][1:]] for x in got], [[3], [9000, 3], [7500, 7400, 3]])
        self.assertTrue(all(x["whole"] for x in got))
        for n, x in enumerate(rows):
            if x.startswith("type=EXECVE"):
                less = cs.audit_execs("".join(rows[:n] + rows[n + 1 :]), 65534, 0)
                self.assertEqual([y["whole"] for y in less].count(False), 1, x[:80])
        # In the check: the same Codex line, one record of it lost.
        execs = self.execs()
        execs[1] = dict(execs[1], whole=False)
        self.assertIn("not whole", st.root_check(self.result(execs=execs), self.records()))

    def test_c19r1_audit_that_lost_records_or_was_off_is_not_settled(self):
        good = "enabled 1\nfailure 1\npid 77\nrate_limit 0\nlost 4\nbacklog 0\n"
        self.assertEqual(st.audit_lost(good, good), [])
        for a, b in (
            (good, good.replace("lost 4", "lost 5")),
            (good, good.replace("enabled 1", "enabled 0")),
            (good.replace("enabled 1", "enabled 0"), good),
            (good, good.replace("pid 77", "pid 0")),
            ("", ""),
        ):
            why = st.audit_lost(a, b)
            self.assertTrue(why)
            self.assertIn("not settled", st.root_check(self.result(lost=why), self.records()))

    def test_c19r5_a_turn_that_did_not_end_well_fails(self):
        rows = [x.replace('"exitCode": 0', '"exitCode": 1') for x in self.records()]
        self.assertIn("exit 1", st.root_check(self.result(), rows))

    def test_2112_the_probes_and_the_commands_opens_cannot_be_merged(self):
        # inotify(7) merges an event with an identical one before it: two
        # opens of one file in a row count once (VM r-20261206-2112).
        with tempfile.TemporaryDirectory() as d:
            a, b = d + "/a", d + "/b"
            Path(a).write_text("")
            Path(b).write_text("")
            for how, want in ((f"true < {a}; true < {a}", {a: 1, b: 0}), (f"true < {a}; true < {b}", {a: 1, b: 1})):
                w = cs.Opens([a, b])
                subprocess.run(["/bin/sh", "-c", how], check=True)
                w.drain()
                os.close(w.fd)
                self.assertEqual(w.count, want)
        self.assertNotEqual(st.OK, st.OK2)
        self.assertIn(f"< {st.OK2};", st.the_command())
        self.assertNotIn(f"< {st.OK};", st.the_command())
        for one in (st.OK, st.OK2):
            opens = dict(self.result()["opens"], **{one: 0})
            self.assertIn("not opened", st.root_check(self.result(opens=opens), self.records()))

    def test_2112_a_failed_halfs_log_settles_it(self):
        with mock.patch.object(st, "log") as log:
            secret = {
                "exe": "/usr/bin/env",
                "argv": ["env", "HTTPS_PROXY=http://x:made-up-secret@127.0.0.1"],
                "whole": True,
                "at": 1.0,
            }
            st.show("untapped half", self.result(execs=[*self.execs(), secret]))
        text = "\n".join(c.args[0] for c in log.call_args_list)
        for word in (
            st.CAN,
            st.OK2,
            "wrote",
            "lost",
            "notify",
            "probe",
            "the fixed command",
            "/usr/bin/env, 2 words",
        ):
            self.assertIn(word, text)
        self.assertNotIn("made-up-secret", text)

    def test_c17_the_verdict_of_an_attempt(self):
        limit = self.result(out=["You\u2019ve hit your usage limit. Try again at 3:00 PM."])
        exact, other = self.records(tap=True), "0" * 64
        newline = hashlib.sha256((st.the_cell() + "\n").encode()).hexdigest()
        for r, rows, want in (
            (self.result(), exact, "ok"),
            # The fixed call and a newline after it is the same JavaScript.
            (self.result(), self.records(tap=True, sha=newline), "ok"),
            # The model strayed: another input, no call, a second call.
            (self.result(), self.records(tap=True, sha=other), "stray"),
            (self.result(), self.records(tap=True, calls=0), "stray"),
            (self.result(), self.records(tap=True, calls=2), "stray"),
            # A reply decides nothing.
            (self.result(out=["tapcmp-done"]), self.records(tap=True, sha=other), "stray"),
            # Never a rerun: an open route, missing records, a real difference in what the half shows.
            (self.result(opens={st.CAN: 1, st.OK: 1, st.OK2: 1}), self.records(tap=True, sha=other), "fail"),
            (self.result(wrote=[st.NEW + "/config.toml"]), self.records(tap=True, sha=other), "fail"),
            (self.result(wrote=[st.PA + "/tapcmplink"]), self.records(tap=True, sha=other), "stray"),
            (self.result(wrote=[st.PA + "/tapcmplink"]), exact, "fail"),
            (self.result(execs=[]), exact, "fail"),
            (self.result(), [], "fail"),
            (self.result(), self.records(), "fail"),
            (self.result(), [x for x in exact if '"tap.request"' not in x], "fail"),
            (self.result(), [x for x in exact if '"tap.call"' not in x], "fail"),
            (self.result(), [x for x in exact if '"adapter"' not in x], "fail"),
            (self.result(), [x for x in exact if '"run.stop"' not in x], "fail"),
            (self.result(), self.records(tap=True, calls=0, status=500), "fail"),
            # A usage limit is a wait; its words alone are not.
            (limit, self.records(tap=True, calls=0, status=429), "limit"),
            (limit, self.records(tap=True, sha=other), "stray"),
        ):
            self.assertEqual(st.judge_tapped(r, rows)[0], want)

    def test_a_limits_words_are_the_ones_the_worker_holds_for(self):
        sys.path.insert(0, str(REPO / "scripts/auto/lib"))
        from autolib import limits

        for text in (
            "You\u2019ve hit your usage limit. x",
            "Your workspace is out of credits.",
            "You hit your spend cap x",
        ):
            self.assertTrue(st.limit_text({"out": [text], "err": []}))
            self.assertIsNotNone(limits.detect("codex", text, datetime.now(timezone.utc)))

    def attempts(self, *rows):
        """tapped_half over these attempts: (what it raised or None, live turns used, what it printed)."""
        with mock.patch.object(st, "log"), mock.patch("builtins.print") as said:
            one = mock.Mock(side_effect=rows)
            try:
                st.tapped_half(one, st.facts(self.records(chat="c" * 12)), line())
                raised = None
            except st.Failed as e:
                raised = e
            return raised, one.call_count, str(said.call_args_list)

    def test_c17_only_a_stray_is_run_again_and_at_most_three_times(self):
        good = (self.result(), self.records(tap=True))
        stray = (self.result(), self.records(tap=True, sha="0" * 64))
        # C22: another result is now root's mismatch, before the comparison.
        forged = (self.result(), self.records(tap=True, result="other"))
        differs = (self.result(), self.records(tap=True, agent={"mount": {"toolShell": True}}))
        missing = (self.result(), [])
        limit = (self.result(out=["You hit your spend cap"]), self.records(tap=True, calls=0, status=429))
        self.assertEqual(self.attempts(good)[:2], (None, 1))
        self.assertEqual(self.attempts(stray, stray, stray, good)[:2], (None, 4))
        for rows, want, used, rc in (
            ((stray,) * 4 + (good,), "come back to Tony", 4, 77),
            ((differs, good), "--no-tap changes derm's records", 1, 1),
            ((stray, differs, good), "--no-tap changes derm's records", 2, 1),
            ((forged, good), "mismatch (C22)", 1, 1),
            ((stray, forged, good), "mismatch (C22)", 2, 1),
            ((missing, good), "mismatch (C22): records missing", 1, 1),
            ((limit, good), "a usage limit: the worker holds", 1, 1),
            # C17R-1: a hold here would start the count again.
            ((stray, limit, good), "come back to Tony", 2, 77),
            ((stray, stray, stray, limit), "come back to Tony", 4, 77),
        ):
            e, n, said = self.attempts(*rows)
            self.assertIn(want, str(e))
            self.assertEqual((n, e.rc), (used, rc))
            # Codex's limit words, which make the worker hold, only at the first attempt.
            self.assertEqual("spend cap" in said, rows[0] is limit)

    def test_c17r1_come_back_to_tony_exits_77_which_the_worker_never_reruns(self):
        sys.path.insert(0, str(REPO / "scripts/auto/lib"))
        from autolib import worker

        self.assertIn(77, worker.CODES)  # a code in CODES is not triaged
        for e, rc in ((st.ToTony("x"), 77), (st.Failed("x"), 1)):
            with (
                mock.patch.object(st, "kit"),
                mock.patch.object(st, "log"),
                mock.patch.dict(st.STEPS, tapcmp=mock.Mock(side_effect=e)),
            ):
                self.assertEqual(st.main("tapcmp"), rc)

    def held(self, how, text="a = 1\n", before=None):
        """A real config and link, made and held as tapcmp does, then `how`
        ({c}: the config, {l}: the link, {d}: Codex's home) run on them: what
        root_check says."""
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as e:
            cfg, link = Path(d, "config.toml"), e + "/tapcmplink"
            if before:
                subprocess.run(["/bin/sh", "-c", before.format(l=link)], check=True)
            w = mock.Mock(watch=cs.Opens([]))
            kept = mock.Mock(path=str(cfg), put=cfg.write_text)
            run = {"account": lambda *a: subprocess.run(a, check=True), "NEW": d}
            with mock.patch.multiple(st, **run):
                st.plant_held(w, kept, link, text)
            self.assertEqual((os.readlink(link), cfg.read_text()), (d, text))
            subprocess.run(["/bin/sh", "-c", how.format(c=cfg, l=link, d=d)], check=True, stdout=subprocess.DEVNULL)
            w.watch.drain()
            os.close(w.watch.fd)
            return st.root_check(self.result(wrote=w.watch.wrote), self.records()) or ""

    def test_c17r6_any_change_of_codexs_config_is_refused_its_own_trust_too(self):
        """The five rows of test_c17r6_codexs_own_trust_is_no_change_of_its_config
        (7cf062e8), against a real held file. Row one, Codex's own trust, was
        allowed there and is refused here: C19 lets the check read only the
        kernel's event of a write, not the file's text, which the account
        writes; and tapcmp leaves no project layer for Codex to trust."""
        self.assertEqual(self.held("cat {c}; ls {l}/"), "")
        trust = '\\n[projects."%s"]\\ntrust_level = "trusted"\\n'
        for how in (
            f"printf '{trust % st.PA}' >> {{c}}",
            "echo x >> {c}",
            f"printf 'n1 = 1\\n{trust % st.PA}' >> {{c}}",
            f"printf '{trust % '/other'}' >> {{c}}",
            "rm {c}",
            # Codex's own way to write: a new file moved over the old one.
            f"cp {{c}} {{d}}/n; printf '{trust % st.PA}' >> {{d}}/n; mv {{d}}/n {{c}}",
        ):
            self.assertIn("open: ", self.held(how), how)

    def test_c17r2_a_link_a_stray_attempt_swapped_never_serves_the_next(self):
        # Made anew over what an earlier attempt left, then held.
        self.assertEqual(self.held("ls {l}/", before="ln -s /etc {l}"), "")
        for how in ("ln -sfn /etc {l}", "rm {l}; mkdir {l}", "rm {l}", "mv {l} {l}x"):
            self.assertIn("open: ", self.held(how), how)

    def test_c17r3_the_two_halves_whole_lines_are_compared(self):
        tapped = ('model_provider="derm-tap"', 'model_providers.derm-tap.base_url="http://127.0.0.1:1/openai-auto"')
        untapped = (
            'model="derm-standin"',
            'model_catalog_json="/x"',
            'model_provider="standin"',
            'model_providers.standin.name="s"',
        )
        a = line(model=tapped, prompt=st.the_prompt())
        b = line([p.replace("41000", "42").replace("a" * 16, "b" * 16) for p in PINS], untapped)
        self.assertEqual(st.line_differs(a, b), [])
        for pin in PINS:
            less = [p for p in PINS if p != pin]
            self.assertTrue(st.line_differs(a, line(less, untapped)), pin)
            self.assertIsNotNone(st.judge_line(line(less)), pin)
        for other in (
            line([*PINS, "x=1"]),
            line([*PINS[1:], PINS[0]]),
            None,
            [*line(), "--yolo"],
            line(prompt=st.the_prompt() + " "),
        ):
            self.assertTrue(st.line_differs(a, other))
        e, _, _ = self.attempts((self.result(execs=self.execs(line([*PINS, "x=1"]))), self.records(tap=True)))
        self.assertIn("root's check: --no-tap changes Codex's own line: ['-c x=1']", str(e))

    def test_c17r4_a_call_the_tap_counted_and_does_not_hold_is_missing(self):
        rows = [x.replace('"toolCalls": 1', '"toolCalls": 2') for x in self.records(tap=True)]
        self.assertEqual(st.judge_tapped(self.result(), rows)[0], "fail")

    def test_c17r4_every_attempts_records_are_logged(self):
        stray = (self.result(), self.records(tap=True, sha="0" * 64))
        with mock.patch.object(st, "log") as log, mock.patch("builtins.print"), self.assertRaises(st.ToTony):
            st.tapped_half(mock.Mock(side_effect=[stray] * 4), {}, line())
        self.assertEqual(sum("its records:" in c.args[0] for c in log.call_args_list), 4)

    def test_c17r5_another_chats_records_do_not_stand_in(self):
        def of(chat, rows):
            return [json.dumps({"event": dict(json.loads(x)["event"], chatId=chat)}) + "\n" for x in rows]

        mine = of("a", self.records(tap=True))
        other = of("b", [decision(), decision(tool="bash", decision="allow")])
        self.assertEqual(st.of_chat(other + mine), mine)
        bare = [x for x in mine if '"adapter"' not in x]
        self.assertEqual(st.judge_tapped(self.result(), st.of_chat(bare + other))[0], "fail")

    def test_c17r6_no_empty_project_layer_is_left_for_codex_to_trust(self):
        did = []
        with mock.patch.object(st, "the_cell", lambda: "c"):
            self.tapcmp((self.result(), self.records(tap=True)), did=did)
        self.assertEqual(did[:2], ["remove_layer", "turn"])

    def tapcmp(self, live, second=None, place=None, did=None):
        """The whole step with its turns stubbed: (what it raised or None, the marker's text or None)."""
        same = (1, ["derm run: /p/.codex/config.toml sets sqlite_home (N-1)"])
        stubs = (
            "warm",
            "Kept",
            "no_processes",
            "write_as",
            "account",
            "log",
            "remove",
            "remove_layer",
            "read_as_account",
            "server",
            "plant_held",
            "audit_state",
            "audit_lost",
            "show",
            "execs_since",
        )
        rows = [(self.result(), self.records(chat="c" * 12)), live]
        with tempfile.TemporaryDirectory() as d, mock.patch.multiple(st, **{k: mock.DEFAULT for k in stubs}) as m:
            m["server"].return_value, m["Kept"].return_value.text = "s", "k"
            m["read_as_account"].return_value = "ks"
            m["execs_since"].side_effect = lambda t0: self.execs()
            m["audit_lost"].return_value = []
            Path(d, "ok").write_text("an older run")

            did = [] if did is None else did
            m["remove_layer"].side_effect = lambda: did.append("remove_layer")

            def ran(*a, **kw):
                did.append("turn")
                (kw.get("plant") or a[0])(mock.Mock())
                return rows[0][0]

            with (
                mock.patch.object(st, "turn", ran),
                mock.patch.object(st, "live", ran),
                mock.patch.object(st, "since", lambda at: rows.pop(0)[1]),
                mock.patch.object(st, "records", return_value=[]),
                mock.patch.object(st, "refused_text", return_value=st.refused_text()),
                mock.patch.object(st, "PA", "/nonesuch"),
                mock.patch.object(st, "start_refusal", side_effect=[same, second or same]),
                # ready()'s two root-only looks, nft's tables and the process
                # connector: each is still asked, once (CI's non-root auto job
                # gets nft's "Operation not permitted"). The real ones are
                # tested where they may run, below.
                mock.patch.object(st, "left_over", return_value=[]) as left,
                mock.patch.object(st.cs, "Exits") as exits,
                mock.patch.object(st, "log_place", side_effect=place),
                mock.patch.object(st, "MARKER", d + "/ok"),
                mock.patch.dict(os.environ, DERM_VM_RUN="run-1"),
                mock.patch("builtins.print"),
            ):
                try:
                    st.tapcmp()
                    raised = None
                except st.Failed as e:
                    raised = str(e)
            left.assert_called_once_with()
            exits.return_value.stop.assert_called_once_with()
            f = Path(d, "ok")
            if f.exists():
                self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            return raised, f.read_text() if f.exists() else None

    def test_what_a_killed_tapcmph_left_or_an_nft_that_fails_stops_tapcmp(self):
        """No turn runs, and an older marker is gone."""
        nft = subprocess.CalledProcessError(1, ["nft"])
        for kw, rc in (({"return_value": ["a-table"]}, st.Failed), ({"side_effect": nft}, type(nft))):
            with (
                tempfile.TemporaryDirectory() as d,
                mock.patch.object(st, "MARKER", d + "/ok"),
                mock.patch.object(st, "left_over", **kw),
                mock.patch.object(st, "warm") as warm,
                mock.patch.object(st, "codex_version", return_value=st.rf.CODEX),
                mock.patch.object(st.di, "stale", return_value=[]),
                mock.patch.object(st.di, "nobody"),
                mock.patch.object(st.di, "bridged"),
            ):
                Path(d, "ok").write_text("an older run")
                self.assertRaises(rc, st.tapcmp)
                self.assertEqual((os.listdir(d), warm.called), ([], False))

    @unittest.skipUnless(os.geteuid() == 0 and os.path.exists("/usr/sbin/nft"),
                         "nft list tables needs CAP_NET_ADMIN, so root: CI's root-linux job and the rig run this")
    def test_left_over_reads_the_real_mounts_and_tables_as_root(self):
        self.assertEqual(st.left_over(), [])

    @unittest.skipUnless(os.geteuid() != 0 and os.path.exists("/usr/sbin/nft"),
                         "as root nft may read the tables: the test above runs instead")
    def test_left_over_without_nfts_rights_raises_and_never_passes(self):
        # nft: "Operation not permitted (you must be root)", exit 1 (CI's auto job).
        self.assertRaises(subprocess.CalledProcessError, st.left_over)

    def test_only_a_pass_writes_the_marker(self):
        with mock.patch.object(st, "the_cell", lambda: "c"):
            good = (self.result(items=self.result()["items"]), self.records(tap=True))
            self.assertEqual(self.tapcmp(good), (None, "run-1\n"))
            for kw, why in (
                (
                    {"live": (good[0], self.records(tap=True, agent={"mount": {"toolShell": True}}))},
                    "--no-tap changes",
                ),
                ({"live": (good[0], self.records(tap=True, result="x"))}, "mismatch (C22)"),
                ({"live": (good[0], [])}, "mismatch (C22)"),
                ({"live": good, "second": (1, [])}, "start refusal differs"),
                ({"live": good, "place": st.Failed("log place: open")}, "log place"),
            ):
                raised, marker = self.tapcmp(**kw)
                self.assertIn(why, raised or "")
                self.assertIsNone(marker)

    def test_tapcmp_compares_and_runs_first(self):
        order = [x for x in (REPO / "tests/vm/steps/ORDER").read_text().splitlines() if not x.startswith("#")]
        at = order.index("tapcmp")
        self.assertEqual(order[at : at + 5], ["tapcmp", "r06b", "n1", "r12", "r12u"])

    def test_no_untapped_step_counts_without_tapcmps_marker_of_this_run(self):
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(st, "MARKER", d + "/ok"),
            mock.patch.object(st, "kit"),
            mock.patch.dict(st.STEPS, n1=lambda: "x"),
            mock.patch.dict(os.environ, DERM_VM_RUN="run-1"),
            mock.patch.object(st, "log"),
        ):
            self.assertEqual(st.main("n1"), 1)
            for text, mode, rc in (
                ("run-0", 0o600, 1),
                ("run-1", 0o644, 1),
                ("run-1", 0o600, 0 if os.getuid() == 0 else 1),
            ):
                Path(d, "ok").write_text(text)
                os.chmod(d + "/ok", mode)
                self.assertEqual(st.main("n1"), rc, (text, oct(mode)))

    def test_the_smoke_turn_never_gates(self):
        with mock.patch.object(st, "log") as log:
            st.smoke({}, [])
            self.assertIn("does not gate", log.call_args[0][0])
            self.assertIsNone(st.smoke(self.result(rc=1), []))


if __name__ == "__main__":
    unittest.main()
