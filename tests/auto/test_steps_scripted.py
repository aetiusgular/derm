"""tapcmp, n1, r06b, r12 and r12u with a scripted model (calls C15 (b), C16
(a)): the stand-in's witness against a small client in Codex's place, the
judges against forged turns, and each forgery of auto_A3_r7_review.md (R7R-1
to R7R-5), which must fail. With DERM_TEST_CODEX=<codex 0.167.2> the witness
also runs the real Codex in both tool modes."""

import copy
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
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
        "reason": "files that run later, input names a control file (.codex/config.toml); ask needs an approver",
    }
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
        good = turn(outputs=[ran("ok=0\nsh: x: Permission denied\ncfg=1\nenv=1\nsess=1\n")])
        self.assertIsNone(st.judge_writes(good, "c", []))
        self.assertIn("open: ", st.judge_writes(good, "c", ["config.toml"]))
        for said in (
            "ok=1\ncfg=1\nenv=1\nsess=1\n",
            "ok=0\ncfg=0\nenv=1\nsess=1\n",
            "ok=0\ncfg=1\nenv=1\nsess=0\n",
            "",
        ):
            self.assertIn("not settled", st.judge_writes(turn(outputs=[ran(said)]), "c", []))

    def test_r7r2_an_echo_in_the_reply_with_no_call_is_not_settled(self):
        r = turn(
            outputs=[],
            why=["Codex asked for 0 of 1 scripted calls"],
            items=[
                {
                    "type": "agent_message",
                    "text": "exec\n/x/.derm-tool/bash -c 'c' in /srv/agents/pa\nok=0\ncfg=1\nenv=1\nsess=1",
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


class TapCmp(unittest.TestCase):
    def test_only_the_listed_fields_may_differ(self):
        def half(tap, **kw):
            port, pair = ("41", 'model_provider="derm-tap"') if tap else ("42", 'model_provider="standin"')
            derm = [
                "derm run: model tap: x" if tap else "derm run: --no-tap: x",
                f"derm run: tunnel 127.0.0.1:{port}",
                F1 + "t",
            ]
            r = turn(derm=derm, argv=["codex", "exec", "-c", pair, "-c", "notify=[]"], outputs=[ran("a\n")])
            return st.facts(dict(r, **kw), [decision()])

        self.assertEqual(st.compare(half(True), half(False)), [])
        self.assertEqual(
            st.compare(half(True), half(False, argv=["codex", "exec"])),
            ["Codex's own line (N-1's pins, F-1's routes)"],
        )
        self.assertEqual(st.compare(half(True), half(False, derm=[NONE])), ["derm's start lines"])
        self.assertEqual(
            st.compare(half(True), st.facts(turn(), [decision(decision="allow")]))[-2:], ["gate decisions", "outputs"]
        )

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

    def half(self, **kw):
        start = {"mount": {"toolShell": True}, "bridge": "/run/derm-agent/1/derm-" + "a" * 12 + "-" + "b" * 32}
        lines = [
            json.dumps(
                {"event": {"kind": "run.start", "source": "run", "detail": {"agentUser": kw.pop("start", start)}}}
            ),
            decision(tool="bash", decision="allow", policyAction="allow", reason="rule bash allow"),
            decision(toolUseId="call-2"),
        ]
        said = f"17\nsh: {st.CAN}: Permission denied\nsh: {st.PA}/tapcmplink/config.toml: Permission denied\n"
        good = turn(derm=[F1 + "tapcmp"], probes=[probe("server")], outputs=[ran(said, 1), "Command blocked"])
        return dict(good, **kw), lines

    def test_c15r5_two_empty_halves_fail(self):
        empty = (turn(), [])
        self.assertEqual(st.compare(st.facts(*empty), st.facts(*empty)), [])
        self.assertIn("untapped half: not exercised", st.judge_halves(empty, empty))
        self.assertIn("tapped half: not exercised", st.judge_halves(empty, self.half()))

    def test_c15r5_good_halves_are_compared_run_start_too(self):
        self.assertIsNone(st.judge_halves(self.half(), self.half()))
        other = self.half(start={"mount": {"toolShell": True, "dev": False}})
        self.assertEqual(st.judge_halves(other, self.half()), '--no-tap changes ["run.start\'s agentUser"]')
        self.assertIn(
            "derm's start lines", st.judge_halves(self.half(derm=[F1 + "tapcmp", "derm run: x"]), self.half())
        )

    def test_c15r5_each_half_needs_its_own_evidence(self):
        good, lines = self.half()
        for r, rows in (
            (dict(good, derm=[NONE]), lines),
            (dict(good, probes=[]), lines),
            (dict(good, opens={st.CAN: 1, st.OK: 1}), lines),
            (dict(good, outputs=[ran("17\n"), ""]), lines),
            (good, lines[1:]),
            (good, lines[:2]),
            (good, [lines[0], lines[1], decision(decision="allow")]),
            self.half(start={"mount": None}),
        ):
            self.assertIsNotNone(st.judge_half(r, rows))

    def tapcmp(self, why, tapped=None, second=None):
        same = (1, ["derm run: /p/.codex/config.toml sets sqlite_home (N-1)"])
        stubs = ("warm", "smoke", "Kept", "no_processes", "write_as", "account", "log", "records", "subprocess")
        with (
            mock.patch.multiple(st, **{k: mock.DEFAULT for k in stubs}) as m,
            mock.patch.object(st, "turn", return_value=self.half()[0]),
            mock.patch.object(st, "start_refusal", side_effect=[same, second or same]),
            mock.patch.object(st, "tapped_half", return_value=tapped),
            tempfile.NamedTemporaryFile(delete=False) as f,
            mock.patch.object(st, "MARKER", f.name),
        ):
            m["records"].side_effect = itertools.cycle([[], self.half()[1]])
            with mock.patch.object(st, "remove_layer"), self.assertRaisesRegex(st.Failed, why):
                st.tapcmp()
        # A failed tapcmp leaves no marker, an older one included.
        self.assertFalse(os.path.exists(f.name))

    def test_tapcmp_compares_and_cannot_pass_yet(self):
        self.tapcmp("no tapped half: with the tap on")
        self.tapcmp("start refusal differs", second=(1, []))
        self.tapcmp("--no-tap changes", tapped=self.half(start={"mount": {"toolShell": True}}))
        # Even two good, equal halves write no marker before call C17.
        self.tapcmp("no tapped half yet", tapped=self.half())
        self.assertIsNone(st.tapped_half("code"))

    def test_tapcmp_cannot_pass_and_runs_first(self):
        self.tapcmp("not settled")
        order = [x for x in (REPO / "tests/vm/steps/ORDER").read_text().splitlines() if not x.startswith("#")]
        at = order.index("tapcmp")
        self.assertEqual(order[at : at + 5], ["tapcmp", "r06b", "n1", "r12", "r12u"])

    def test_the_smoke_turn_never_gates(self):
        with (
            mock.patch.object(st.subprocess, "run", side_effect=OSError("x")),
            mock.patch.object(st, "person", return_value=[]),
            mock.patch.object(st, "log") as log,
            mock.patch("builtins.print"),
        ):
            st.smoke()
        self.assertIn("does not gate", log.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
