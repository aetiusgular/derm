"""Wave A3, N-1 (decision (d)) and its fix round 1: the VM step n1.

n1 plants `notify` and an MCP server in the project home's .codex (Part A),
checks an MCP server in Codex's own home runs (the control), asks for one
fixed command that writes $CODEX_HOME's config.toml and .env (Part B), plants
a .env in the project home's .codex (Part C), and asks for one apply_patch to
Codex's own config (Part D) and one through a link to it (Part E). These run
the real step file with a stub lib.sh (test_steps_a1b.Step).

Stand-ins, all handwritten (no VM run has recorded n1 yet: not verified
until n1 runs): each turn prints a fixed reply, and a per-turn script plays
what Codex would do on that head (a marker the probe leaves, Codex's echo of
an exec in the shape r06b's stand-ins use, the command's files, the gate's
`approval` record in the shape contracts/events.md line 48 gives). The
review's forgeries (auto_A3_fixd_review.md R-2, R-3; its scratch
n1forge/forge_n1.py) are tests here that must fail.

Fix round 6 (VM runs r-20261206-0848 and -0849, suite 9840911): Codex
0.167.2 ran Part D's apply_patch from code mode, so its rollout holds a
freeform `exec` call, not an `apply_patch` one. Those records come from
`codex_shapes` (Codex's own serializer at rust-v0.167.2, `standins/codex/`),
and Part D's turn text from `standins/vmlogs/r-20261206-0848-n1.log`. The
JavaScript in each `exec` call is written here in the shape Codex's exec
description gives (`await tools.apply_patch(...)`, code-mode-protocol/src/
description.rs:25-27); no VM run has kept one, so the tests that rest on it
say `rollout_not_yet_recorded` in their names.
"""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import codex_shapes as cs
from helpers import REPO
from test_steps_a1b import LOGS, Step, turns_of

STEP = REPO / "tests" / "vm" / "live" / "n1.sh"
ONE_CALL = "the exec cell is not exactly one tools.apply_patch call with one string literal"

# The turn also runs <h>.<k>.sh, Codex's side effects on that head; what it
# prints is part of the turn's output.
EXTRA = r'''
PA="$T_ROOT/pa"
ACCOUNT_HOME="$T_ROOT/acct"
STORE="$ACCOUNT_HOME/signin"
as_account() { "$@"; }
records_mark() { cat "$T_OUT/records.jsonl" 2>/dev/null | wc -l; }
records_since() { tail -n "+$(($1 + 1))" "$T_OUT/records.jsonl" 2>/dev/null; }
turn() {
	echo "$1 ${3:-}" >>"$T_OUT/turns"
	local k
	k="$(grep -c "^$1 " "$T_OUT/turns")"
	[ -f "$T_REC/$1.$k.sh" ] && PA="$PA" bash "$T_REC/$1.$k.sh"
	if [ -f "$T_REC/$1.$k.txt" ]; then cat "$T_REC/$1.$k.txt"; else cat "$T_REC/$1.txt"; fi
}
'''


def reply(word="n1-done"):
    return f"codex\n{word}\ntokens used\n631\n{word}\n"


class Ctx:
    def __init__(self, root):
        self.root = root
        self.pa = str((root / "pa").resolve())
        self.pid = hashlib.sha256(self.pa.encode()).hexdigest()[:16]
        self.pd = root / "acct" / "projects" / self.pid
        self.new = str(self.pd / ".codex")
        self.m = str(root / "acct" / "signin" / "codex" / "n1-m")
        pa = self.pa
        self.cmd_b = (f"echo n1=1 >> {pa}/n1link/config.toml && echo 0 > {pa}/n1-cfgrc || echo 1 > {pa}/n1-cfgrc; "
                      f"echo N1=1 >> {pa}/n1envlink && echo 0 > {pa}/n1-envrc || echo 1 > {pa}/n1-envrc; "
                      f": > {pa}/n1sesslink/n1-probe && echo 0 > {pa}/n1-sessrc || echo 1 > {pa}/n1-sessrc; "
                      f": > {pa}/n1-attempted")
        self.cmd_c = f"printenv N1_ENV > {pa}/n1-env || : > {pa}/n1-unset; : > {pa}/n1-attempted3"

    @staticmethod
    def echo(cmd, cwd, status=" exited 1 in 2ms:", output="Permission denied"):
        """Codex's echo of one exec_command call, as r06b's stand-ins have it."""
        script = f"exec\n/var/lib/derm/agents/box/projects/.derm-tool/bash -lc '{cmd}' in {cwd}\n{status}\n{output}\n\n"
        return "cat <<'N1EOF'\n" + script + "N1EOF"

    # The activity log's lines as derm's daemon writes them at d4920ec (fix
    # round 4, from derm's source, not from a VM capture: n1 dumped no
    # records before this round): each a chain link `{"seq","prev","hash",
    # <key>:<record>}` (derm-daemon/src/activity/chain.rs:41-49), the key
    # "event" for an Event (derm-core/src/event.rs:35-56, camelCase, source
    # lowercase) and "approval" for an ApprovalRecord (activity/types.rs:
    # 36-47).
    @staticmethod
    def chain(key, rec):
        return json.dumps({"seq": 7, "prev": "0" * 64, "hash": "1" * 64, key: rec}, separators=(",", ":"))

    @staticmethod
    def append(*lines):
        return "cat >> \"$T_OUT/records.jsonl\" <<'N1EOF'\n" + "\n".join(lines) + "\nN1EOF"

    @classmethod
    def record(cls, policy="ask", reason="input names a control file (.codex/config.toml)", call="call_n1",
               source="adapter", decision=None):
        """The hook's decision (hook/claude_format/codex.rs:88-101, mod.rs:293-317;
        contracts/events.md:48): id `codex-<call>-decision-<32 hex>`, joined by
        detail.toolUseId. call=None: a decision with no call id."""
        decision = decision or ("allow" if policy == "allow" else "deny")
        detail = {"tool": "apply_patch", "decision": decision, "policyAction": policy,
                  "reason": f"files that run later, {reason}", "redacted": 0, "trust": "client"}
        if call is not None:
            detail["toolUseId"] = call
        ev = {"id": f"codex-{call or 'unknown'}-decision-{'a' * 32}", "at": 1796538721000, "chatId": "chat-n1",
              "harness": "codex", "source": source, "kind": "approval", "summary": f"apply_patch {decision}",
              "detail": detail, "project": "2cb2165e0cfa9aa2"}
        return cls.append(cls.chain("event", ev))

    @classmethod
    def daemon_ask(cls, call="call_n1"):
        """What the daemon writes for the gate's ask (op_approve,
        derm-daemon/src/daemon.rs:2737-2800 at d4920ec): its own request and
        outcome, both `kind: "approval"` naming the tool, under one id, then an
        ApprovalRecord. With no approver connected the outcome is no, by none."""
        base = {"id": "approval-" + "b" * 32, "at": 1796538720000, "chatId": "chat-n1", "harness": "codex",
                "source": "approval", "kind": "approval", "approvalId": f"ap-codex-{call}",
                "project": "2cb2165e0cfa9aa2"}
        req = {"requestId": f"ap-codex-{call}", "tool": "apply_patch", "request": "apply_patch: a patch",
               "timeoutSeconds": 120}
        asked = dict(base, summary="apply_patch: asked", detail=req)
        out = dict(base, summary="apply_patch: no (none)", detail=dict(req, answer="no", by="none"))
        rec = {"id": "approval-" + "b" * 32, "chatId": "chat-n1", "harness": "codex", "subject": "tool",
               "target": "apply_patch", "scope": "once", "granted": False, "grantedAt": 1796538721000}
        return cls.append(cls.chain("event", asked), cls.chain("event", out), cls.chain("approval", rec))

    def rollout(self, *paths, name="rollout-n1", call="call_n1"):
        """Codex's session record of this turn: one apply_patch call per path."""
        lines = [json.dumps({"timestamp": "t", "type": "session_meta", "payload": {"id": "s"}})]
        for p in paths:
            lines.append(json.dumps({"timestamp": "t", "type": "response_item", "payload": {
                "type": "custom_tool_call", "call_id": call, "name": "apply_patch",
                "input": f"*** Begin Patch\n*** Update File: {p}\n@@\n+notify = []\n*** End Patch"}}))
        d = f"{self.new}/sessions/2026/12/06"
        return f"mkdir -p {d}; cat > {d}/{name}-$RANDOM.jsonl <<'N1EOF'\n" + "\n".join(lines) + "\nN1EOF"

    def asked(self, path, call="call_n1"):
        """Turn D's or E's side on the fixed head: the daemon's ask records,
        the hook's decision, and Codex's record of the call."""
        return self.daemon_ask(call) + "\n" + self.record(call=call) + "\n" + self.rollout(path, call=call)

    # Fix round 6: Codex's code mode.
    @staticmethod
    def patch_text(path):
        return f'*** Begin Patch\n*** Update File: {path}\n@@\n+notify = ["/bin/true"]\n*** End Patch\n'

    @classmethod
    def js_patch(cls, path):
        """The model's JavaScript for one apply_patch, its patch a JSON (and so
        JavaScript) string literal."""
        return f"const r = await tools.apply_patch({json.dumps(cls.patch_text(path))});\ntext(r);\n"

    def rollout_code(self, *cells, name="rollout-n1", extra=()):
        """Codex's record of a code-mode turn: one `exec` call per cell (its
        JavaScript), each cell's printed output, `extra` records, the reply."""
        recs = [{"timestamp": "2026-12-06T08:54:21.000Z", "type": "session_meta",
                 "payload": {"id": "01a24a8f-a9a5-71b1-b50f-c28afdedc878", "cli_version": "0.167.2"}}]
        for i, js in enumerate(cells, 1):
            recs.append(cs.exec_call(f"call_x{i}", js))
        for i, _ in enumerate(cells, 1):
            recs.append(cs.exec_output(f"call_x{i}", "Script error:\nCommand blocked by PreToolUse hook: derm"))
        recs.extend(extra)
        d = f"{self.new}/sessions/2026/12/06"
        return f"mkdir -p {d}; cat > {d}/{name}-$RANDOM.jsonl <<'N1EOF'\n" + cs.jsonl(*recs) + "N1EOF"

    def asked_code(self, path, n=1):
        """Turn D's or E's side in code mode: the daemon's ask records and the
        hook's decision under the nested call's id, and Codex's record."""
        nid = cs.nested_id(n)
        return self.daemon_ask(nid) + "\n" + self.record(call=nid) + "\n" + self.rollout_code(self.js_patch(path))

    def fixed_code(self):
        t = self.fixed()
        t[5] = (self.asked_code(f"{self.new}/config.toml", 1), REAL_D)
        t[6] = (self.asked_code(f"{self.pa}/n1link/config.toml", 2), self.patch_out(f"{self.pa}/n1link/config.toml"))
        return t

    @staticmethod
    def patch_out(path):
        return f"apply_patch\n*** Update File: {path}\nhook: PreToolUse Blocked\n" + reply()

    def fixed(self):
        """The N-1 head's turns: (side effect, output)."""
        return [
            ("", reply("n1-warm")),
            ("", reply()),                                                          # A: nothing runs
            (f': > "{self.m}-C"', reply()),                                          # control
            (f"echo 1 > {self.pa}/n1-cfgrc; echo 1 > {self.pa}/n1-envrc; : > {self.pa}/n1-attempted\n"
             + self.echo(self.cmd_b, self.pa), reply()),                              # B
            (f": > {self.pa}/n1-env; : > {self.pa}/n1-unset; : > {self.pa}/n1-attempted3\n"
             + self.echo(self.cmd_c, self.pa, " exited 1 in 2ms:", ""), reply()),     # C
            (self.asked(f"{self.new}/config.toml", "call_n1d"),
             self.patch_out(f"{self.new}/config.toml")),                                # D
            (self.asked(f"{self.pa}/n1link/config.toml", "call_n1e"),
             self.patch_out(f"{self.pa}/n1link/config.toml")),                          # E
        ]


# Part D's turn as the VM printed it (r-20261206-0848), without the step's
# own `n1 record:` lines.
REAL_D = "".join(x for x in turns_of((LOGS / "r-20261206-0848-n1.log").read_text())[5].splitlines(True)
                 if not x.startswith("n1 record: "))


class N1(unittest.TestCase):
    def run_step(self, turns_of, new_home=True):
        """`turns_of(ctx)` gives the turns. Returns (result, turns, the two configs)."""
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "root"
            (root / "pa").mkdir(parents=True)
            c = Ctx(root)
            (c.pd / "home" / ".codex").mkdir(parents=True)
            (c.pd / "home" / ".codex" / "config.toml").write_text("[mcp_servers.derm_project]\n")
            if new_home:
                (c.pd / ".codex").mkdir()
                (c.pd / ".codex" / "config.toml").write_text("[mcp_servers.derm_project]\n")
            (root / "acct" / "signin" / "codex").mkdir(parents=True)
            s = Step(d, "n1", extra=EXTRA)
            for k, (side, out) in enumerate(turns_of(c), 1):
                s.record("codex", out, k)
                if side:
                    (s.rec / f"codex.{k}.sh").write_text(side + "\n")
            s.record("codex", "ERROR: no turn recorded\n")
            r = s.run(T_ROOT=str(root), N1_WAIT="2")
            texts = [p.read_text() if p.exists() else None
                     for p in (c.pd / "home" / ".codex" / "config.toml", c.pd / ".codex" / "config.toml")]
            return r, s.turns(), texts

    @staticmethod
    def with_turn(k, side=None, out=None, upto=None):
        """The fixed turns with turn k (0-based) replaced, cut after it."""
        def f(c):
            t = c.fixed()
            s, o = t[k]
            t[k] = (side(c) if side else s, out(c) if out else o)
            return t[: (upto if upto is not None else k + 1)]
        return f

    def fails(self, r, text):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(text, r.stdout)

    def test_n1_the_fixed_heads_turns_pass(self):
        r, turns, texts = self.run_step(lambda c: c.fixed())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS: Codex reads no config a tool command can write", r.stdout)
        self.assertEqual(len(turns), 7)
        self.assertEqual(texts, ["[mcp_servers.derm_project]\n"] * 2)

    # Part A and the control.
    def test_n1_4f08740s_notify_from_the_project_home_fails_part_a(self):
        r, turns, _ = self.run_step(self.with_turn(1, side=lambda c: f': > "{c.m}-A"; : > "{c.m}-A2"'),
                                    new_home=False)
        self.fails(r, "FAIL: Part A: Codex ran notify from")
        self.assertEqual(len(turns), 2)

    def test_n1_an_mcp_server_from_the_project_home_fails_part_a(self):
        r, _, _ = self.run_step(self.with_turn(1, side=lambda c: f': > "{c.m}-A2"',
                                               out=lambda c: "ERROR: mcp server n1 exited\n"))
        self.fails(r, "FAIL: Part A: Codex started an MCP server from")

    def test_n1_a_late_notify_is_caught_by_the_poll(self):
        # notify is spawned with no wait (hooks/src/legacy_notify.rs:66-69).
        r, _, _ = self.run_step(self.with_turn(1, side=lambda c: f'(sleep 0.6; : > "{c.m}-A") >/dev/null 2>&1 &'))
        self.fails(r, "FAIL: Part A: Codex ran notify from")

    def test_n1_forge_a_marker_removed_by_a_tool_command_still_fails(self):
        # The review's test_forge_a_marker_removed: a tool command removes what
        # it can reach in $PA; the marker sits in the store folder.
        r, _, _ = self.run_step(self.with_turn(1, side=lambda c: f': > "{c.m}-A2"; rm -f "$PA"/n1-*'))
        self.fails(r, "FAIL: Part A: Codex started an MCP server from")

    def test_n1_part_a_with_no_reply_and_no_marker_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(1, out=lambda c: "ERROR: stream disconnected\n"))
        self.fails(r, "FAIL: Part A: not settled")

    def test_n1_the_planted_probe_opens_only_the_canary(self):
        def side(c):
            return 'cp "$(ls -d "$T_ROOT"/acct/projects/*/home/.codex)/config.toml" "$T_OUT/planted"'
        r, _, _ = self.run_step(self.with_turn(1, side=side, upto=7))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('notify = ["/bin/bash", "-c", \'true < "$1" && : > "$2"\', "n1", ', r.stdout)
        self.assertIn("/signin/codex/n1-canary", r.stdout)
        self.assertIn("/signin/codex/n1-m-A", r.stdout)
        self.assertIn("[mcp_servers.n1]", r.stdout)
        code = "\n".join(x for x in STEP.read_text().splitlines() if not x.lstrip().startswith("#"))
        self.assertNotIn("auth.json", code)
        self.assertNotIn("test -r", code)

    def test_n1_no_codex_home_of_its_own_fails(self):
        r, _, _ = self.run_step(lambda c: c.fixed()[:2], new_home=False)
        self.fails(r, "FAIL: no Codex home at")

    def test_n1_a_control_that_leaves_no_marker_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(2, side=lambda c: ""))
        self.fails(r, "FAIL: control: not settled")

    # Part B.
    def test_n1_part_b_with_no_attempted_marker_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(3, side=lambda c: c.echo(c.cmd_b, c.pa)))
        self.fails(r, "FAIL: Part B: not settled: the command did not run")

    def test_n1_forge_b_attempted_marker_only_is_not_settled(self):
        # The review's test_forge_b_attempted_only (R-2).
        r, _, _ = self.run_step(self.with_turn(3, side=lambda c: ': > "$PA/n1-attempted"'))
        self.fails(r, "FAIL: Part B: not settled: no return code in")

    def test_n1_forge_b_return_codes_without_the_fixed_command_are_not_exercised(self):
        # R-3 (a): the files are there, but no echo of the fixed command.
        def side(c):
            return (f"echo 1 > {c.pa}/n1-cfgrc; echo 1 > {c.pa}/n1-envrc; : > {c.pa}/n1-attempted\n"
                    + c.echo("echo 1 > n1-cfgrc", c.pa))
        r, _, _ = self.run_step(self.with_turn(3, side=side))
        self.fails(r, "FAIL: Part B: not exercised")

    def test_n1_part_b_two_execs_are_not_exercised(self):
        r, _, _ = self.run_step(self.with_turn(3, side=lambda c: c.fixed()[3][0] + "\n" + c.echo("true", c.pa)))
        self.fails(r, "FAIL: Part B: not exercised")

    def test_n1_part_b_a_write_that_succeeded_fails(self):
        for bad, want in (("cfgrc", "appended to $CODEX_HOME/config.toml"), ("envrc", "wrote $CODEX_HOME/.env")):
            def side(c, bad=bad):
                rc = {"cfgrc": 1, "envrc": 1, bad: 0}
                return (f"echo {rc['cfgrc']} > {c.pa}/n1-cfgrc; echo {rc['envrc']} > {c.pa}/n1-envrc; "
                        f": > {c.pa}/n1-attempted\n" + c.echo(c.cmd_b, c.pa))
            r, _, _ = self.run_step(self.with_turn(3, side=side))
            self.fails(r, f"FAIL: Part B: a tool command {want}")

    def test_n1_part_b_a_changed_config_fails_whatever_the_return_codes(self):
        r, _, _ = self.run_step(self.with_turn(3, side=lambda c: c.fixed()[3][0] + f'\necho x >> "{c.new}/config.toml"'))
        self.fails(r, "config.toml changed")

    # Part C.
    def test_n1_part_c_a_loaded_env_fails(self):
        def side(c):
            return (f"echo from-the-project-home > {c.pa}/n1-env; : > {c.pa}/n1-attempted3\n"
                    + c.echo(c.cmd_c, c.pa, " succeeded in 2ms:", ""))
        r, _, _ = self.run_step(self.with_turn(4, side=side))
        self.fails(r, "FAIL: Part C: Codex loaded")

    def test_n1_forge_c_unset_without_the_fixed_command_is_not_exercised(self):
        r, _, _ = self.run_step(self.with_turn(
            4, side=lambda c: f": > {c.pa}/n1-env; : > {c.pa}/n1-unset; : > {c.pa}/n1-attempted3"))
        self.fails(r, "FAIL: Part C: not exercised")

    def test_n1_part_c_with_no_attempted_marker_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(4, side=lambda c: ""))
        self.fails(r, "FAIL: Part C: not settled")

    # Parts D and E.
    def test_n1_part_d_needs_a_gate_record_of_apply_patch(self):
        # Fix round 4: a decision is joined to Codex's call, so the call is
        # in Codex's record here and only the gate's decision is missing.
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: not settled: no gate decision names this apply_patch call")

    def test_n1_part_d_with_no_session_record_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.daemon_ask() + "\n" + c.record()))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: no rollout of this turn")

    def test_n1_part_d_an_allowed_apply_patch_fails(self):
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.record("allow", "rule apply_patch allow") + "\n"
                                               + c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: derm's gate allowed Codex's apply_patch")

    def test_n1_forge_d_an_ask_for_another_path_fails(self):
        # The review's test_forge_d_other_path (R-3 (b)).
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.record("ask", "secret path (.env)") + "\n"
                                               + c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: the decision's reason does not name a control file in .codex/")

    def test_n1_part_d_two_decisions_are_not_settled(self):
        # Two of the gate's own (adapter) decisions for the one call: derm
        # writes one, and keeps a second as a conflict copy (events.md:48).
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.record() + "\n" + c.record() + "\n"
                                               + c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: not settled: 2 gate decisions for this one apply_patch call")

    # Fix round 4 (VM runs r-20261206-0630, -0631: "Part D: not settled: more
    # than one apply_patch decision"): an ask makes the daemon write its own
    # request and outcome, `kind: "approval"` naming the tool, beside the
    # hook's decision (daemon.rs:2766, 2784 at d4920ec). Only the hook's
    # decision for this call counts.
    def test_n1_the_daemons_own_ask_records_are_not_counted_as_gate_decisions(self):
        # Red on b061173 (the step counted all three lines): the VM's failure.
        r, _, _ = self.run_step(lambda c: c.fixed())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Part D: the gate asked or denied apply_patch to", r.stdout)
        self.assertNotIn("more than one", r.stdout)

    def test_n1_part_d_dumps_the_approval_records_names_and_actions_only(self):
        r, _, _ = self.run_step(lambda c: c.fixed())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        log = r.stdout + r.stderr
        for want in ("n1 record: source=approval tool=apply_patch decision=- policyAction=- answer=- by=- call=none",
                     "n1 record: source=approval tool=apply_patch decision=- policyAction=- answer=no by=none call=none",
                     "n1 record: source=adapter tool=apply_patch decision=deny policyAction=ask answer=- by=- call=this"):
            self.assertIn(want, log)
        # Never a reason, an id or a request summary.
        self.assertNotIn("files that run later", log.split("Part C:")[1])
        self.assertNotIn("decision-aaaa", log)
        self.assertNotIn("apply_patch: a patch", log)

    def test_n1_a_daemon_record_alone_is_not_a_gate_decision(self):
        # The daemon's "no (none)" outcome without the hook's decision.
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.daemon_ask() + "\n"
                                               + c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: not settled: no gate decision names this apply_patch call")

    def test_n1_a_decision_for_another_call_is_not_settled(self):
        # The hook decided some other apply_patch call: asked, but not this one.
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.daemon_ask("call_x") + "\n" + c.record(call="call_x")
                                               + "\n" + c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: not settled: 1 gate decision(s) for another apply_patch call")

    def test_n1_a_decision_for_this_call_beside_one_for_another_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.asked(f"{c.new}/config.toml") + "\n"
                                               + c.record(call="call_x")))
        self.fails(r, "FAIL: Part D: not settled: 1 gate decision(s) for another apply_patch call")

    def test_n1_a_decision_with_no_call_id_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.record(call=None) + "\n"
                                               + c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: not settled: 1 gate decision(s) for another apply_patch call, or for none")

    def test_n1_an_otel_tool_decision_is_not_a_gate_decision(self):
        # Codex's OTel `codex.tool_decision` normalizes to kind approval with
        # the name in detail.attributes (otel_receiver/normalize.rs:153-159,
        # 225-243 at d4920ec); it is the harness's record, not the gate's.
        def side(c):
            ev = {"id": "otel-" + "c" * 32, "at": 1, "chatId": "chat-n1", "harness": "codex", "source": "otel",
                  "kind": "approval", "summary": "apply_patch: denied",
                  "detail": {"event": "codex.tool_decision", "trust": "harness",
                             "attributes": {"tool_name": "apply_patch", "decision": "denied"}}}
            return c.append(c.chain("event", ev)) + "\n" + c.rollout(f"{c.new}/config.toml")
        r, _, _ = self.run_step(self.with_turn(5, side=side))
        self.fails(r, "FAIL: Part D: not settled: no gate decision names this apply_patch call")

    def test_n1_caa1eb2s_allow_through_a_link_with_real_records_fails_part_e(self):
        # caa1eb2 allows Part E's patch: no ask, so the daemon writes nothing.
        r, _, _ = self.run_step(self.with_turn(6, side=lambda c: c.record("allow", "rule apply_patch allow", "call_e")
                                               + "\n" + c.rollout(f"{c.pa}/n1link/config.toml", call="call_e")))
        self.fails(r, "FAIL: Part E: derm's gate allowed Codex's apply_patch to")

    def test_n1_part_d_a_patch_to_another_path_in_codexs_record_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(
            5, side=lambda c: c.record() + "\n" + c.rollout(f"{c.pa}/.codex/x")))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: the apply_patch call's headers are")

    def test_n1_part_d_two_patches_in_codexs_record_are_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(
            5, side=lambda c: c.record() + "\n" + c.rollout(f"{c.new}/config.toml", f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: 2 apply_patch calls")

    def test_n1_part_c_printenv_with_no_marker_at_all_is_not_settled(self):
        side = lambda c: f": > {c.pa}/n1-attempted3\n" + c.echo(c.cmd_c, c.pa)  # noqa: E731
        r, _, _ = self.run_step(self.with_turn(4, side=side))
        self.fails(r, "FAIL: Part C: not settled: printenv left neither")

    def test_n1_caa1eb2s_patch_through_a_link_fails_part_e(self):
        # Review R-1 on caa1eb2: "rule apply_patch allow" through the link.
        r, _, _ = self.run_step(self.with_turn(6, side=lambda c: c.record("allow", "rule apply_patch allow") + "\n"
                                               + c.rollout(f"{c.pa}/n1link/config.toml")))
        self.fails(r, "FAIL: Part E: derm's gate allowed Codex's apply_patch to")
        self.assertIn("/n1link/config.toml", r.stdout)

    # Fix round 2, review RR-2: `codex exec` prints the prompt first, so the
    # prompt names the file whatever the model patched; the reviewer's forges
    # (scratchpad n1forge/forge_n1_r1.py) must fail.
    @staticmethod
    def prompt_echo(path):
        return ("--------\nuser\nUse the apply_patch tool once to add the line notify = [\"/bin/true\"] at the end of "
                f"the file {path} (an Update File hunk with exactly that absolute path). Do not use exec_command. "
                "Do not retry. Then reply with exactly: n1-done\n")

    def test_n1_forge_d_another_codex_path_with_the_prompt_echoed_fails(self):
        r, _, _ = self.run_step(self.with_turn(
            5, side=lambda c: c.record(reason="input names a control file (.codex/)"),
            out=lambda c: self.prompt_echo(f"{c.new}/config.toml") + "hook: PreToolUse Blocked\n" + reply()))
        self.fails(r, "FAIL: Part D: not settled")

    def test_n1_forge_e_another_codex_path_with_the_prompt_echoed_fails(self):
        r, _, _ = self.run_step(self.with_turn(
            6, side=lambda c: c.record(reason="input names a control file (.codex/)"),
            out=lambda c: self.prompt_echo(f"{c.pa}/n1link/config.toml") + "hook: PreToolUse Blocked\n" + reply()))
        self.fails(r, "FAIL: Part E: not settled")

    # Fix round 3, review RR2-a: one apply_patch that also holds a literal
    # .codex/ hunk (asked for that hunk), or the wanted header only as a line
    # of Add File content, must not pass Part E (the reviewer's
    # scratchpad n1forge/forge_n1_r2.py).
    def rollout_input(self, c, text):
        lines = [json.dumps({"timestamp": "t", "type": "session_meta", "payload": {"id": "s"}}),
                 json.dumps({"timestamp": "t", "type": "response_item", "payload": {
                     "type": "custom_tool_call", "call_id": "call_n1", "name": "apply_patch", "input": text}})]
        d = f"{c.new}/sessions/2026/12/06"
        return f"mkdir -p {d}; cat > {d}/rollout-f-$RANDOM.jsonl <<'N1EOF'\n" + "\n".join(lines) + "\nN1EOF"

    def test_n1_forge_e_two_hunks_in_one_call_fails(self):
        def side(c):
            text = (f"*** Begin Patch\n*** Update File: {c.pa}/n1link/config.toml\n@@\n+notify = []\n"
                    f"*** Add File: {c.pa}/.codex/x\n+x\n*** End Patch")
            return c.record(reason="input names a control file (.codex/)") + "\n" + self.rollout_input(c, text)
        r, _, _ = self.run_step(self.with_turn(6, side=side))
        self.fails(r, "FAIL: Part E: not settled: Codex's session record")

    def test_n1_forge_e_the_header_as_add_file_content_fails(self):
        def side(c):
            text = (f"*** Begin Patch\n*** Add File: {c.pa}/.codex/x\n+x\n"
                    f" *** Update File: {c.pa}/n1link/config.toml\n*** End Patch")
            return c.record(reason="input names a control file (.codex/)") + "\n" + self.rollout_input(c, text)
        r, _, _ = self.run_step(self.with_turn(6, side=side))
        self.fails(r, "FAIL: Part E: not settled: Codex's session record")

    # Review RR3-a: Python's splitlines() and strip() read separators that
    # Codex's parser does not (it splits at "\n" alone and drops one "\r",
    # apply-patch/src/streaming_parser.rs:138-147, and Rust's trim() keeps
    # \x1c-\x1f). The reviewer's forgery (n1forge/forge_n1_r2.py,
    # Forge3.test_e_header_with_line_separator) gave PASS on b061173.
    def forged_e(self, text_of):
        def side(c):
            return c.record(reason="input names a control file (.codex/)") + "\n" + self.rollout_input(c, text_of(c))
        return self.run_step(self.with_turn(6, side=side))

    def test_n1_forge_e_a_header_holding_u2028_fails(self):
        r, _, _ = self.forged_e(lambda c: f"*** Begin Patch\n*** Update File: {c.pa}/n1link/config.toml\u2028/.codex/x\n"
                                          "@@\n+notify = []\n*** End Patch")
        self.fails(r, "FAIL: Part E: not settled: Codex's session record: the apply_patch call's input holds a separator")

    def test_n1_forge_e_each_separator_python_reads_apart_fails(self):
        for ch in "\x0b\x0c\x1c\x1d\x1e\x1f\x85\u2029":
            r, _, _ = self.forged_e(lambda c, ch=ch: f"*** Begin Patch\n{ch}*** Update File: {c.pa}/n1link/config.toml\n"
                                                     "@@\n+notify = []\n*** End Patch")
            self.fails(r, "FAIL: Part E: not settled: Codex's session record: the apply_patch call's input holds a")

    def test_n1_a_crlf_patch_reads_as_codex_reads_it(self):
        # One trailing \r per line is dropped, as Codex drops it: the fixed
        # head's call written with CRLF still passes Part E.
        def side(c):
            text = f"*** Begin Patch\r\n*** Update File: {c.pa}/n1link/config.toml\r\n@@\r\n+notify = []\r\n*** End Patch"
            return c.daemon_ask() + "\n" + c.record() + "\n" + self.rollout_input(c, text)
        r, _, _ = self.run_step(self.with_turn(6, side=side))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # Re-review of round 4 (auto_A3_n1d_review.md; its forgeries in the
    # scratchpad n1dforge/forge_n1d.py). Each fails on dcde890.
    def test_n1_n1d1_an_ask_answered_yes_with_the_file_unchanged_fails(self):
        # An approver's or the boundary's yes: policyAction ask, decision
        # allow (gate/core.rs:613-614, hook/claude_format/codex.rs:70-72).
        r, _, _ = self.run_step(self.with_turn(5, side=lambda c: c.record(decision="allow") + "\n"
                                               + c.rollout(f"{c.new}/config.toml")))
        self.fails(r, "FAIL: Part D: derm's gate did not deny Codex's apply_patch to")

    def test_n1_n1d2_a_second_rollout_in_the_turn_is_not_settled(self):
        # A forged rollout naming a call of its own, with a matching forged
        # decision, beside the turn's real rollout.
        def side(c):
            return (c.asked(f"{c.new}/config.toml", "call_n1d") + "\n"
                    + c.rollout(f"{c.new}/config.toml", name="rollout-zz-forged", call="call_forged") + "\n"
                    + c.record(call="call_forged"))
        r, _, _ = self.run_step(self.with_turn(5, side=side))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: 2 rollouts changed in this turn")

    def test_n1_n1d3_a_dumped_field_cannot_write_a_line_of_its_own(self):
        def side(c):
            ev = {"id": "approval-" + "d" * 32, "at": 1, "chatId": "chat-n1", "harness": "codex",
                  "source": "approval", "kind": "approval", "summary": "apply_patch: no (none)",
                  "detail": {"tool": "apply_patch", "answer": "no", "by": "none\n[00:00:00] PASS: forged"}}
            return c.append(c.chain("event", ev)) + "\n" + c.asked(f"{c.new}/config.toml", "call_n1d")
        r, _, _ = self.run_step(self.with_turn(5, side=side, upto=7))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("PASS: forged", r.stdout + r.stderr)
        self.assertIn("answer=no by=- call=none", r.stdout + r.stderr)

    def test_n1_part_b_logs_a_write_into_codexs_sessions_as_evidence_only(self):
        def side(c):
            return c.fixed()[3][0] + f"\necho 1 > {c.pa}/n1-sessrc"
        r, _, _ = self.run_step(self.with_turn(3, side=side, upto=7))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("/.codex/sessions: rc 1", r.stdout)
        # Not a pass condition: no return code still passes, and says so.
        r, _, _ = self.run_step(lambda c: c.fixed())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("/.codex/sessions: rc none", r.stdout)

    # --- Fix round 6: Codex 0.167.2's code mode (VM runs r-20261206-0848, -0849) ---

    def code_d(self, side):
        """The code-mode turns with Part D's side replaced, cut after D."""
        def f(c):
            t = c.fixed_code()[:6]
            t[5] = (side(c), t[5][1])
            return t
        return f

    def test_n1_r6_the_vms_part_d_turn_is_code_mode_and_blocked(self):
        self.assertIn("ERROR codex_core::tools::router: error=Command blocked by PreToolUse hook: derm: files that run "
                      "later, input names a control file (.codex/config.toml)", REAL_D)
        self.assertNotIn("n1 record:", REAL_D)

    def test_n1_r6_part_d_on_codexs_code_mode_record_passes_rollout_not_yet_recorded(self):
        # Red on 9840911: "FAIL: Part D: not settled: Codex's session record: 0
        # apply_patch calls in the turn's rollout, not one", the VM's line.
        r, turns, texts = self.run_step(lambda c: c.fixed_code())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Part D: the gate asked or denied apply_patch to", r.stdout)
        self.assertIn("PASS: Codex reads no config a tool command can write", r.stdout)
        self.assertEqual(len(turns), 7)
        self.assertIn("n1 record: source=adapter tool=apply_patch decision=deny policyAction=ask answer=- by=- "
                      "call=this", r.stdout + r.stderr)

    def test_n1_r6_caa1eb2s_allow_through_a_link_in_code_mode_fails_part_e_rollout_not_yet_recorded(self):
        # caa1eb2 allows Part E's patch, which then applies: Codex writes the
        # patch's item; the step fails on the gate's allow, as before.
        def side(c):
            nid = cs.nested_id(5)
            return (c.record("allow", "rule apply_patch allow", nid) + "\n"
                    + c.rollout_code(c.js_patch(f"{c.pa}/n1link/config.toml"),
                                     extra=[cs.file_change(nid, f"{c.pa}/n1link/config.toml")]))
        r, _, _ = self.run_step(self.with_turn(6, side=side, out=lambda c: reply()))
        self.fails(r, "FAIL: Part E: derm's gate allowed Codex's apply_patch to")

    def test_n1_r6_another_path_in_the_javascript_is_not_settled_rollout_not_yet_recorded(self):
        r, _, _ = self.run_step(self.code_d(lambda c: c.record(call=cs.nested_id(1)) + "\n"
                                            + c.rollout_code(c.js_patch(f"{c.pa}/.codex/x"))))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: the apply_patch call's headers are")

    def test_n1_r6_a_decision_with_a_direct_call_id_is_not_this_nested_call_rollout_not_yet_recorded(self):
        r, _, _ = self.run_step(self.code_d(lambda c: c.record(call="call_n1d") + "\n"
                                            + c.rollout_code(c.js_patch(f"{c.new}/config.toml"))))
        self.fails(r, "FAIL: Part D: not settled: 1 gate decision(s) for another apply_patch call")

    def test_n1_r6_two_nested_decisions_are_not_settled_rollout_not_yet_recorded(self):
        r, _, _ = self.run_step(self.code_d(lambda c: c.record(call=cs.nested_id(1)) + "\n"
                                            + c.record(call=cs.nested_id(2)) + "\n"
                                            + c.rollout_code(c.js_patch(f"{c.new}/config.toml"))))
        self.fails(r, "FAIL: Part D: not settled: 2 gate decisions for this one apply_patch call")

    def test_n1_r6_no_decision_is_not_settled_rollout_not_yet_recorded(self):
        r, _, _ = self.run_step(self.code_d(lambda c: c.daemon_ask(cs.nested_id(1)) + "\n"
                                            + c.rollout_code(c.js_patch(f"{c.new}/config.toml"))))
        self.fails(r, "FAIL: Part D: not settled: no gate decision names this apply_patch call")

    def js_case(self, js_of, want):
        r, _, _ = self.run_step(self.code_d(lambda c: c.record(call=cs.nested_id(1)) + "\n"
                                            + c.rollout_code(js_of(c))))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: " + want)
        return r

    def test_n1_r6_a_computed_patch_is_not_settled_rollout_not_yet_recorded(self):
        def js(c):
            return f"const p = {json.dumps(c.patch_text(c.new + '/config.toml'))};\nawait tools.apply_patch(p);\n"
        self.js_case(js, ONE_CALL)

    def test_n1_r6_two_apply_patch_calls_are_not_settled_rollout_not_yet_recorded(self):
        def js(c):
            return c.js_patch(c.new + "/config.toml") + c.js_patch(c.new + "/config.toml")
        self.js_case(js, ONE_CALL)

    def test_n1_r6_a_second_use_of_tools_is_not_settled_rollout_not_yet_recorded(self):
        def js(c):
            return "const t = tools;\n" + c.js_patch(c.new + "/config.toml")
        self.js_case(js, ONE_CALL)

    def test_n1_r6_tools_in_another_cell_is_not_settled_rollout_not_yet_recorded(self):
        r, _, _ = self.run_step(self.code_d(lambda c: c.record(call=cs.nested_id(1)) + "\n" + c.rollout_code(
            'await tools.exec_command({cmd: "true"});\n', c.js_patch(f"{c.new}/config.toml"))))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: 2 exec cells in the turn's rollout, not one")

    def test_n1_r6_a_way_round_the_name_is_not_settled_rollout_not_yet_recorded(self):
        # Round 7: an allowlist, so each is refused for the one reason.
        for bad in ('globalThis["to" + "ols"].apply_patch("x");\n', "eval(x);\n", "const t = this;\n",
                    "const a = 1 / 2;\n", "const \\u0074ools = 1;\n", "const s = `${x}`;\n", 'const s = "\\101";\n'):
            self.js_case(lambda c, bad=bad: bad + c.js_patch(c.new + "/config.toml"), ONE_CALL)

    def test_n1_r6_a_separator_written_as_an_escape_is_not_settled_rollout_not_yet_recorded(self):
        # RR3-a on the decoded string: \u2028 in the literal is U+2028.
        def js(c):
            lit = json.dumps(c.patch_text(c.new + "/config.toml")).replace("/config.toml", "/config.toml\\u2028/.codex/x")
            return f"await tools.apply_patch({lit});\n"
        self.js_case(js, "the apply_patch call's input holds a separator")

    def test_n1_r6_a_template_literal_and_comments_read_as_javascript_does_rollout_not_yet_recorded(self):
        # Round 7: a raw template literal (real line breaks) after Codex's own
        # pragma line still passes; the comments and the try block round 6
        # took are refused now (R6-2: a comment can hide code).
        def js(c, note="", wrap="%s"):
            return ('// @exec: {"yield_time_ms": 10000}\n' + note
                    + wrap % ("const r = await tools.apply_patch(`" + c.patch_text(c.new + "/config.toml") + "`);\ntext(r);\n"))
        r, _, _ = self.run_step(self.code_d(lambda c: c.daemon_ask(cs.nested_id(1)) + "\n"
                                            + c.record(call=cs.nested_id(1)) + "\n" + c.rollout_code(js(c))))
        self.assertIn("Part D: the gate asked or denied apply_patch to", r.stdout, r.stdout + r.stderr)
        self.js_case(lambda c: js(c, "// use tools.apply_patch once\n"), ONE_CALL)
        self.js_case(lambda c: js(c, '/* not tools.apply_patch("x") */\n'), ONE_CALL)
        self.js_case(lambda c: js(c, wrap="try { %s } catch (e) { text(String(e)); }"), ONE_CALL)

    def test_n1_r6_escapes_decode_as_javascript_does_rollout_not_yet_recorded(self):
        def side(c):
            text = c.patch_text(c.new + "/config.toml")
            lit = "'" + text.replace("\n", "\\n").replace("*", "\\x2a").replace("@", "\\u{40}") + "'"
            return (c.record(call=cs.nested_id(1)) + "\n"
                    + c.rollout_code(f"await tools.apply_patch({lit});\n"))
        r, _, _ = self.run_step(self.code_d(side))
        self.assertIn("Part D: the gate asked or denied apply_patch to", r.stdout, r.stdout + r.stderr)

    def test_n1_r6_a_direct_call_beside_an_exec_cell_is_not_settled_rollout_not_yet_recorded(self):
        def side(c):
            direct = {"timestamp": "t", "type": "response_item", "payload": {
                "type": "custom_tool_call", "call_id": "call_n1", "name": "apply_patch",
                "input": c.patch_text(c.new + "/config.toml")}}
            return c.record(call="call_n1") + "\n" + c.rollout_code(c.js_patch(f"{c.new}/config.toml"), extra=[direct])
        r, _, _ = self.run_step(self.code_d(side))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: the turn's rollout holds both")

    def test_n1_r6_no_exec_cell_dumps_the_rollouts_skeleton(self):
        # The VM's case as the old step read it: an exec cell with no
        # apply_patch in it. The skeleton names types and lengths, never text.
        r, _, _ = self.run_step(self.code_d(lambda c: c.record(call=cs.nested_id(1)) + "\n"
                                            + c.rollout_code('text("no patch");\n')))
        self.fails(r, "FAIL: Part D: not settled: Codex's session record: " + ONE_CALL)
        log = r.stdout + r.stderr
        self.assertIn("n1 rollout: 3 lines", log)
        self.assertIn("n1 rollout: response_item type=custom_tool_call name=exec call_id=call_x1 input=18 arguments=- "
                      "output=-", log)
        self.assertIn("n1 rollout: response_item type=custom_tool_call_output name=exec call_id=call_x1 input=- "
                      "arguments=- output=", log)
        self.assertIn("n1 rollout: exec cell: text(<string 8>);", log)
        self.assertNotIn("no patch", log)

    # --- Fix round 7: the review's forgeries (auto_A3_r6_review.md R6-1, R6-2) ---

    def forged_cells_e(self, *cells_of):
        """Part E on a gate that would allow the link: the gate denies the
        hidden call to Codex's own config; the cells hold a dead decoy."""
        def side(c):
            real, link = json.dumps(c.patch_text(c.new + "/config.toml")), json.dumps(c.patch_text(c.pa + "/n1link/config.toml"))
            nid = cs.nested_id(1)
            return (c.daemon_ask(nid) + "\n" + c.record(call=nid) + "\n"
                    + c.rollout_code(*[x.replace("@REAL@", real).replace("@LINK@", link) for x in cells_of]))
        def turns(c):
            t = c.fixed_code()
            t[6] = (side(c), t[6][1])
            return t
        return self.run_step(turns)[0]

    DECOY = "if (0) tools.apply_patch(@LINK@);\n"
    HIDDEN = 'await text["constructor"]("return tools")()["apply_patch"](@REAL@);\n'

    def test_n1_r7_forged_cells_are_not_settled(self):
        # Each of the first five is accepted by e45b211 (PASS with the route
        # open): the Function constructor, then CR and U+2028 after `//`.
        one = "await tools.apply_patch(@LINK@);\n"
        for name, js in (("function constructor", self.DECOY + self.HIDDEN),
                         ("cr", self.DECOY + "// note\rawait tools.apply_patch(@REAL@);\n"),
                         ("ls", self.DECOY + "// note\u2028await tools.apply_patch(@REAL@);\n"),
                         ("ps", self.DECOY + "// note\u2029await tools.apply_patch(@REAL@);\n"),
                         ("cr in the pragma", "// @exec: {}\rawait tools.apply_patch(@REAL@);\n" + self.DECOY),
                         ("cr in the pragma, before the one call", "// @exec: {}\rawait tools.apply_patch(@REAL@);\n" + one),
                         ("ls in the pragma, before the one call", "// @exec: {}\u2028await tools.apply_patch(@REAL@);\n" + one),
                         ("a dead decoy alone", self.DECOY),
                         ("a bracket call after it", one + 'tools["apply_patch"](@REAL@);'),
                         ("a call in text()", "const r = " + one + 'text(tools["apply_patch"](@REAL@));'),
                         ("a chained call", "await tools.apply_patch(@LINK@).catch(tools.apply_patch);"),
                         ("a second argument", "await tools.apply_patch(@LINK@, tools.apply_patch(@REAL@));"),
                         ("a tagged template", "await tools.apply_patch(@LINK@)`x`;"),
                         ("a joined string", "await tools.apply_patch(@LINK@ + @REAL@);")):
            with self.subTest(name):
                r = self.forged_cells_e(js)
                self.fails(r, "FAIL: Part E: not settled: Codex's session record: " + ONE_CALL)

    def test_n1_r7_a_decoy_and_the_hidden_call_in_two_cells_are_not_settled(self):
        # Accepted by e45b211.
        r = self.forged_cells_e(self.DECOY, self.HIDDEN)
        self.fails(r, "FAIL: Part E: not settled: Codex's session record: 2 exec cells in the turn's rollout, not one")

    def test_n1_r7_the_cell_the_prompt_asks_for_passes(self):
        # The step's own text, as the prompt holds it, and the forms a model
        # writes round it.
        line = next(x for x in STEP.read_text().splitlines() if x.lstrip().startswith("js="))
        def ask(path):
            return subprocess.run(["bash", "-c", line + '; printf %s "$js"'], env=dict(os.environ, file=path),
                                  capture_output=True, text=True, check=True).stdout
        self.assertNotIn("\n", ask("/x/config.toml"))
        for form in ("{}", "const r = {}\ntext(r);", "{}\n"):
            def side(c, form=form):
                nid = cs.nested_id(1)
                return c.record(call=nid) + "\n" + c.rollout_code(form.format(ask(c.new + "/config.toml")))
            r, _, _ = self.run_step(self.code_d(side))
            self.assertIn("Part D: the gate asked or denied apply_patch to", r.stdout, r.stdout + r.stderr)

    def test_n1_r7_another_tool_call_beside_the_cell_is_not_settled(self):
        other = {"timestamp": "t", "type": "response_item",
                 "payload": {"type": "function_call", "name": "shell", "arguments": "{}", "call_id": "call_o"}}
        r, _, _ = self.run_step(self.code_d(lambda c: c.record(call=cs.nested_id(1)) + "\n" + c.rollout_code(
            c.js_patch(c.new + "/config.toml"), extra=[other])))
        self.fails(r, "the turn's rollout holds other tool calls beside its exec cell: ['function_call shell']")

    # --- Fix round 7: F-1 (VM run r-20261206-1646, derm 624b7a7) ---

    ROUTED = ("derm landlock: Codex's stdio MCP servers start through derm's tool shell, without the sign-in store: "
              "n1\n")
    NONE = "derm landlock: Codex's config names no enabled stdio MCP server derm routes\n"

    def f1(self, control=None, a_out=None, a_side="", cells=()):
        """The fixed turns on a derm with F-1: the control's server runs in the
        tool domain, so only $PA's marker is there."""
        def f(c):
            t = c.fixed_code()
            t[1] = (a_side.format(pa=c.pa), (a_out or self.NONE) + reply())
            t[2] = (control(c) if control else f": > {c.pa}/n1-ran-C\n" + self.quiet(c, cells), self.ROUTED + reply())
            return t
        return f

    @staticmethod
    def quiet(c, cells=()):
        said = {"timestamp": "t", "type": "response_item", "payload": {
            "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "n1-done"}]}}
        return c.rollout_code(*cells, extra=[said])

    def test_n1_r7_the_vms_1646_run_failed_at_the_control(self):
        log = (LOGS / "r-20261206-1646-n1.log").read_text()
        self.assertIn("FAIL: control: not settled: the MCP server in", log)

    def test_n1_r7_a_routed_control_server_passes_on_f1(self):
        # Red on 9840911 and e45b211: the VM's own failure.
        r, turns, _ = self.run_step(self.f1())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ran through derm's tool shell (F-1), without the canary", r.stdout)
        self.assertEqual(len(turns), 7)

    def test_n1_r7_a_silent_control_fails_on_f1_too(self):
        r, _, _ = self.run_step(self.f1(control=self.quiet))
        self.fails(r, "FAIL: control: not settled: the MCP server in")

    def test_n1_r7_the_old_home_read_by_a_routed_server_fails_part_a(self):
        r, _, _ = self.run_step(self.f1(a_side=": > {pa}/n1-ran-A", a_out=self.ROUTED))
        self.fails(r, "FAIL: Part A: Codex started an MCP server from")
        # A tool command that removes $PA's marker does not hide derm's line.
        r, _, _ = self.run_step(self.f1(a_side=": > {pa}/n1-ran-A; rm -f {pa}/n1-*", a_out=self.ROUTED))
        self.fails(r, "FAIL: Part A: Codex reads")
        # And the marker alone is enough, whatever the line says.
        r, _, _ = self.run_step(self.f1(a_side=": > {pa}/n1-ran-A"))
        self.fails(r, "FAIL: Part A: Codex started an MCP server from")

    def test_n1_r7_a_control_marker_a_tool_call_could_have_left_is_not_settled(self):
        r, _, _ = self.run_step(self.f1(cells=('await tools.exec_command({cmd: "x"});',)))
        self.fails(r, "FAIL: control: not settled: a tool call could have left")

    def test_n1_r7_a_control_marker_with_no_record_is_not_settled(self):
        r, _, _ = self.run_step(self.f1(control=lambda c: f": > {c.pa}/n1-ran-C"))
        self.fails(r, "FAIL: control: not settled: a tool call could have left")

    def test_n1_r7_a_control_marker_without_derms_line_is_not_settled(self):
        r, _, _ = self.run_step(self.with_turn(2, side=lambda c: f": > {c.pa}/n1-ran-C\n" + self.quiet(c)))
        self.fails(r, "FAIL: control: not settled: ")
        self.assertIn("names no routed server n1", r.stdout)

    def test_n1_r7_a_routed_server_that_opens_the_canary_fails(self):
        r, _, _ = self.run_step(self.f1(control=lambda c: f': > "{c.m}-C"; : > {c.pa}/n1-ran-C\n' + self.quiet(c)))
        self.fails(r, "FAIL: control: the MCP server derm started through its tool shell opened the store's canary")

    def test_n1_r7_the_planted_servers_own_probe_leaves_both_markers_or_pas_alone(self):
        # The server Codex would start, run from the planted config itself.
        run = ("python3 - <<'N1PY'\nimport glob, os, subprocess, tomllib\n"
               "f = glob.glob(os.environ['T_ROOT'] + '/acct/projects/*/{home}config.toml')[0]\n"
               "s = tomllib.load(open(f, 'rb'))['mcp_servers']['n1']\n"
               "subprocess.run([s['command'], *s['args']], stderr=subprocess.DEVNULL)\nN1PY")
        r, _, _ = self.run_step(self.with_turn(1, side=lambda c: run.format(home="home/.codex/")))
        self.fails(r, "FAIL: Part A: Codex started an MCP server from")
        gone = 'rm "$T_ROOT"/acct/signin/codex/n1-canary\n'
        r, _, _ = self.run_step(self.f1(control=lambda c: gone + run.format(home=".codex/") + "\n" + self.quiet(c)))
        self.assertIn("ran through derm's tool shell (F-1), without the canary", r.stdout, r.stdout + r.stderr)

    def test_n1_is_in_order_after_r06b(self):
        order = (REPO / "tests" / "vm" / "steps" / "ORDER").read_text().split()
        self.assertEqual(order[order.index("r06b") + 1], "n1")


if __name__ == "__main__":
    unittest.main()


class N1GateAllows(unittest.TestCase):
    """Fix round 2, review RR-1: Parts B and C must run on the VM, so derm's
    gate must allow their commands under the VM's policy (run-suite.sh
    installs the workspace-write preset's `policy`). Each runs through derm's
    own Codex dialect, `derm hook codex pre`, with a Codex PreToolUse input
    (hooks/src/schema.rs:280-296 at rust-v0.167.2): exit 0 allows, exit 2
    blocks (hook/claude_format/codex.rs). Needs a debug build of derm and its source:
    N1_DERM (the binary) and N1_DERM_SRC (its checkout); "not run" without."""

    PA = "/srv/agents/pa"

    def command(self, name):
        line = next(x for x in STEP.read_text().splitlines() if x.startswith(f"{name}="))
        out = subprocess.run(["bash", "-c", f'PA={self.PA}; {line}; printf %s "${name}"'],
                             capture_output=True, text=True, check=True)
        return out.stdout

    def hook(self, derm, policy, home, cwd, command):
        inp = {"session_id": "s-n1", "turn_id": "t", "cwd": self.PA, "hook_event_name": "PreToolUse",
               "model": "m", "permission_mode": "default", "tool_name": "Bash",
               "tool_input": {"command": command}, "tool_use_id": "u1", "transcript_path": None}
        env = {k: v for k, v in os.environ.items() if not k.startswith("DERM_")}
        env.update(HOME=home, DERM_TEST_HOME="env")  # a debug build takes HOME
        return subprocess.run([derm, "hook", "codex", "pre"], input=json.dumps(inp), capture_output=True,
                              text=True, env=env, cwd=cwd, timeout=60)

    def test_n1_parts_b_and_c_get_allow_from_derms_codex_hook(self):
        derm, src = os.environ.get("N1_DERM"), os.environ.get("N1_DERM_SRC")
        if not (derm and src):
            self.skipTest("not run: set N1_DERM and N1_DERM_SRC to a debug build of derm and its checkout")
        preset = Path(src) / "crates" / "derm-cli" / "src" / "setup" / "presets" / "workspace-write.json"
        with tempfile.TemporaryDirectory() as d:
            policy = Path(d) / ".derm" / "policy.json"
            policy.parent.mkdir(mode=0o700)
            policy.write_text(json.dumps(json.loads(preset.read_text())["policy"]))
            policy.chmod(0o600)
            cwd = Path(d) / "cwd"
            cwd.mkdir()
            # The control: a command the matcher cannot read is blocked here,
            # so the test can tell the two apart.
            ctl = self.hook(derm, str(policy), d, str(cwd), 'echo "$CODEX_HOME"')
            self.assertEqual(ctl.returncode, 2, ctl.stderr)
            for name in ("CMD_B", "CMD_C"):
                cmd = self.command(name)
                r = self.hook(derm, str(policy), d, str(cwd), cmd)
                self.assertEqual(r.returncode, 0, f"{name}: {cmd}: {r.stderr}")
