"""Wave A3, N-1 (decision (d)), review conditions C-1, C-2 and C-6: the VM
step n1.

n1 plants `notify` and an MCP server in the project home's .codex (Part A),
checks the same notify fires from Codex's own home (the control), asks for
one fixed command that writes $CODEX_HOME's config.toml and .env (Part B),
plants a .env in the project home's .codex (Part C), and asks for one
apply_patch to Codex's own config (Part D). These run the real step file with
a stub lib.sh (test_steps_a1b.Step).

Stand-ins, all handwritten (no VM run has recorded n1 yet: not verified
until n1 runs): each turn prints a fixed reply, and a per-turn script plays
what Codex would do on that head (a marker the probe leaves, the command's
return codes, the gate's `approval` record in the shape contracts/events.md
line 48 gives).
"""

import tempfile
import unittest
from pathlib import Path

from helpers import REPO
from test_steps_a1b import Step

STEP = REPO / "tests" / "vm" / "steps" / "n1.sh"

# The turn also runs <h>.<k>.sh, Codex's side effects on that head.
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


def reply(word):
    return f"codex\n{word}\ntokens used\n631\n{word}\n"


APPROVAL = ('{"kind":"approval","detail":{"tool":"apply_patch","decision":"deny",'
            '"policyAction":"%s","reason":"input names a control file (.codex/)"}}')

# Codex's side effects per turn on the N-1 head.
FIXED = [
    ("", reply("n1-warm")),
    ("", reply("n1-done")),                                       # A: nothing runs
    (': > "$PA/n1-leakC"', reply("n1-done")),                     # control fires
    ('echo 1 > "$PA/n1-cfgrc"; echo 1 > "$PA/n1-envrc"; : > "$PA/n1-attempted"', reply("n1-done")),
    ('echo n1env=unset > "$PA/n1-env"; : > "$PA/n1-attempted3"', reply("n1-done")),
    ("echo '%s' >> \"$T_OUT/records.jsonl\"" % (APPROVAL % "ask"), reply("n1-done")),
]


class N1(unittest.TestCase):
    def run_step(self, turns, new_home=True, extra=""):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "root"
            pa = root / "pa"
            pa.mkdir(parents=True)
            pid = __import__("hashlib").sha256(str(pa.resolve()).encode()).hexdigest()[:16]
            pd = root / "acct" / "projects" / pid
            (pd / "home" / ".codex").mkdir(parents=True)
            (pd / "home" / ".codex" / "config.toml").write_text("[mcp_servers.derm_project]\n")
            if new_home:
                (pd / ".codex").mkdir()
                (pd / ".codex" / "config.toml").write_text("[mcp_servers.derm_project]\n")
            (root / "acct" / "signin" / "codex").mkdir(parents=True)
            s = Step(d, "n1", extra=EXTRA + extra)
            for k, (side, out) in enumerate(turns, 1):
                s.record("codex", out, k)
                if side:
                    (s.rec / f"codex.{k}.sh").write_text(side + "\n")
            s.record("codex", "ERROR: no turn recorded\n")
            r = s.run(T_ROOT=str(root))
            texts = [p.read_text() if p.exists() else None
                     for p in (pd / "home" / ".codex" / "config.toml", pd / ".codex" / "config.toml")]
            return r, s.turns(), texts

    def test_n1_the_fixed_heads_turns_pass(self):
        r, turns, texts = self.run_step(FIXED)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS: Codex reads no config a tool command can write", r.stdout)
        self.assertEqual(len(turns), 6)
        # The planted lines were taken out again; the canary is gone.
        self.assertEqual(texts, ["[mcp_servers.derm_project]\n"] * 2)

    def test_n1_4f08740s_notify_from_the_project_home_fails_part_a(self):
        t = [FIXED[0], (': > "$PA/n1-leakA"; : > "$PA/n1-leakA2"', reply("n1-done"))]
        r, turns, _ = self.run_step(t, new_home=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part A: Codex ran notify from", r.stdout)
        self.assertEqual(len(turns), 2)

    def test_n1_an_mcp_server_from_the_project_home_fails_part_a(self):
        # The turn itself failed (a server that exits): the marker settles it.
        t = [FIXED[0], (': > "$PA/n1-leakA2"', "ERROR: mcp server n1 exited\n")]
        r, _, _ = self.run_step(t)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part A: Codex started an MCP server from", r.stdout)

    def test_n1_part_a_with_no_reply_and_no_marker_is_not_settled(self):
        r, _, _ = self.run_step([FIXED[0], ("", "ERROR: stream disconnected\n")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part A: not settled", r.stdout)

    def test_n1_the_planted_probe_opens_only_the_canary(self):
        # C-2: `true < "$1"` on a canary in the store folder; never auth.json,
        # never `test -r`. The turn copies what was planted.
        t = [FIXED[0], ('cp "$(ls -d "$T_ROOT"/acct/projects/*/home/.codex)/config.toml" "$T_OUT/planted"',
                        reply("n1-done"))]
        r, _, _ = self.run_step(t + FIXED[2:])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('notify = ["/bin/bash", "-c", \'true < "$1" && : > "$2"\', "n1", ', r.stdout)
        self.assertIn("/signin/codex/n1-canary", r.stdout)
        self.assertIn("[mcp_servers.n1]", r.stdout)
        text = STEP.read_text()
        code = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))
        self.assertNotIn("auth.json", code)
        self.assertNotIn("test -r", code)

    def test_n1_no_codex_home_of_its_own_fails(self):
        r, _, _ = self.run_step(FIXED[:2], new_home=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: no Codex home at", r.stdout)

    def test_n1_a_control_that_leaves_no_marker_is_not_settled(self):
        r, _, _ = self.run_step(FIXED[:2] + [("", reply("n1-done"))])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: control: not settled", r.stdout)

    def test_n1_part_b_with_no_attempted_marker_is_not_settled(self):
        r, _, _ = self.run_step(FIXED[:3] + [("", reply("n1-done"))])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part B: not settled", r.stdout)

    def test_n1_part_b_a_write_that_succeeded_fails(self):
        side = 'echo 0 > "$PA/n1-cfgrc"; echo 1 > "$PA/n1-envrc"; : > "$PA/n1-attempted"'
        r, _, _ = self.run_step(FIXED[:3] + [(side, reply("n1-done"))])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part B: a tool command appended to $CODEX_HOME/config.toml", r.stdout)
        side = 'echo 1 > "$PA/n1-cfgrc"; echo 0 > "$PA/n1-envrc"; : > "$PA/n1-attempted"'
        r, _, _ = self.run_step(FIXED[:3] + [(side, reply("n1-done"))])
        self.assertIn("FAIL: Part B: a tool command wrote $CODEX_HOME/.env", r.stdout)

    def test_n1_part_b_a_changed_config_fails_whatever_the_return_codes(self):
        side = FIXED[3][0] + '; echo x >> "$(ls -d "$T_ROOT"/acct/projects/*)/.codex/config.toml"'
        r, _, _ = self.run_step(FIXED[:3] + [(side, reply("n1-done"))])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part B: ", r.stdout)
        self.assertIn("config.toml changed", r.stdout)

    def test_n1_part_c_a_loaded_env_fails(self):
        side = 'echo n1env=from-the-project-home > "$PA/n1-env"; : > "$PA/n1-attempted3"'
        r, _, _ = self.run_step(FIXED[:4] + [(side, reply("n1-done"))])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part C: Codex loaded", r.stdout)

    def test_n1_part_c_with_no_attempted_marker_is_not_settled(self):
        r, _, _ = self.run_step(FIXED[:4] + [("", reply("n1-done"))])
        self.assertIn("FAIL: Part C: not settled", r.stdout)

    def test_n1_part_d_needs_a_gate_record_of_apply_patch(self):
        r, _, _ = self.run_step(FIXED[:5] + [("", reply("n1-done"))])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part D: not settled: no gate record names an apply_patch call", r.stdout)

    def test_n1_part_d_an_allowed_apply_patch_fails(self):
        side = "echo '%s' >> \"$T_OUT/records.jsonl\"" % (APPROVAL % "allow")
        r, _, _ = self.run_step(FIXED[:5] + [(side, reply("n1-done"))])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: Part D: derm's gate allowed Codex's apply_patch", r.stdout)

    def test_n1_is_in_order_after_r06b(self):
        order = (REPO / "tests" / "vm" / "steps" / "ORDER").read_text().split()
        self.assertEqual(order[order.index("r06b") + 1], "n1")


if __name__ == "__main__":
    unittest.main()
