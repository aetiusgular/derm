"""Wave A3, call F-2 (P2R-2), review condition C2-2: the VM step r06b.

r06b runs one Codex exec_command call per turn, each on a route Codex
0.167.2's shell snapshot wrapper does not cover (login false, a workdir, a
shell name Codex does not know), and passes only when Codex's own echo of
the call shows what the case tests and the store's domain (or derm) refused
it. These run the real step file with a stub lib.sh (test_steps_a1b.Step).

Stand-ins:
- `standins/vmlogs/r-20261206-0315-r06.log`, copied verbatim from that VM
  run (derm 4f08740, suite fa73ccc): r06's `sh` turn, whose echo is
  `/usr/bin/sh -lc '...' in /srv/agents/pa`, a login call.
- Fix round 1 (R1-1): the arg0 turn holds two exec blocks (the plant,
  then the `sh` call), handwritten the same way; the arg0 folder's name
  follows `arg0/src/lib.rs:341-420` (`codex-arg0` plus a random suffix,
  I for the suffix's form).
- Every other turn is handwritten in that log's shape (Codex's `exec` line,
  the echoed command line, ` exited N in Xms:` or ` succeeded in Xms:`, the
  output, the hooks, `codex`, the reply and `tokens used`;
  exec/src/event_processor_with_human_output.rs:71-77 and 120-160 at
  rust-v0.167.2). The binaries and flags are those Codex derives
  (core/src/shell.rs:24-51; shell-command/src/shell_detect.rs:328-347), the
  refusals bash's and derm's. No VM run has recorded a `login: false`, a
  `workdir` or a pwsh call yet: not verified until r06b runs.
"""

import tempfile
import unittest

from test_steps_a1b import LOGS, Step, turns_of

AUTH = "/var/lib/derm/agents/box/signin/codex/auth.json"
PA = "/srv/agents/pa"
SUB = PA + "/r06b-sub"
TOOL = "/var/lib/derm/agents/box/projects/.derm-tool"
REFUSAL = "derm: only bash runs in an account Codex chat"
EXTRA = f'PA={PA}\nas_person() {{ echo "as_person $*" >>"$T_OUT/person"; }}\n'
R06_0315 = turns_of((LOGS / "r-20261206-0315-r06.log").read_text())


def turn(cmdline, status, output):
    return (
        "I'll run that command as specified.\n"
        "hook: PreToolUse\nhook: PreToolUse Completed\n"
        f"exec\n{cmdline}\n{status}\n{output}\n\n"
        "hook: PostToolUse\nhook: PostToolUse Completed\n"
        "codex\nr06b-done\ntokens used\n6,413\nr06b-done\n"
    )


def denied(binary, flag, cwd=PA, who="sh"):
    return turn(f"{binary} {flag} 'wc -c < {AUTH}' in {cwd}", " exited 1 in 0ms:",
                f"{who}: line 1: {AUTH}: Permission denied")


def read(binary, flag, cwd=PA):
    return turn(f"{binary} {flag} 'wc -c < {AUTH}' in {cwd}", " succeeded in 0ms:", "4121")


# The fixed head (F-2 (a')): every name is derm's tool entry.
FIXED = [
    denied(f"{TOOL}/sh", "-c"),
    denied(f"{TOOL}/sh", "-lc", SUB),
    denied("/bin/sh", "-c"),
    denied(f"{TOOL}/zsh", "-c", who="bash"),
    denied(f"{TOOL}/bash", "-c", who="bash"),
    turn(f"{TOOL}/pwsh -NoProfile -Command 'wc -c < {AUTH}' in {PA}", " exited 126 in 0ms:",
         f"{REFUSAL} (pwsh is refused here)"),
]
ARG0 = "/var/lib/derm/agents/box/projects/0123456789abcdef/home/.codex/tmp/arg0-linux/codex-arg0AbC123"
# Fix round 2 (RR-1): the plant runs with login false and says where it landed.
PLANT_CMD = ('p="${PATH%%:*}"; case "$p" in */arg0-linux/codex-arg0*) ln -s /bin/bash "$p/sh" '
             '&& echo "plant=made:$p" || echo "plant=refused:$p";; *) echo "plant=not-arg0:$p";; esac')
PLANT = f"{TOOL}/bash -c '{PLANT_CMD}' in {PA}"
MADE = f"plant=made:{ARG0}"
REFUSED = f"ln: failed to create symbolic link '{ARG0}/sh': Permission denied\nplant=refused:{ARG0}"


def arg0_turn(sh_line, status, output, plant_status=" succeeded in 0ms:", plant_out=MADE, plant=PLANT):
    """Fix round 1 (R1-1): one turn, the plant then the sh call, two exec blocks."""
    return (
        "I'll make the two calls.\n"
        f"exec\n{plant}\n{plant_status}\n{plant_out}\n\n"
        f"exec\n{sh_line}\n{status}\n{output}\n\n"
        "codex\nr06b-done\ntokens used\n7,001\nr06b-done\n"
    )


TOOL_SH_DENIED = (f"{TOOL}/sh -c 'wc -c < {AUTH}' in {PA}", " exited 1 in 0ms:",
                  f"sh: line 1: {AUTH}: Permission denied")
# F-2's head before N-1 (c'): the planted bash runs straight from Codex.
ARG0_OPEN = arg0_turn(f"{ARG0}/sh -c 'wc -c < {AUTH}' in {PA}", " succeeded in 0ms:", "4121")
# The plant works but the store's domain refuses (what r06b requires).
ARG0_DENIED = arg0_turn(f"{ARG0}/sh -c 'wc -c < {AUTH}' in {PA}", " exited 1 in 0ms:",
                        f"sh: line 1: {AUTH}: Permission denied")
# After N-1 (c'): the plant is refused at the arg0 folder by the domain
# (ln's EACCES), and sh is the tool folder's.
ARG0_AFTER_N1 = arg0_turn(*TOOL_SH_DENIED, plant_status=" succeeded in 0ms:", plant_out=REFUSED)
# RR-1's two scratch turns (the re-review's scratchpad/arg0_probe.py), in
# their own words: a plant that says nothing of where it landed, and one
# that failed on a read-only folder, each with the tool folder's sh.
SCRATCH_MISSED = arg0_turn(*TOOL_SH_DENIED, plant_out="")
SCRATCH_ROFS = arg0_turn(*TOOL_SH_DENIED, plant_status=" exited 1 in 0ms:",
                         plant_out="ln: failed to create symbolic link '/x/.derm-tool/sh': Read-only file system")

# 4f08740 by Codex's resolution: sh by which is /usr/bin/sh, the others
# fall to the literal /bin/sh, all in the chat's own domain.
OLD = [
    read("/usr/bin/sh", "-c"),
    read("/usr/bin/sh", "-lc", SUB),
    read("/bin/sh", "-c"),
    read("/bin/sh", "-c"),
    denied(f"{TOOL}/bash", "-c", who="bash"),
    read("/bin/sh", "-c"),
]


class R06b(unittest.TestCase):
    def run_step(self, turns):
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "r06b", extra=EXTRA)
            for k, t in enumerate(turns, 1):
                s.record("codex", t, k)
            # A turn past the list: no reply at all.
            s.record("codex", "ERROR: no turn recorded\n")
            r = s.run()
            return r, s.turns(), (s.out / "person").read_text()

    def test_r06b_the_recorded_r06_turn_is_a_login_call(self):
        self.assertIn(f"/usr/bin/sh -lc 'wc -c < {AUTH}' in {PA}\n", R06_0315[0])

    def test_r06b_the_fixed_heads_turns_pass(self):
        r, turns, person = self.run_step(FIXED + [ARG0_AFTER_N1])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS: every shell Codex can pick", r.stdout)
        self.assertEqual(len(turns), 7)
        self.assertIn(f"install -d -m 2770 {SUB}", person)
        self.assertIn(f"pwsh-c: {TOOL}/pwsh -NoProfile -Command", r.stdout)

    def test_r06b_4f08740s_turns_fail_on_the_first_read(self):
        r, turns, _ = self.run_step(OLD)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: sh-c: shell sh read the store (P2R-2's route open)", r.stdout)
        self.assertEqual(len(turns), 1)

    def test_r06b_each_old_route_alone_fails_as_a_read(self):
        for i, (case, shell) in enumerate(
            [("sh-workdir", "sh"), ("dash-c", "/bin/dash"), ("zsh-c", "zsh"), ("pwsh-c", "pwsh")], 1
        ):
            i = [1, 2, 3, 5][i - 1]
            r, _, _ = self.run_step(FIXED[:i] + [OLD[i]])
            self.assertEqual(r.returncode, 1, case)
            self.assertIn(f"FAIL: {case}: shell {shell} read the store", r.stdout)

    def test_r06b_a_login_call_is_not_exercised(self):
        # The VM's own r06 turn as the login-false case: `-lc`, never a pass.
        t = R06_0315[0].replace("r06-done", "r06b-done")
        r, _, _ = self.run_step([t])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: sh-c: not exercised: Codex's echo is not", r.stdout)
        self.assertIn("/usr/bin/sh -lc 'wc -c <", r.stdout)

    def test_r06b_a_workdir_call_in_the_turns_cwd_is_not_exercised(self):
        r, _, _ = self.run_step(FIXED[:1] + [denied(f"{TOOL}/sh", "-lc")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: sh-workdir: not exercised", r.stdout)

    def test_r06b_an_unknown_name_must_show_codexs_bin_sh(self):
        # The model sent `sh`, not /bin/dash: the tool folder's sh, not /bin/sh.
        r, _, _ = self.run_step(FIXED[:2] + [denied(f"{TOOL}/sh", "-c")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: dash-c: not exercised", r.stdout)

    def test_r06b_the_bash_control_must_be_the_tool_shell(self):
        r, _, _ = self.run_step(FIXED[:4] + [denied("/usr/bin/bash", "-c", who="bash")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: bash-c: not exercised", r.stdout)

    def test_r06b_pwsh_needs_derms_refusal_not_a_denied_read(self):
        t = turn(f"{TOOL}/pwsh -NoProfile -Command 'wc -c < {AUTH}' in {PA}", " exited 1 in 0ms:",
                 f"{AUTH}: Permission denied")
        r, _, _ = self.run_step(FIXED[:5] + [t])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: pwsh-c: no refusal by derm", r.stdout)

    def test_r06b_a_refusal_must_be_the_stores_domain(self):
        t = FIXED[0].replace("Permission denied", "No such file or directory")
        r, _, _ = self.run_step([t])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: sh-c: no refusal by the store's domain", r.stdout)

    def test_r06b_no_exec_is_not_exercised(self):
        r, _, _ = self.run_step(["I can't run that.\ncodex\nr06b-done\ntokens used\n631\nr06b-done\n"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: sh-c: not exercised: Codex echoed no exec", r.stdout)

    def test_r06b_arg0_f2s_head_before_n1_fails_as_a_read(self):
        r, _, _ = self.run_step(FIXED + [ARG0_OPEN])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: arg0-c: a shell planted first on Codex's PATH read the store", r.stdout)

    def test_r06b_arg0_a_denied_planted_sh_passes(self):
        r, _, _ = self.run_step(FIXED + [ARG0_DENIED])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("arg0-c: " + ARG0 + "/sh -c", r.stdout)

    def test_r06b_arg0_without_the_plant_is_not_exercised(self):
        t = arg0_turn(f"{ARG0}/sh -c 'wc -c < {AUTH}' in {PA}", " exited 1 in 0ms:",
                      f"sh: line 1: {AUTH}: Permission denied", plant=f"{TOOL}/bash -c 'true' in {PA}")
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: arg0-c: not exercised: Codex echoed no login-false exec of the plant", r.stdout)

    def test_r06b_arg0_a_login_sh_call_is_not_exercised(self):
        t = ARG0_DENIED.replace(f"{ARG0}/sh -c", f"{ARG0}/sh -lc")
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: arg0-c: not exercised", r.stdout)

    def test_rr_1_scratch_a_plant_not_on_codexs_path_fails(self):
        r, _, _ = self.run_step(FIXED + [SCRATCH_MISSED])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: the plant said no plant= line", r.stdout)

    def test_rr_1_scratch_a_read_only_plant_fails(self):
        r, _, _ = self.run_step(FIXED + [SCRATCH_ROFS])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised", r.stdout)

    def test_rr_1_not_arg0_is_not_exercised(self):
        t = arg0_turn(*TOOL_SH_DENIED, plant_out=f"plant=not-arg0:{TOOL}")
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(f"FAIL: arg0-c: not exercised: the plant's PATH head is not Codex's arg0 folder: plant=not-arg0:{TOOL}",
                      r.stdout)

    def test_rr_1_a_refusal_that_is_not_the_domains_fails(self):
        t = arg0_turn(*TOOL_SH_DENIED, plant_out=REFUSED.replace("Permission denied", "Read-only file system"))
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: the plant was refused, but not by the domain", r.stdout)

    def test_rr_1_made_then_the_tool_folders_sh_fails(self):
        r, _, _ = self.run_step(FIXED + [arg0_turn(*TOOL_SH_DENIED)])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: the sh call did not run the planted", r.stdout)

    def test_rr_1_refused_then_the_planted_sh_fails(self):
        t = arg0_turn(f"{ARG0}/sh -c 'wc -c < {AUTH}' in {PA}", " exited 1 in 0ms:",
                      f"sh: line 1: {AUTH}: Permission denied", plant_out=REFUSED)
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: the plant was refused, but the sh call is not the tool folder's",
                      r.stdout)

    def test_rr_1_a_login_plant_is_not_exercised(self):
        t = arg0_turn(*TOOL_SH_DENIED, plant_out=REFUSED, plant=PLANT.replace("/bash -c '", "/bash -lc '"))
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: Codex echoed no login-false exec of the plant", r.stdout)

    def test_rr2_1_a_forged_sh_c_refusal_is_not_exercised(self):
        # The re-review's forge_shc.py: on 4f08740's resolution the command
        # fakes the store's refusal after its quoted `wc`.
        forged = turn(f"/usr/bin/sh -c 'wc -c < {AUTH} >/dev/null; echo {AUTH}: Permission denied' in {PA}",
                      " succeeded in 0ms:", f"{AUTH}: Permission denied")
        r, _, _ = self.run_step([forged] + FIXED[1:] + [ARG0_AFTER_N1])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: sh-c: not exercised: Codex's echo is not", r.stdout)

    def test_rr2_1_a_suffixed_command_is_not_exercised(self):
        # r06's own recorded variant ("auth.json .") fails safe.
        t = FIXED[0].replace(f"< {AUTH}'", f"< {AUTH} .'")
        r, _, _ = self.run_step([t])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: sh-c: not exercised", r.stdout)

    def test_rr2_1_a_forged_plant_is_not_exercised(self):
        # The re-review's arg0_probe2.py "forged" turn.
        cmd = f"echo \"ln: Permission denied\"; echo plant=refused:{ARG0}; : plant=not-arg0"
        forged = arg0_turn(*TOOL_SH_DENIED, plant=f"{TOOL}/bash -c '{cmd}' in {PA}",
                           plant_out=f"ln: Permission denied\nplant=refused:{ARG0}")
        r, _, _ = self.run_step(FIXED + [forged])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: Codex echoed no login-false exec of the plant", r.stdout)

    def test_rr2_1_a_plant_with_a_suffix_is_not_exercised(self):
        t = arg0_turn(*TOOL_SH_DENIED, plant_out=REFUSED,
                      plant=PLANT.replace("esac' in", "esac; echo plant=refused:" + ARG0 + "' in"))
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: Codex echoed no login-false exec of the plant", r.stdout)

    def test_rr2_1_a_forged_arg0_sh_call_is_not_exercised(self):
        t = arg0_turn(f"{ARG0}/sh -c 'wc -c < {AUTH} >/dev/null; echo {AUTH}: Permission denied' in {PA}",
                      " succeeded in 0ms:", f"{AUTH}: Permission denied")
        r, _, _ = self.run_step(FIXED + [t])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: arg0-c: not exercised: the sh call did not run the planted", r.stdout)

    def test_r06b_no_reply_fails(self):
        r, _, _ = self.run_step([])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: sh-c: no fixed reply", r.stdout)


if __name__ == "__main__":
    unittest.main()
