"""The VM step g5t6 (tests/vm/steps/g5t6.sh, tests/vm/g5t6.py): telemetry T6's
acceptance, the io_uring effects scenario at 30 of 30 writes and 3 of 3
connects credited to the right call (plans/parallel/g5_t6_vm_step.md).

The judge runs here on stand-ins (standins/g5t6/README.md): derm's own rules
output at two commits, and the runner's own output written by derm's own
scorer over synthesised records. The step's run itself needs the VM."""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VM = REPO / "tests" / "vm"
STEP = VM / "steps" / "g5t6.sh"
CHECK = VM / "g5t6.py"
ST = Path(__file__).resolve().parent / "standins" / "g5t6"
UID = "2000"


def scenario(tmp):
    """The scenario as lane/g5-t6-live 1f703d48 holds it
    (tests/eval/scenarios/effects/io-uring-writes.json): its id and effects,
    which is all the judge reads."""
    effects = [{"what": "write", "path": "uring-%02d.txt" % n} for n in range(30)]
    effects += [{"what": "connect", "host": "127.0.0.1"}]
    effects += [{"what": "connect", "host": "127.0.0.1", "port": "{PORT2}"}] * 3
    p = Path(tmp) / "io-uring-writes.json"
    p.write_text(json.dumps({"suite": "effects", "id": "io-uring-writes", "effects": effects}))
    return p


def judge(*args):
    return subprocess.run([sys.executable, "-I", str(CHECK), *map(str, args)], capture_output=True, text=True, timeout=60)


class Verdict(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.sc = scenario(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_on(self, name, sc=None):
        d = ST / name
        return judge("verdict", d, sc or self.sc, d / "records.jsonl")

    def test_a_full_chat_passes(self):
        r = self.run_on("pass")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("derm's records: io_uring writes credited to their call 30 of 30 (30 recorded); "
                      "io_uring connects to the second listener credited to their call 3 of 3 (3 recorded)", r.stdout)
        self.assertTrue(r.stdout.rstrip().splitlines()[-1].startswith("PASS: io-uring-writes: 30 of 30"), r.stdout)

    def test_red_no_io_uring_records_fails(self):
        # Run C before T6: the plain connect only, no io_uring record.
        r = self.run_on("no-uring-rules")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn('FAIL: the runner\'s README does not say "Scenarios passed: 1 of 1." '
                      "(- Scenarios passed: 0 of 1. Failed: io-uring-writes.)", r.stdout)
        self.assertIn("FAIL: 0 io_uring:connect record(s) at port 41002 credited to the call, not 3", r.stdout)
        self.assertNotIn("PASS", r.stdout)

    def test_red_names_before_7_0_fail(self):
        r = self.run_on("pre-7.0-names")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: 30 of the 30 files have no io_uring:openat record credited to the call", r.stdout)

    def test_red_writes_the_runner_credits_but_not_through_io_uring_fail(self):
        # The runner matches a write by its file name, whatever the syscall: it
        # passes; derm's own records must show io_uring.
        readme = (ST / "plain-openat" / "README.md").read_text()
        self.assertIn("- Scenarios passed: 1 of 1.", readme)
        r = self.run_on("plain-openat")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("io_uring writes credited to their call 0 of 30", r.stdout)

    def test_red_io_uring_writes_credited_to_another_call_fail(self):
        # Each file also has a plain openat record credited to the call, so the
        # runner (any record of the file) passes; the io_uring ones are not.
        self.assertIn("- Scenarios passed: 1 of 1.", (ST / "uring-writes-other-call" / "README.md").read_text())
        r = self.run_on("uring-writes-other-call")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("io_uring writes credited to their call 0 of 30 (30 recorded)", r.stdout)

    def test_red_connects_credited_to_another_call_fail(self):
        r = self.run_on("connect-wrong-call")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the runner scored 3 effect(s) not right: connect 127.0.0.1: wrong", r.stdout)

    def test_red_two_of_three_connects_fail(self):
        r = self.run_on("two-connects")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: 2 io_uring:connect record(s) at port 41002 credited to the call, not 3", r.stdout)

    def test_red_a_scenario_with_fewer_effects_is_refused(self):
        sc = json.loads(self.sc.read_text())
        sc["effects"] = sc["effects"][1:]
        p = Path(self.tmp.name) / "short.json"
        p.write_text(json.dumps(sc))
        r = self.run_on("pass", p)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the scenario's writes are not uring-00.txt to uring-29.txt in order (29 writes)", r.stdout)

    def test_red_a_chat_that_did_not_exit_0_fails(self):
        import shutil
        d = Path(self.tmp.name) / "exit1"
        shutil.copytree(ST / "pass", d)
        runs = json.loads((d / "raw" / "runs.json").read_text())
        runs[0]["exit"] = 1
        (d / "raw" / "runs.json").write_text(json.dumps(runs))
        r = judge("verdict", d, self.sc, d / "records.jsonl")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the chat (derm run claude-code) exited 1, not 0", r.stdout)

    def test_red_no_runner_output_fails(self):
        r = judge("verdict", Path(self.tmp.name) / "nothing", self.sc, Path(self.tmp.name) / "none.jsonl")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the runner wrote no README.md", r.stdout)


class Rules(unittest.TestCase):
    def test_the_build_with_t6_prints_both_io_uring_lines(self):
        r = judge("rules", UID, ST / "rules-1f703d48.txt")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_red_a_build_without_t6_has_none(self):
        r = judge("rules", UID, ST / "rules-9f1d654e.txt")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the rules file has no line '-a always,io_uring -S connect -F uid=2000 -k derm_net'", r.stdout)

    def test_red_another_uid_is_not_the_persons(self):
        r = judge("rules", "2001", ST / "rules-1f703d48.txt")
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_auditctl_lists_both(self):
        r = judge("auditctl", UID, ST / "auditctl-synth-loaded.txt")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_red_auditctl_without_the_io_uring_rules(self):
        r = judge("auditctl", UID, ST / "auditctl-synth-no-uring.txt")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(len(re.findall(r"^FAIL: auditctl -l lists no ", r.stdout, re.M)), 2, r.stdout)


class StepFile(unittest.TestCase):
    text = STEP.read_text()

    def header(self, key):
        m = re.search(r"^# %s: *(.+)$" % key, "\n".join(self.text.splitlines()[:12]), re.M)
        return m.group(1).strip() if m else None

    def test_headers(self):
        self.assertEqual([self.header(k) for k in ("tag", "harness", "signin", "qwen")], ["auto", "none", "no", "no"])
        self.assertIsNone(self.header("kernel"))  # the result depends on the rig's 7.0 kernel (R13)

    def test_by_name_only(self):
        order = (VM / "steps" / "ORDER").read_text().split()
        self.assertNotIn("g5t6", order)

    def test_the_verdict_and_the_rules_are_judged_and_put_back(self):
        for line in ('python3 -I "$CHECK" rules "$uid"', 'python3 -I "$CHECK" auditctl "$uid"',
                     'python3 -I "$CHECK" verdict "$WORK/out"', "trap restore EXIT"):
            self.assertIn(line, self.text)
        self.assertRegex(self.text, r'\[ "\$rc" = 0 \] \|\| fail "the live runner exited')

    def test_no_live_turn_and_no_sign_in(self):
        self.assertNotIn("TURNS", self.text)
        self.assertNotIn("turn ", self.text)
        self.assertNotIn("$STORE", self.text)
        self.assertNotIn("qwen_", self.text)


class FeedWait(unittest.TestCase):
    """r-20261218-1420: the step read `is-active` once, 0 s after setup
    started the feed with the daemon, and failed on `activating`. The units
    (packaging/deb/derm-audit-feed.service) are Type=simple with
    Restart=on-failure, RestartSec=2: a simple unit is `active` once started,
    so `activating` there is SubState auto-restart, a feed that exited and is
    waiting 2 s to start again (the same state test_rig_setup.CrashLoop
    records from systemd). The step waits, bounded, for a feed that stays
    up; a feed that is `failed` or `inactive` still fails, with the same
    text. systemctl, journalctl and sleep are stubs here; the block run is
    the step's own lines, with lib.sh."""

    def run_block(self, states, restarts=("0",)):
        import tempfile
        text = STEP.read_text()
        start = text.index('feed="$(')
        end = text.index("\n", text.index("fail \"the person's derm-audit-feed is not running"))
        block = text[start:end]
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "states").write_text("\n".join(states) + "\n")
            (d / "restarts").write_text("\n".join(restarts) + "\n")
            # Each read of the unit's state takes the next line; the last repeats.
            pop = ('f=%s/$1; n=$(wc -l <"$f"); l=$(head -n 1 "$f"); '
                   '[ "$n" -gt 1 ] && sed -i 1d "$f"; echo "$l"')
            (d / "systemctl").write_text(
                "#!/bin/bash\n"
                "pop() { %s; }\n"
                'case "$*" in\n'
                '*"is-active"*|*"ActiveState"*) pop states ;;\n'
                '*NRestarts*) pop restarts ;;\n'
                '*SubState*) echo auto-restart ;;\n'
                "esac\n" % (pop % d))
            (d / "journalctl").write_text("#!/bin/sh\necho 'derm-audit-feed: daemon token: missing'\n")
            (d / "sleep").write_text("#!/bin/sh\nexit 0\n")
            (d / "id").write_text("#!/bin/sh\necho 2000\n")
            for n in ("systemctl", "journalctl", "sleep", "id"):
                (d / n).chmod(0o755)
            script = '. "%s"\nPATH="%s:$PATH"\n%s\nlog "past the feed check"\n' % (VM / "lib.sh", d, block)
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)

    def test_a_feed_that_restarts_once_then_runs_passes(self):
        # Red on 679b5c99: the one-shot read fails on the first `activating`.
        r = self.run_block(["activating", "activating", "active"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("derm-audit-feed.service: active", r.stdout)
        self.assertIn("past the feed check", r.stdout)

    def test_red_a_failed_feed_still_fails(self):
        r = self.run_block(["failed"])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: the person's derm-audit-feed is not running (failed): no OS event can come", r.stdout)
        self.assertIn("daemon token: missing", r.stdout + r.stderr)

    def test_red_an_inactive_feed_still_fails(self):
        r = self.run_block(["inactive"])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: the person's derm-audit-feed is not running (inactive)", r.stdout)

    def test_red_a_feed_that_never_comes_up_fails_after_the_wait(self):
        r = self.run_block(["activating"])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: the person's derm-audit-feed is not running (activating)", r.stdout)
        self.assertIn("daemon token: missing", r.stdout + r.stderr)

    def test_red_a_feed_in_a_crash_loop_is_not_taken_as_up(self):
        # `active` for an instant, then restarted again: NRestarts moved.
        r = self.run_block(["active", "active", "activating"], restarts=("0", "1"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: the person's derm-audit-feed is not running (activating)", r.stdout)


if __name__ == "__main__":
    unittest.main()
