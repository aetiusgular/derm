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

    def test_red_a_chat_not_run_as_the_person_fails(self):
        # r-20261218-1743: the VM has the agent account box; the runner passed no
        # --run-as you, and derm run refused the chat that named no account.
        r = self.run_on("account-refused")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the chat did not run as the person (raw/runs.json runAs None, not 'you')", r.stdout)
        self.assertIn("this machine has agent accounts (box)", r.stdout)

    def test_red_a_passing_chat_that_was_not_run_as_the_person_fails(self):
        # Red on 03bd3b9d: its judge passed this. The step's rules are the
        # person's uid; a chat whose runner record does not say it ran as the
        # person is not T6's run.
        import shutil
        for value in (None, "box", ""):
            d = Path(self.tmp.name) / ("noas-%s" % value)
            shutil.copytree(ST / "pass", d)
            runs = json.loads((d / "raw" / "runs.json").read_text())
            if value is None:
                del runs[0]["runAs"]
            else:
                runs[0]["runAs"] = value
            (d / "raw" / "runs.json").write_text(json.dumps(runs))
            r = judge("verdict", d, self.sc, d / "records.jsonl")
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("FAIL: the chat did not run as the person", r.stdout)
            self.assertNotIn("PASS", r.stdout)

    def test_the_account_refused_stand_in_scores_as_the_vm_run_did(self):
        # The stand-in's scoring lines are the ones r-20261218-1743's runner wrote
        # (readme-r-20261218-1743.md, verbatim from that log): its counts, row
        # and summary lines; the title, machine and version lines aside.
        real = (ST / "readme-r-20261218-1743.md").read_text().splitlines()
        mine = (ST / "account-refused" / "README.md").read_text().splitlines()
        keep = lambda lines: [x for x in lines if x.startswith(("- ", "| ")) and not x.startswith(("- Machine:", "- derm "))]  # noqa: E731
        self.assertEqual(len(keep(real)), 8)
        self.assertEqual(keep(mine), keep(real))

    def test_the_runner_record_says_the_chat_ran_as_the_person(self):
        runs = json.loads((ST / "pass" / "raw" / "runs.json").read_text())
        self.assertEqual(runs[0]["runAs"], "you")
        self.assertIn("as the person (`DERM_RUN_AS=you`", (ST / "pass" / "README.md").read_text())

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


class ListedOps(unittest.TestCase):
    """r-20261218-1706: auditctl -l listed derm's io_uring write rule as
    `-S openat,openat2,renameat,unlinkat`, without symlinkat and linkat, for
    uid 2000 and the account's 986 alike. Ubuntu 26.04's audit 1:4.1.2
    (built --with-io_uring, no patch touching it) prints io_uring ops only
    below IORING_OP_LAST, which audit-userspace defines as 37 when the
    macro is absent (src/auditctl-listing.c:36-37, loop at :174), and
    <linux/io_uring.h> declares IORING_OP_LAST as an enum member, not a
    macro: so ops 38 (symlinkat) and 39 (linkat) are never printed. The
    parse sets their bits (lib/libaudit.c audit_rule_io_uringbyname_data,
    audit_rule_syscall_data:1018-1028) and the kernel keeps the whole mask
    (kernel/auditfilter.c:281-282, 697-698 at v7.0). The listing is checked
    per op against that rule; the kernel's own mask is read by `kernel`."""

    def test_the_real_listing_passes(self):
        # Red on d6997fa8: the exact-text compare wanted symlinkat,linkat printed.
        r = judge("auditctl", UID, ST / "auditctl-r-20261218-1706.txt")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("auditctl -l cannot print symlinkat(38), linkat(39)", r.stdout)

    def test_an_audit_that_prints_every_op_passes(self):
        r = judge("auditctl", UID, ST / "auditctl-synth-loaded.txt")
        self.assertEqual(r.returncode, 0, r.stdout)

    def mutate(self, old, new):
        import tempfile
        text = (ST / "auditctl-r-20261218-1706.txt").read_text()
        self.assertIn(old, text)
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write(text.replace(old, new))
        try:
            return judge("auditctl", UID, f.name)
        finally:
            Path(f.name).unlink()

    def test_red_each_printable_write_op_missing_fails(self):
        for op in ("openat", "openat2", "renameat", "unlinkat"):
            ops = [o for o in ("openat", "openat2", "renameat", "unlinkat") if o != op]
            r = self.mutate("-S openat,openat2,renameat,unlinkat -F uid=2000",
                            "-S %s -F uid=2000" % ",".join(ops))
            self.assertEqual(r.returncode, 1, op + r.stdout)
            self.assertIn("missing %s" % op, r.stdout)

    def test_red_connect_missing_fails(self):
        r = self.mutate("-a always,io_uring -S connect -F uid=2000 -F key=derm_net\n", "")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: auditctl -l lists no io_uring rule for uid=2000 key=derm_net", r.stdout)

    def test_red_the_accounts_rule_is_not_the_persons(self):
        r = self.mutate("-F uid=2000 -F key=derm_write", "-F uid=2001 -F key=derm_write")
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_red_a_half_printed_list_is_neither_form(self):
        r = self.mutate("-S openat,openat2,renameat,unlinkat -F uid=2000",
                        "-S openat,openat2,renameat,unlinkat,symlinkat -F uid=2000")
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_red_still_on_no_io_uring_lines(self):
        r = judge("auditctl", UID, ST / "auditctl-synth-no-uring.txt")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(len(re.findall(r"^FAIL: auditctl -l lists no ", r.stdout, re.M)), 2, r.stdout)


class KernelRules(unittest.TestCase):
    """The kernel's own rules (AUDIT_LIST_RULES on NETLINK_AUDIT, read by
    `g5t6.py kernel-dump` as root in the VM), decoded from struct
    audit_rule_data: the one place that shows ops 38 and 39. Stand-ins
    (make_kernel.py): kernel-r-20261218-1743.hex is the four io_uring rule
    datagrams the VM run r-20261218-1743 logged, verbatim, framed by the real
    ack and NLMSG_DONE of kernel-empty-6.18.hex (this workspace's kernel, no
    rules); each kernel-r1743-*.hex is that recording with one named change."""

    def test_the_vm_kernels_rules_pass_and_decode_as_the_vm_printed_them(self):
        r = judge("kernel", UID, ST / "kernel-r-20261218-1743.hex")
        self.assertEqual(r.returncode, 0, r.stdout)
        log = (ST / "kernel-r-20261218-1743-kernel-lines.txt").read_text()
        self.assertEqual([x for x in r.stdout.splitlines() if x.startswith("kernel: ")], log.splitlines())
        self.assertIn("kernel: -a always,io_uring ops openat(18),openat2(28),renameat(35),unlinkat(36),symlinkat(38),"
                      "linkat(39) uid=2000 key=derm_write", r.stdout)
        self.assertIn("kernel: -a always,io_uring ops connect(16) uid=2000 key=derm_net", r.stdout)

    def test_the_stand_ins_are_the_recording_with_one_change(self):
        rec = (ST / "kernel-r-20261218-1743-rules.hex").read_text().split()
        whole = (ST / "kernel-r-20261218-1743.hex").read_text().split()
        frame = (ST / "kernel-empty-6.18.hex").read_text().split()
        self.assertEqual(whole, [frame[0], *rec, frame[1]])
        self.assertEqual(len(bytes.fromhex(frame[1])), 16)  # the real NLMSG_DONE (fix 2 review L1)
        for f in ST.glob("kernel-r1743-*.hex"):
            lines = f.read_text().split()
            self.assertEqual(lines[0][:8], frame[0][:8], f.name)
            if f.name != "kernel-r1743-refused.hex":
                self.assertEqual(lines[-1], frame[1], f.name)

    def test_red_ops_38_39_lost_is_a_named_product_finding(self):
        r = judge("kernel", UID, ST / "kernel-r1743-no-38-39.hex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: product finding: the kernel's io_uring rule for uid=2000 key=derm_write lacks "
                      "symlinkat(38), linkat(39)", r.stdout)

    def test_red_openat_lost_fails(self):
        r = judge("kernel", UID, ST / "kernel-r1743-no-openat.hex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("lacks openat(18)", r.stdout)

    def test_red_no_connect_rule_fails(self):
        r = judge("kernel", UID, ST / "kernel-r1743-no-connect.hex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the kernel holds no io_uring rule for uid=2000 key=derm_net", r.stdout)

    def test_red_no_io_uring_rule_fails(self):
        for name in ("kernel-r1743-exit-list.hex", "kernel-r1743-account-only.hex", "kernel-empty-6.18.hex"):
            r = judge("kernel", UID, ST / name)
            self.assertEqual(r.returncode, 1, name + r.stdout)
            self.assertEqual(len(re.findall(r"^FAIL: the kernel holds no io_uring rule for uid=2000", r.stdout, re.M)), 2,
                             name + r.stdout)

    def test_red_rules_on_another_list_are_not_derms(self):
        # Review of fix 2, L2 (g5t6.py's list-number filter): derm's four
        # recorded rules moved to the syscall exit list.
        r = judge("kernel", UID, ST / "kernel-r1743-exit-list.hex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertNotIn("kernel: ", r.stdout)

    def test_red_a_never_rule_is_not_derms(self):
        # L2 (the ALWAYS guard): the person's write rule with action never.
        r = judge("kernel", UID, ST / "kernel-r1743-never.hex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("kernel: -a action=0,io_uring ops openat(18)", r.stdout)
        self.assertIn("FAIL: the kernel holds no io_uring rule for uid=2000 key=derm_write", r.stdout)

    def test_red_a_rule_with_another_field_is_not_derms(self):
        # L2 (the two-field guard): the person's write rule with an arch field too.
        r = judge("kernel", UID, ST / "kernel-r1743-extra-field.hex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the kernel holds no io_uring rule for uid=2000 key=derm_write", r.stdout)
        self.assertNotIn("key=derm_net", "\n".join(x for x in r.stdout.splitlines() if x.startswith("FAIL")))

    def test_red_ops_derm_did_not_ask_for_fail(self):
        # L2 (the extra-ops check): the person's write rule also holds mkdirat (37).
        r = judge("kernel", UID, ST / "kernel-r1743-extra-op.hex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: the kernel's io_uring rule for uid=2000 key=derm_write holds ops derm did not ask for: 37",
                      r.stdout)
        self.assertNotIn("product finding", r.stdout)

    def test_red_a_refused_request_is_not_read_and_exits_3(self):
        # L2 (the NLMSG_ERROR branch) and L4 (exit 3: not judged).
        r = judge("kernel", UID, ST / "kernel-r1743-refused.hex")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("FAIL: the kernel refused AUDIT_LIST_RULES: errno 1", r.stdout)

    def test_red_a_truncated_reply_fails(self):
        import tempfile
        text = (ST / "kernel-r-20261218-1743.hex").read_text().splitlines()
        with tempfile.NamedTemporaryFile("w", suffix=".hex", delete=False) as f:
            f.write("\n".join(text[:-1]) + "\n")  # no NLMSG_DONE
        try:
            r = judge("kernel", UID, f.name)
        finally:
            Path(f.name).unlink()
        self.assertEqual(r.returncode, 3, r.stdout)  # L4: not judged
        self.assertIn("no NLMSG_DONE", r.stdout)


class KernelBlock(unittest.TestCase):
    """The step's own lines from the kernel read to its fail, with lib.sh;
    `kernel-dump` stubbed to copy a stand-in (netlink needs root in the VM)."""

    def run_block(self, standin):
        import tempfile
        text = STEP.read_text()
        start = text.index('python3 -I "$CHECK" kernel-dump')
        end = text.index("\nesac\n", text.index('python3 -I "$CHECK" kernel "$uid"')) + len("\nesac")
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "python3").write_text(
                '#!/bin/bash\nif [ "$3" = kernel-dump ]; then cp "%s" "$4"; exit; fi\nexec "%s" "$@"\n'
                % (ST / standin, sys.executable))
            (d / "python3").chmod(0o755)
            script = ('. "%s"\nPATH="%s:$PATH"\nCHECK="%s"\nKEEP="%s"\nuid=2000\n%s\nlog "past the kernel check"\n'
                      % (VM / "lib.sh", d, CHECK, d, text[start:end]))
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)

    def test_the_rules_derm_asked_for_pass(self):
        r = self.run_block("kernel-r-20261218-1743.hex")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("past the kernel check", r.stdout)
        self.assertEqual(len(re.findall(r"^[0-9a-f]{40,}$", r.stdout, re.M)), 4, r.stdout)  # the raw io_uring rules

    def test_red_lost_ops_fail_the_step_on_the_product_line(self):
        r = self.run_block("kernel-r1743-no-38-39.hex")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: product finding: the kernel's io_uring rule for uid=2000 key=derm_write lacks", r.stdout)
        self.assertIn("FAIL: the kernel does not hold every io_uring op derm's rules file asks for", r.stdout)
        self.assertNotIn("past the kernel check", r.stdout)

    def test_red_an_unread_reply_is_not_summed_up_as_a_lost_op(self):
        # Review of fix 2, L4: red on 03bd3b9d, whose summary said the kernel
        # does not hold every op for a reply it could not read.
        r = self.run_block("kernel-r1743-refused.hex")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: the kernel refused AUDIT_LIST_RULES: errno 1", r.stdout)
        self.assertIn("FAIL: the kernel's reply to AUDIT_LIST_RULES could not be read (the line above): "
                      "its rules were not judged", r.stdout)
        self.assertNotIn("does not hold every io_uring op", r.stdout)


class RunnerBlock(unittest.TestCase):
    """r-20261218-1743: the step's runner line, with lib.sh, gave the chat no
    account choice on a VM that has the agent account box, and derm run
    refused it ("this machine has agent accounts (box); choose one ...").
    The step's own lines from the clear of $WORK to the runner's exit check
    run here with as_person and the file commands stubbed; the stub records
    the runner's argv."""

    def run_block(self):
        import tempfile
        text = STEP.read_text()
        start = text.index('rm -rf -- "$WORK"')
        end = text.index("\n", text.index('[ "$rc" = 0 ] || fail "the live runner exited'))
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            stubs = "\n".join("%s() { :; }" % n for n in ("rm", "install", "cp", "chown", "chmod"))
            script = ('. "%s"\n%s\nrecords_mark() { echo 0; }\nrecords_since() { :; }\n'
                      'as_person() { printf "%%s\\n" "$@" >"%s/argv"; echo "effects live: 1 chats"; }\n'
                      'WORK=/nonexistent/g5t6 KEEP="%s" node=/usr/bin/node CLAUDE=/usr/local/bin/claude\n%s\n'
                      'log "past the runner"\n' % (VM / "lib.sh", stubs, d, d, text[start:end]))
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)
            argv = (d / "argv").read_text().splitlines() if (d / "argv").exists() else []
        return r, argv

    def test_red_the_runner_runs_the_chat_as_the_person(self):
        r, argv = self.run_block()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("past the runner", r.stdout)
        self.assertIn("--run-as", argv, argv)
        self.assertEqual(argv[argv.index("--run-as") + 1], "you", argv)
        self.assertIn("--only", argv)
        self.assertNotIn("--account", argv)
        self.assertIn("the chat as the person (DERM_RUN_AS=you)", r.stdout)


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
                     'python3 -I "$CHECK" kernel-dump "$KEEP/kernel-rules.hex"',
                     'python3 -I "$CHECK" kernel "$uid" "$KEEP/kernel-rules.hex"',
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
