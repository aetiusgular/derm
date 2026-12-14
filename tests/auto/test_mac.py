"""auto-mac, the rig's half of the Mac runner (goal G2a, acceptance 1 (a);
research note auto_G2a_P1b_rig.md), as installed with the worker: the queue's
Mac requests, the ssh line with its pinned host key, the results as m-<time>,
the unit and its timer, and Tony's rig block. No Mac and no network: ssh is a
stand-in. Ported from scripts/auto/mac/test_mac_rig.py on wip/g2a-p1b-rig
(9adca16a), where the module was rig.py."""

import contextlib
import io
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

from helpers import AutoCase, git
from autolib import mac as rig

REPO = Path(__file__).resolve().parents[2]
HERE = REPO / "scripts/auto/mac"

ADDR = "100.101.102.104"
HOSTKEY = "AAAAC3NzaC1lZDI1NTE5AAAAIGq0bWv8m2C8bXo1d0nQd8Bh6x0aVZ3hJ9zEk5u5b7c0"
OK_OUT = "mac-run: step versions as runner\nsw_vers 26.5.1\nmac-run: step versions exit 0\n"


def pins(d, addr=ADDR, line=None, conf=None):
    p = Path(d, "pins")
    p.mkdir()
    (p / "known_hosts").write_text(line if line is not None else f"{addr} ssh-ed25519 {HOSTKEY}\n")
    (p / "mac.json").write_text(json.dumps(conf if conf is not None else {"addr": addr, "user": "derm-runner",
                                                                           "allowUndo": False}))
    return str(p)


class Conf(unittest.TestCase):
    def test_the_pins_are_read_and_checked(self):
        with tempfile.TemporaryDirectory() as d:
            c = rig.load_conf(pins(d))
            self.assertEqual((c["addr"], c["user"], c["allowUndo"]), (ADDR, "derm-runner", False))

    def test_a_pin_that_is_not_one_ed25519_key_for_the_macs_address_is_refused(self):
        for line in (
            "",
            f"{ADDR} ssh-rsa {HOSTKEY}\n",
            f"100.101.102.105 ssh-ed25519 {HOSTKEY}\n",
            f"{ADDR} ssh-ed25519 {HOSTKEY}\n{ADDR} ssh-ed25519 {HOSTKEY}\n",
            f"* ssh-ed25519 {HOSTKEY}\n",
            f"@cert-authority {ADDR} ssh-ed25519 {HOSTKEY}\n",
        ):
            with self.subTest(line=line), tempfile.TemporaryDirectory() as d:
                with self.assertRaises(rig.ConfError):
                    rig.load_conf(pins(d, line=line))

    def test_the_address_is_one_tailnet_ipv4_and_the_user_is_derm_runner(self):
        for conf in (
            {"addr": "10.0.0.2", "user": "derm-runner", "allowUndo": False},
            {"addr": "100.128.0.1", "user": "derm-runner", "allowUndo": False},
            {"addr": "100.064.0.1", "user": "derm-runner", "allowUndo": False},
            {"addr": "100.64.0.1/10", "user": "derm-runner", "allowUndo": False},
            {"addr": ADDR, "user": "root", "allowUndo": False},
            {"addr": ADDR, "user": "derm-runner", "allowUndo": "yes"},
            {"addr": ADDR, "user": "derm-runner"},
        ):
            with self.subTest(conf=conf), tempfile.TemporaryDirectory() as d:
                with self.assertRaises(rig.ConfError):
                    rig.load_conf(pins(d, addr=conf["addr"], conf=conf))


class Request(unittest.TestCase):
    CONF = {"addr": ADDR, "user": "derm-runner", "allowUndo": False}

    def test_a_request_names_listed_steps_by_mac_runs_own_pattern(self):
        self.assertEqual(rig.validate({"id": "m-20261213-1900", "steps": ["versions", "macinfo"]}, self.CONF), [])
        self.assertEqual(rig.validate({"id": "m-20261213-1900-2", "steps": ["versions"]}, self.CONF), [])

    def test_anything_else_is_refused(self):
        for req in (
            {"id": "r-20261213-1900", "steps": ["versions"]},
            {"id": "m-20261213-1900\n", "steps": ["versions"]},
            {"id": "m-2026121-1900", "steps": ["versions"]},
            {"id": "m-20261213-1900", "steps": []},
            {"id": "m-20261213-1900", "steps": "versions"},
            {"id": "m-20261213-1900", "steps": ["Versions"]},
            {"id": "m-20261213-1900", "steps": ["versions extra"]},
            {"id": "m-20261213-1900", "steps": ["versions;id"]},
            {"id": "m-20261213-1900", "steps": ["../versions"]},
            {"id": "m-20261213-1900", "steps": ["a" * 33]},
            {"id": "m-20261213-1900", "steps": ["versions", "versions"]},
            {"id": "m-20261213-1900", "steps": ["s%d" % n for n in range(11)]},
            {"id": "m-20261213-1900", "steps": ["versions"], "commit": "0" * 40},
            ["versions"],
        ):
            with self.subTest(req=req):
                self.assertNotEqual(rig.validate(req, self.CONF), [])

    def test_undo_from_the_queue_needs_roots_flag(self):
        req = {"id": "m-20261213-1900", "steps": ["undo"]}
        self.assertIn("undo", " ".join(rig.validate(req, self.CONF)))
        self.assertEqual(rig.validate(req, {**self.CONF, "allowUndo": True}), [])

    def test_the_vm_workers_queue_glob_does_not_reach_the_mac_queue(self):
        # worker.py _take: sorted((repo / "queue").glob("*.json")).
        with tempfile.TemporaryDirectory() as d:
            q = Path(d, rig.QUEUE)
            q.mkdir(parents=True)
            (q / "m-20261213-1900.json").write_text("{}")
            self.assertEqual(list(Path(d, "queue").glob("*.json")), [])
        self.assertEqual(rig.QUEUE, "queue/mac")


class Ssh(unittest.TestCase):
    CONF = {"addr": ADDR, "user": "derm-runner", "allowUndo": False}

    def test_the_line_pins_the_host_key_and_reads_no_config(self):
        a = rig.ssh_argv(self.CONF, "versions", key="/k", pins="/p")
        self.assertEqual(a[:5], ["/usr/bin/ssh", "-F", "none", "-4", "-T"])
        self.assertEqual(a[-2:], [f"derm-runner@{ADDR}", "versions"])
        opts = [a[i + 1] for i, x in enumerate(a) if x == "-o"]
        for want in (
            "IdentitiesOnly=yes",
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=/p/known_hosts",
            "GlobalKnownHostsFile=/dev/null",
            "HostKeyAlgorithms=ssh-ed25519",
            "UpdateHostKeys=no",
            "ClearAllForwardings=yes",
            "ForwardAgent=no",
            "ControlMaster=no",
            "ControlPath=none",
            "PermitLocalCommand=no",
        ):
            self.assertIn(want, opts)
        self.assertEqual(a[a.index("-i") + 1], "/k")
        self.assertNotIn("-t", a)
        self.assertNotIn("-A", a)

    def test_what_each_exit_means(self):
        for rc, out, want in (
            (0, OK_OUT, "pass"),
            (64, "mac-run: refused: no step named x\n", "refused"),
            (75, "mac-run: refused: 3 GB free on /Users, below the floor of 23 GB; no step run\n", "floor"),
            (255, "ssh: connect to host 100.101.102.104 port 22: Operation timed out\n", "unreachable"),
            (255, "mac-run: step versions as runner\nmac-run: step versions exit 255\n", "fail"),
            (1, "mac-run: step versions exit 1\n", "fail"),
            ("a timeout", "", "timeout"),
        ):
            with self.subTest(rc=rc):
                self.assertEqual(rig.verdict(rc, out), want)

    def test_the_log_keeps_text_and_drops_escapes_and_a_private_keys_whole_block(self):
        # Changed with review RG-5: the whole block from BEGIN to END is
        # withheld, not only the armour line, so the input now has a body
        # and an END line, and one withheld line stands for all three.
        text = ("ok\x1b[31mred\x1b[0m\x1b]52;c;aGk=\x07\tend\r\nnext\x00\n-----BEGIN OPENSSH PRIVATE KEY-----\n"
                "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH PRIVATE KEY-----\nlast\n")
        got = rig.clean(text)
        self.assertEqual(got, "okred\tend\nnext\n[withheld: a private key's block]\nlast\n")
        self.assertEqual(len(rig.clean("x" * (rig.LOG_MAX + 50))), rig.LOG_MAX)

    def test_rg5_a_block_with_no_end_is_withheld_to_the_end(self):
        got = rig.clean("a\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nmore\n")
        self.assertEqual(got, "a\n[withheld: a private key's block]\n")

    def test_rg1_the_macs_address_never_reaches_a_log(self):
        for text in (
            f"ssh: connect to host {ADDR} port 22: Operation timed out\n",
            f"derm-runner@{ADDR}: Permission denied (publickey).\n",
            f"mac-run: step versions as runner\ninet {ADDR} netmask 0xffffffff\nmac-run: step versions exit 0\n",
            f"[{ADDR}]:22 and {ADDR}:22\n",
        ):
            with self.subTest(text=text):
                got = rig.clean(text, ADDR)
                self.assertNotIn(ADDR, got)
                self.assertIn("<the Mac>", got)
        # Only the address itself: a longer number is left whole.
        self.assertEqual(rig.clean(f"{ADDR}5 1{ADDR}\n", ADDR), f"{ADDR}5 1{ADDR}\n")

    def test_rg1_an_unreachable_macs_log_is_one_fixed_sentence(self):
        runs = rig.run_steps({"addr": ADDR, "user": "derm-runner"}, ["versions"],
                             lambda argv, limit: (255, f"ssh: connect to host {ADDR} port 22: No route to host\n"))
        self.assertEqual(runs[0]["result"], "unreachable")
        self.assertEqual(runs[0]["log"], rig.UNREACHABLE)
        self.assertNotIn(ADDR, rig.UNREACHABLE)

    def test_rg6_ids_and_addresses_take_ascii_digits_only(self):
        arabic = "".join(chr(0x0660 + int(c)) for c in "20261213")
        self.assertNotEqual(rig.validate({"id": f"m-{arabic}-1900", "steps": ["versions"]}, Request.CONF), [])
        self.assertFalse(rig.tailnet_v4("100.\u0661\u0660\u0661.0.1"))


class Handle(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.repo = self.d / "repo"
        (self.repo / rig.QUEUE).mkdir(parents=True)
        self.conf = rig.load_conf(pins(self.d))
        self.tries = self.d / "mac-tries.json"
        self.calls = []

    def queue(self, req, name=None):
        p = self.repo / rig.QUEUE / ((name or req["id"]) + ".json")
        p.write_text(json.dumps(req))
        return p

    def runner(self, answers):
        def run(argv, limit):
            self.calls.append(argv[-1])
            return answers[argv[-1]]

        return run

    def handle(self, answers):
        return rig.handle(self.repo, self.conf, self.runner(answers), self.tries, "2026-12-13T19:00:00Z")

    def test_a_request_runs_each_step_and_writes_m_time(self):
        q = self.queue({"id": "m-20261213-1900", "steps": ["versions", "macinfo"]})
        what = self.handle({"versions": (0, OK_OUT), "macinfo": (0, "csrutil status: enabled\nmac-run: step macinfo exit 0\n")})
        self.assertEqual(what, ("done", "m-20261213-1900"))
        self.assertFalse(q.exists())
        rd = self.repo / "results/m-20261213-1900"
        r = json.loads((rd / "result.json").read_text())
        self.assertEqual((r["id"], r["kind"], r["status"]), ("m-20261213-1900", "mac", "done"))
        self.assertEqual({s: v["result"] for s, v in r["steps"].items()}, {"versions": "pass", "macinfo": "pass"})
        self.assertEqual((rd / "steps/versions.log").read_text(), OK_OUT)
        self.assertEqual(self.calls, ["versions", "macinfo"])
        # Nothing of the pins leaves: not the address, not the host key.
        for f in rd.rglob("*"):
            if f.is_file():
                self.assertNotIn(ADDR, f.read_text())
                self.assertNotIn(HOSTKEY, f.read_text())

    def test_an_unreachable_mac_holds_the_request_then_gives_up_after_three_tries(self):
        q = self.queue({"id": "m-20261213-1900", "steps": ["versions", "macinfo"]})
        down = {"versions": (255, "ssh: connect to host port 22: No route to host\n")}
        for _ in (1, 2):
            self.assertEqual(self.handle(down), ("held", "m-20261213-1900"))
            self.assertTrue(q.exists())
            self.assertFalse((self.repo / "results/m-20261213-1900").exists())
        self.assertEqual(self.handle(down), ("unreachable", "m-20261213-1900"))
        self.assertFalse(q.exists())
        r = json.loads((self.repo / "results/m-20261213-1900/result.json").read_text())
        self.assertEqual(r["status"], "unreachable")
        self.assertEqual(r["steps"]["macinfo"]["result"], "not run")
        self.assertEqual(self.calls, ["versions"] * 3)

    def test_a_step_that_loses_the_mac_midway_stops_the_rest(self):
        self.queue({"id": "m-20261213-1900", "steps": ["versions", "macinfo", "other"]})
        what = self.handle({"versions": (0, OK_OUT), "macinfo": (255, "Connection closed by remote host\n")})
        self.assertEqual(what, ("done", "m-20261213-1900"))
        r = json.loads((self.repo / "results/m-20261213-1900/result.json").read_text())
        self.assertEqual([r["steps"][s]["result"] for s in ("versions", "macinfo", "other")],
                         ["pass", "unreachable", "not run"])

    def test_a_bad_request_is_refused_with_its_reasons(self):
        q = self.queue({"id": "m-20261213-1900", "steps": ["versions;id"]})
        self.assertEqual(self.handle({}), ("refused", "m-20261213-1900"))
        self.assertFalse(q.exists())
        r = json.loads((self.repo / "results/m-20261213-1900/result.json").read_text())
        self.assertEqual((r["status"], r["kind"]), ("refused", "mac"))
        self.assertTrue(r["why"])
        self.assertEqual(self.calls, [])

    def test_a_file_with_no_good_id_is_removed_and_writes_nothing(self):
        q = self.queue({"steps": ["versions"]}, name="junk")
        self.assertEqual(self.handle({}), ("refused", None))
        self.assertFalse(q.exists())
        self.assertFalse((self.repo / "results").exists())

    def test_an_empty_queue_does_nothing(self):
        self.assertIsNone(self.handle({}))

    def test_rg4_an_id_whose_results_exist_is_refused_and_the_old_results_are_kept(self):
        q = self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        old = self.repo / "results/m-20261213-1900"
        (old / "steps").mkdir(parents=True)
        (old / "result.json").write_text("old")
        self.assertEqual(self.handle({"versions": (0, OK_OUT)}), ("refused", "m-20261213-1900"))
        self.assertFalse(q.exists())
        self.assertEqual((old / "result.json").read_text(), "old")
        self.assertEqual(self.calls, [])

    def test_rg2_a_link_anywhere_on_the_way_is_refused_and_nothing_outside_is_touched(self):
        outside = self.d / "outside"
        outside.mkdir()
        (outside / "inflight.json").write_text(json.dumps({"id": "m-20261213-1900", "steps": ["versions"]}))
        cases = {
            "queue/mac": lambda: (os.rmdir(self.repo / rig.QUEUE), os.symlink(outside, self.repo / rig.QUEUE)),
            "queue": lambda: (os.rmdir(self.repo / rig.QUEUE), os.rmdir(self.repo / "queue"),
                              (outside / "mac").mkdir(), (outside / "mac" / "m-20261213-1900.json").write_text("{}"),
                              os.symlink(outside, self.repo / "queue")),
            "the request": lambda: os.symlink(outside / "inflight.json", self.repo / rig.QUEUE / "m-20261213-1900.json"),
        }
        for name, make in cases.items():
            with self.subTest(link=name):
                self.setUp()
                outside = self.d / "outside"
                outside.mkdir()
                (outside / "inflight.json").write_text(json.dumps({"id": "m-20261213-1900", "steps": ["versions"]}))
                make()
                before = sorted(str(x) for x in outside.rglob("*"))
                what = self.handle({"versions": (0, OK_OUT)})
                self.assertEqual(what[0], "refused", what)
                self.assertEqual(sorted(str(x) for x in outside.rglob("*")), before)
                self.assertEqual(self.calls, [])

    def test_rg2_a_linked_results_folder_is_refused_before_any_step(self):
        outside = self.d / "outside"
        outside.mkdir()
        os.symlink(outside, self.repo / "results")
        q = self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        self.assertEqual(self.handle({"versions": (0, OK_OUT)})[0], "refused")
        self.assertEqual(list(outside.iterdir()), [])
        self.assertTrue(q.exists())
        self.assertEqual(self.calls, [])

    def test_rg3_no_lock_is_held_while_steps_run(self):
        held = []

        @contextlib.contextmanager
        def locked(phase):
            held.append(phase)
            try:
                yield
            finally:
                held.remove(phase)

        def run(argv, limit):
            self.assertEqual(held, [], "a lock was held while a step ran")
            return 0, OK_OUT

        self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        phases = []

        @contextlib.contextmanager
        def recording(phase):
            phases.append(phase)
            with locked(phase):
                yield

        what = rig.handle(self.repo, self.conf, run, self.tries, "2026-12-13T19:00:00Z", locked=recording)
        self.assertEqual(what, ("done", "m-20261213-1900"))
        # Changed with review RG-8: a third short hold clears the in-flight mark.
        self.assertEqual(phases, ["take", "write", "clear"])

    def test_rg7_a_plain_file_where_a_folder_belongs_is_a_clean_refusal(self):
        # core.symlinks=false checks a committed link out as a plain file.
        for where in ("queue", rig.QUEUE, "results"):
            with self.subTest(where=where):
                self.setUp()
                if where == "results":
                    self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
                else:
                    os.rmdir(self.repo / rig.QUEUE)
                    if where == "queue":
                        os.rmdir(self.repo / "queue")
                p = self.repo / where
                p.write_text("/var/lib/derm-auto\n")
                what = self.handle({"versions": (0, OK_OUT)})
                self.assertEqual(what[0], "refused", what)
                self.assertEqual(p.read_text(), "/var/lib/derm-auto\n")
                self.assertEqual(self.calls, [])

    def test_rg8_a_second_auto_mac_does_not_take_a_request_in_flight(self):
        self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        inner = []

        def run(argv, limit):
            # A second auto-mac starts while this one's step runs.
            inner.append(rig.handle(self.repo, self.conf, lambda _argv, _limit: self.fail("ran twice"), self.tries,
                                    "2026-12-13T19:00:01Z"))
            return 0, OK_OUT

        what = rig.handle(self.repo, self.conf, run, self.tries, "2026-12-13T19:00:00Z")
        self.assertEqual(what, ("done", "m-20261213-1900"))
        self.assertEqual(inner, [("busy", "m-20261213-1900")])
        # Done, so nothing is in flight any more.
        self.assertIsNone(self.handle({}))

    def test_rg8_a_mark_left_by_a_run_that_died_expires(self):
        self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        rig._write_json(self.tries.with_name("mac-inflight.json"),
                        {"id": "m-20261213-1900", "since": time.time() - rig.INFLIGHT_MAX - 1})
        self.assertEqual(self.handle({"versions": (0, OK_OUT)}), ("done", "m-20261213-1900"))

    def test_nit1_the_mark_is_renewed_after_each_step(self):
        self.queue({"id": "m-20261213-1900", "steps": ["versions", "macinfo", "other"]})
        mark = self.tries.with_name("mac-inflight.json")
        writes = []
        real = rig._write_json

        def spy(path, obj):
            if Path(path) == mark:
                writes.append(obj["id"])
            return real(path, obj)

        with unittest.mock.patch.object(rig, "_write_json", spy):
            self.handle({s: (0, OK_OUT) for s in ("versions", "macinfo", "other")})
        # Changed with review RG-9: once when taken, once after each of the
        # three steps, and twice in the write hold (when its lock is taken
        # and before the commit), so six, not four.
        self.assertEqual(writes, ["m-20261213-1900"] * 6)
        # Changed with review RG-9: the limit is the longest gap between
        # renewals, one step or the results lock's longest wait, with 600 s
        # more; still one gap, never a fixed ten steps from the start.
        self.assertEqual(rig.INFLIGHT_MAX, rig.STEP_LIMIT + rig.LOCK_WAIT + 600)
        self.assertLess(rig.INFLIGHT_MAX, rig.MAX_STEPS * rig.STEP_LIMIT)

    def test_nit2_a_malformed_mark_is_stale(self):
        for bad in ({"id": "m-20261213-1900", "since": "soon"}, {"id": "m-20261213-1900", "since": None},
                    {"id": "m-20261213-1900", "since": [1]}, ["m-20261213-1900"], "x"):
            with self.subTest(mark=bad):
                self.setUp()
                self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
                rig._write_json(self.tries.with_name("mac-inflight.json"), bad)
                self.assertEqual(self.handle({"versions": (0, OK_OUT)}), ("done", "m-20261213-1900"))

    def test_the_oldest_request_goes_first(self):
        self.queue({"id": "m-20261213-1901", "steps": ["macinfo"]})
        self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        self.assertEqual(self.handle({"versions": (0, OK_OUT)}), ("done", "m-20261213-1900"))


class RigBlock(unittest.TestCase):
    BLOCK = HERE / "rig-block.sh"

    def inputs(self, *args):
        p = subprocess.run(["bash", str(self.BLOCK), *args], capture_output=True, text=True, check=False,
                           env={"PATH": "/usr/bin:/bin", "DERM_RIG_INPUTS_ONLY": "1"})
        return p.returncode, (p.stdout + p.stderr).strip().splitlines()[-1]

    def test_it_parses_and_takes_none_or_both_inputs(self):
        subprocess.run(["bash", "-n", str(self.BLOCK)], check=True)
        fp = "SHA256:" + "A" * 43
        self.assertEqual(self.inputs(), (0, "derm rig block: inputs ok; nothing changed"))
        self.assertEqual(self.inputs(ADDR, fp), (0, "derm rig block: inputs ok; nothing changed"))
        for args in ((ADDR,), (ADDR, "SHA256:short"), ("10.0.0.2", fp), ("100.64.0.01", fp), (ADDR, fp, "x"),
                     (f"{ADDR};id", fp), (ADDR, "MD5:" + "a" * 43)):
            with self.subTest(args=args):
                rc, last = self.inputs(*args)
                self.assertEqual(rc, 1, last)
                self.assertIn("STOPPED", last)

    def test_the_key_is_derm_autos_own_made_once_by_root(self):
        text = self.BLOCK.read_text()
        self.assertIn(
            '[ -e "$KEY" ] || runuser -u derm-auto -- /usr/bin/ssh-keygen -q -t ed25519 -N \'\' '
            '-C "derm mac runner on $(hostname)" -f "$KEY"',
            text,
        )
        self.assertIn("KEY=/var/lib/derm-auto/.ssh/mac-runner", text)
        self.assertIn('[ "$(stat -c \'%U %a\' "$KEY")" = "derm-auto 600" ]', text)

    def test_it_pins_only_the_fingerprint_tony_read_on_the_mac_into_roots_folder(self):
        text = self.BLOCK.read_text()
        scan = text.index('ssh-keyscan -4 -t ed25519 -T 10 "$MAC_ADDR"')
        check = text.index('[ "$fp" = "$MAC_FP" ] || stop')
        pin = text.index('install -m 0644 -o root -g root "$t/scan" "$PINS/known_hosts"')
        self.assertLess(scan, check)
        self.assertLess(check, pin)
        self.assertIn("PINS=/etc/derm-auto/mac", text)
        self.assertIn('"allowUndo": false', text)

    # Tony's rig block on 14 Dec stopped at step 2 with "gave 2 host key lines,
    # not one ed25519 key": OpenSSH 9.8 and later print the server's banner as a
    # comment line on stdout (ssh-keyscan.c, `fprintf(stdout, "%c %s:%d %s\n",`
    # under `!quiet`; V_9_7_P1 printed it on stderr). The output below is the
    # shape his scan gave, with a key made here. Step 2 runs as written in the
    # block, with stand-ins for ssh-keyscan and ssh-keygen -lf only.
    KEY_B64 = "AAAAC3NzaC1lZDI1NTE5AAAAIGl0IGlzIGEgdGVzdCBrZXkgZm9yIHRoZSByaWcgYmxvY2s="

    def step2(self, scan_out, fp=None):
        import base64
        import hashlib
        text = self.BLOCK.read_text()
        start = text.index('\techo "== 2. the Mac\'s host key')
        end = text.index('[ "$fp" = "$MAC_FP" ] || stop')
        end = text.index("\n", end)
        body = text[start:end]
        want = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(self.KEY_B64)).digest()).decode().rstrip("=")
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "ssh-keyscan").write_text("#!/bin/sh\ncat <<'X'\n" + scan_out + "X\n")
            # ssh-keygen -lf: the fingerprint of each key line, comments skipped, as OpenSSH does.
            (d / "ssh-keygen").write_text(
                "#!/usr/bin/env python3\nimport base64, hashlib, sys\n"
                "for l in open(sys.argv[2]):\n"
                "    if l.startswith('#') or not l.strip(): continue\n"
                "    b = base64.b64decode(l.split()[2])\n"
                "    print('256', 'SHA256:' + base64.b64encode(hashlib.sha256(b).digest()).decode().rstrip('='), "
                "'no comment (ED25519)')\n")
            for f in ("ssh-keyscan", "ssh-keygen"):
                (d / f).chmod(0o755)
            script = ("set -u\nt=''\nstop() { echo \"STOPPED: $*\"; exit 1; }\n"
                      f"MAC_ADDR={ADDR}\nMAC_FP='{fp or want}'\n" + body +
                      '\necho "scan holds: $(cat "$t/scan")"\necho OK\n')
            p = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                               env={"PATH": f"{d}:/usr/bin:/bin"}, check=False)
        return p.returncode, p.stdout + p.stderr

    def test_step2_reads_openssh_10_5s_banner_line_and_pins_the_key_line_alone(self):
        key = f"{ADDR} ssh-ed25519 {self.KEY_B64}"
        rc, out = self.step2(f"# {ADDR}:22 SSH-2.0-OpenSSH_10.5\n{key}\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("OK", out)
        # known_hosts must stay one line: mac.load_conf refuses any other count.
        self.assertIn(f"scan holds: {key}\n", out)

    def test_step2_still_refuses_every_other_answer(self):
        key = f"{ADDR} ssh-ed25519 {self.KEY_B64}"
        for name, scan, fp in (
            ("two keys", f"{key}\n{key}\n", None),
            ("two keys after a banner", f"# {ADDR}:22 SSH-2.0-OpenSSH_10.5\n{key}\n{key}\n", None),
            ("a banner alone", f"# {ADDR}:22 SSH-2.0-OpenSSH_10.5\n", None),
            ("nothing", "", None),
            ("not ed25519", f"{ADDR} ssh-rsa {self.KEY_B64}\n", None),
            ("another address", f"100.64.0.9 ssh-ed25519 {self.KEY_B64}\n", None),
            ("another fingerprint", f"# {ADDR}:22 SSH-2.0-OpenSSH_10.5\n{key}\n", "SHA256:" + "A" * 43),
        ):
            with self.subTest(name):
                rc, out = self.step2(scan, fp)
                self.assertEqual(rc, 1, out)
                self.assertIn("STOPPED", out)
                self.assertNotIn("OK", out)

    def test_rg_block_root_prints_the_public_key_as_derm_auto_after_a_link_check(self):
        text = self.BLOCK.read_text()
        links = text.index('[ ! -L "$VAR/.ssh" ] && [ ! -L "$KEY" ] && [ ! -L "$KEY.pub" ] ||')
        self.assertLess(links, text.index('[ "$(stat -c \'%U %a\' "$KEY")" = "derm-auto 600" ]'))
        self.assertIn('runuser -u derm-auto -- /bin/cat "$KEY.pub" || stop', text)
        self.assertNotIn('\tcat "$KEY.pub"', text)

    def test_rg_block_each_install_and_write_is_checked(self):
        text = self.BLOCK.read_text()
        for line in (
            'install -d -m 0755 -o root -g root "$PINS" || stop',
            'install -m 0644 -o root -g root "$t/scan" "$PINS/known_hosts" || stop',
            '"$MAC_ADDR" >"$t/mac.json" || stop',
            'install -m 0644 -o root -g root "$t/mac.json" "$PINS/mac.json" || stop',
        ):
            self.assertIn(line, text)

    def test_the_blocks_own_test_step_uses_the_workers_ssh_line(self):
        text = self.BLOCK.read_text()
        m = re.search(r"(?m)^\s*out=\$\(runuser -u derm-auto -- timeout 120 (/usr/bin/ssh .*?) versions <", text)
        self.assertIsNotNone(m)
        line = m.group(1).replace('"$KEY"', "/k").replace('"$PINS', "/p").replace('/known_hosts"', "/known_hosts")
        line = line.replace('"derm-runner@$MAC_ADDR"', f"derm-runner@{ADDR}")
        want = rig.ssh_argv({"addr": ADDR, "user": "derm-runner"}, "versions", key="/k", pins="/p")[:-1]
        self.assertEqual(line.split(), want)


class Installed(AutoCase):
    """Joined to autolib: one run takes the request under the results lock
    with sync's wall, writes and pushes m-<id> through commit_push, scrubbed."""

    def setUp(self):
        super().setUp()
        self.pins = pins(self.tmp)
        # Changed with review round 17 (the pins nit): the pins are always
        # mac.PINS, as the unit's conditions name them; config no longer moves
        # them, so the tests point the module's own constant at theirs.
        p = unittest.mock.patch.object(rig, "PINS", self.pins)
        p.start()
        self.addCleanup(p.stop)
        self.write_cfg(mac_key=str(self.tmp / "key"))

    def queue_remote(self, req):
        c = self.tmp / "pusher"
        if not c.exists():
            git(self.tmp, "clone", "-q", str(self.remote), str(c))
            for k, v in (("user.name", "p"), ("user.email", "p@example.invalid")):
                git(c, "config", k, v)
        git(c, "pull", "-q")
        (c / "queue" / "mac").mkdir(parents=True, exist_ok=True)
        (c / "queue" / "mac" / (req["id"] + ".json")).write_text(json.dumps(req))
        git(c, "add", "-A")
        git(c, "commit", "-qm", "a Mac request")
        git(c, "push", "-q")

    def test_a_run_writes_and_pushes_m_time_and_takes_the_request_out(self):
        self.queue_remote({"id": "m-20261204-1000", "steps": ["versions"]})
        seen = []

        def ssh(argv, limit):
            seen.append(argv)
            return 0, OK_OUT + "token=" + "x" * 3 + "\n"

        self.assertEqual(rig.run(rig.load_cfg(), runner=ssh), ("done", "m-20261204-1000"))
        r = json.loads(self.remote_file("results/m-20261204-1000/result.json"))
        self.assertEqual((r["kind"], r["status"], r["steps"]["versions"]["result"]), ("mac", "done", "pass"))
        self.assertIsNone(self.remote_file("queue/mac/m-20261204-1000.json"))
        self.assertIn("-i", seen[0])
        self.assertEqual(seen[0][seen[0].index("-i") + 1], str(self.tmp / "key"))
        self.assertIn("UserKnownHostsFile=%s/known_hosts" % self.pins, seen[0])

    def test_a_link_in_derm_vm_results_runs_nothing(self):
        self.queue_remote({"id": "m-20261204-1001", "steps": ["versions"]})
        c = self.tmp / "pusher"
        git(c, "pull", "-q")
        (c / "labels").symlink_to("/etc")
        git(c, "add", "-A")
        git(c, "commit", "-qm", "a link")
        git(c, "push", "-q")
        self.assertIsNone(rig.run(rig.load_cfg(), runner=lambda _argv, _limit: self.fail("ran")))
        self.assertIsNone(self.remote_file("results/m-20261204-1001/result.json"))

    def test_the_pins_that_cannot_be_read_run_nothing(self):
        # Changed with the pins nit: the pins moved by mac.PINS, not config.
        with unittest.mock.patch.object(rig, "PINS", str(self.tmp / "no-pins")):
            self.queue_remote({"id": "m-20261204-1002", "steps": ["versions"]})
            self.assertEqual(rig.main([]), 2)

    def test_nit_config_cannot_move_the_pins_from_where_the_unit_looks(self):
        other = self.tmp / "other-pins"
        other.mkdir()
        self.write_cfg(mac_pins=str(other), mac_key=str(self.tmp / "key"))
        self.queue_remote({"id": "m-20261204-1003", "steps": ["versions"]})
        seen = []
        rig.run(rig.load_cfg(), runner=lambda argv, limit: seen.append(argv) or (0, OK_OUT))
        self.assertIn("UserKnownHostsFile=%s/known_hosts" % self.pins, seen[0])


class Wiring(unittest.TestCase):
    """The unit, its timer, the launcher, and rig-setup's and the upgrade's
    handling of them, as the worker's and watcher's."""

    def test_the_launcher_and_the_cli_name_it(self):
        self.assertIn('cli.main("auto-mac", sys.argv[1:])', (REPO / "scripts/auto/bin/auto-mac").read_text())
        self.assertIn('"auto-mac": mac.main', (REPO / "scripts/auto/lib/autolib/cli.py").read_text())

    def test_the_unit_is_hardened_as_the_workers(self):
        units = REPO / "scripts/auto/units"
        t = (units / "derm-auto-mac.service").read_text()
        for line in (
            "Type=oneshot", "User=derm-auto", "Group=derm-auto", "ExecStart=/usr/local/lib/derm-auto/bin/auto-mac",
            "ConditionPathExists=!/var/lib/derm-auto-root/bootloop", "NoNewPrivileges=yes", "ProtectSystem=strict",
            "ProtectHome=yes", "PrivateTmp=yes", "ReadWritePaths=/var/lib/derm-auto",
            "Environment=HOME=/var/lib/derm-auto",
        ):
            self.assertIn(line + "\n", t)
        worker = (units / "derm-auto-worker.service").read_text()
        for line in worker.splitlines():
            if line.startswith(("Environment=\"GIT_SSH_COMMAND", "NoExecPaths=")):
                self.assertIn(line, t)
        timer = (units / "derm-auto-mac.timer").read_text()
        self.assertIn("OnUnitInactiveSec=1min", timer)
        self.assertIn("WantedBy=timers.target", timer)

    def test_rig_setup_starts_stops_and_waits_for_it_as_for_the_worker(self):
        text = (REPO / "scripts/auto/rig-setup.sh").read_text()
        self.assertIn("for t in derm-auto-watch.timer derm-auto-worker.timer derm-auto-mac.timer; do", text)
        body = text[text.index("pause_worker() {"):text.index("\n}\n", text.index("pause_worker() {"))]
        self.assertIn("for t in derm-auto-worker.timer derm-auto-watch.timer derm-auto-mac.timer; do", body)
        self.assertIn("for s in derm-auto-worker.service derm-auto-watch.service derm-auto-mac.service; do", body)
        self.assertIn("unit_busy derm-auto-mac.service", body)

    def test_the_upgrades_undo_and_rig_undo_stop_it_and_wait(self):
        up = (REPO / "scripts/auto/rig-upgrade.sh").read_text()
        self.assertIn("for t in derm-auto-worker.timer derm-auto-watch.timer derm-auto-mac.timer; do", up)
        self.assertIn("busy derm-auto-mac.service", up)
        self.assertIn("the worker's, watcher's and Mac runner's timers", up)
        undo = (REPO / "scripts/auto/rig-undo.sh").read_text()
        self.assertIn("derm-auto-mac.timer", undo)
        self.assertIn("derm-auto-mac.service", undo)


class NotSetUp(unittest.TestCase):
    """Review AM-2: a Mac runner that is not set up is not a failure. What
    the tests show without systemd, and what only a real systemd shows, is
    said in each test."""

    UNIT = REPO / "scripts/auto/units/derm-auto-mac.service"

    def test_am2_the_unit_is_skipped_without_the_pins_and_bad_pins_are_not_restarted(self):
        t = self.UNIT.read_text()
        # The conditions name exactly the files load_conf reads.
        self.assertIn("ConditionPathExists=%s/mac.json\n" % rig.PINS, t)
        self.assertIn("ConditionPathExists=%s/known_hosts\n" % rig.PINS, t)
        # Pins that are there but malformed: auto-mac exits 2, which is not
        # restarted (systemd.service(5), RestartPreventExitStatus=).
        self.assertIn("RestartPreventExitStatus=2\n", t)

    def test_am2_systemd_analyze_evaluates_the_conditions_as_failed_where_there_are_no_pins(self):
        # systemd-analyze evaluates conditions without a running systemd. A
        # failed condition skips the start, "will not result in the unit being
        # moved into the failed state" (systemd.unit(5), Conditions and
        # Asserts), so Restart=on-failure has nothing to act on. That the
        # timer then simply ticks again is shown only by a real systemd.
        import shutil
        sa = shutil.which("systemd-analyze")
        if not sa or Path(rig.PINS).exists():
            self.skipTest("needs systemd-analyze and a host with no %s" % rig.PINS)
        conds = [x for x in self.UNIT.read_text().splitlines() if x.startswith("ConditionPathExists=/etc/derm-auto/mac")]
        p = subprocess.run([sa, "condition", *conds], capture_output=True, text=True, check=False)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Conditions failed", p.stdout + p.stderr)

    def test_am2_systemd_analyze_verify_finds_nothing_but_the_launcher_not_installed_here(self):
        import shutil
        sa = shutil.which("systemd-analyze")
        if not sa:
            self.skipTest("needs systemd-analyze")
        with tempfile.TemporaryDirectory() as d:
            u = Path(d, self.UNIT.name)
            u.write_text(self.UNIT.read_text())
            p = subprocess.run([sa, "verify", "--man=no", str(u)], capture_output=True, text=True, check=False)
        lines = [x for x in (p.stdout + p.stderr).splitlines() if x.strip()]
        self.assertEqual([x for x in lines if "/usr/local/lib/derm-auto/bin/auto-mac" not in x], [], lines)

    def test_am2_stop_also_stops_any_service_waiting_to_restart(self):
        text = (REPO / "scripts/auto/rig-setup.sh").read_text()
        block = text[text.index('if [ "$ACTION" != install ]; then'):text.index("host() {")]
        self.assertIn("for s in derm-auto-watch.service derm-auto-worker.service derm-auto-mac.service; do", block)
        self.assertIn("auto-restart", block)
        self.assertRegex(block, r'sys /usr/bin/systemctl stop "\$s"')


class WriteHold(unittest.TestCase):
    """Review RG-9 and AM-1."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.repo = self.d / "repo"
        (self.repo / rig.QUEUE).mkdir(parents=True)
        self.conf = dict(rig.load_conf(pins(self.d)), secrets=["s3cretvalue"])
        self.tries = self.d / "mac-tries.json"
        self.mark = self.tries.with_name("mac-inflight.json")

    def queue(self, req):
        p = self.repo / rig.QUEUE / (req["id"] + ".json")
        p.write_text(json.dumps(req))
        return p

    def test_rg9_the_mark_is_renewed_when_the_write_lock_is_taken_and_before_the_commit(self):
        self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        events = []
        real = rig._write_json

        def spy(path, obj):
            if Path(path) == self.mark:
                events.append("mark")
            return real(path, obj)

        @contextlib.contextmanager
        def locked(phase):
            events.append("enter " + phase)
            yield
            events.append("commit " + phase)

        with unittest.mock.patch.object(rig, "_write_json", spy):
            rig.handle(self.repo, self.conf, lambda a, lim: (0, OK_OUT), self.tries, "2026-12-13T19:00:00Z",
                       locked=locked)
        w = events.index("enter write")
        self.assertEqual(events[w + 1], "mark")
        self.assertEqual(events[events.index("commit write") - 1], "mark")
        # And no lock wait can outlast the mark: results_lock waits 1800 s at most.
        self.assertGreater(rig.INFLIGHT_MAX, rig.STEP_LIMIT)
        self.assertGreater(rig.INFLIGHT_MAX, rig.LOCK_WAIT + 300)

    def test_am1_a_failed_write_keeps_the_result_and_the_next_run_commits_it_without_running_again(self):
        q = self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        ran = []

        @contextlib.contextmanager
        def failing(phase):
            if phase == "write":
                raise rig.LinkError("results is a link")
            yield

        with self.assertRaises(rig.LinkError):
            rig.handle(self.repo, self.conf, lambda a, lim: ran.append(1) or (0, OK_OUT), self.tries,
                       "2026-12-13T19:00:00Z", locked=failing)
        self.assertEqual(ran, [1])
        self.assertTrue(q.exists())
        self.assertFalse(self.mark.exists())
        # The next run commits the kept result and runs no step again.
        what = rig.handle(self.repo, self.conf, lambda a, lim: self.fail("a Mac step ran twice"), self.tries,
                          "2026-12-13T19:05:00Z")
        self.assertEqual(what, ("done", "m-20261213-1900"))
        r = json.loads((self.repo / "results/m-20261213-1900/result.json").read_text())
        self.assertEqual(r["steps"]["versions"]["result"], "pass")
        self.assertFalse(q.exists())
        self.assertIsNone(rig.handle(self.repo, self.conf, lambda a, lim: self.fail("ran"), self.tries, "x"))

    def test_am1_a_write_that_fails_inside_the_hold_is_kept_the_same_way(self):
        self.queue({"id": "m-20261213-1900", "steps": ["versions"]})
        with unittest.mock.patch.object(rig, "write_result", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                rig.handle(self.repo, self.conf, lambda a, lim: (0, OK_OUT), self.tries, "2026-12-13T19:00:00Z")
        what = rig.handle(self.repo, self.conf, lambda a, lim: self.fail("a Mac step ran twice"), self.tries,
                          "2026-12-13T19:05:00Z")
        self.assertEqual(what, ("done", "m-20261213-1900"))

    def test_nit_a_refused_requests_result_is_scrubbed_too(self):
        self.queue({"id": "m-20261213-1900", "steps": ["versions"], "s3cretvalue": 1})
        self.assertEqual(rig.handle(self.repo, self.conf, lambda a, lim: self.fail("ran"), self.tries, "x")[0],
                         "refused")
        text = (self.repo / "results/m-20261213-1900/result.json").read_text()
        self.assertNotIn("s3cretvalue", text)


class Kept(unittest.TestCase):
    """Review AM-4 and AM-3: the kept result removes only its own request,
    and is saved scrubbed, 0600, never through a link."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.repo = self.d / "repo"
        (self.repo / rig.QUEUE).mkdir(parents=True)
        self.conf = dict(rig.load_conf(pins(self.d)), secrets=["s3cretvalue"])
        self.tries = self.d / "mac-tries.json"
        self.pending = self.tries.with_name("mac-pending.json")

    def keep(self, rid, queue):
        runs = [{"step": "versions", "result": "pass", "rc": 0, "seconds": 1, "log": OK_OUT}]
        self.pending.write_text(json.dumps({"id": rid, "status": "done", "at": "x", "queue": queue, "runs": runs}))

    def test_am4_a_kept_result_does_not_delete_a_queue_file_that_now_holds_another_request(self):
        # The reviewer's case (/tmp/r17/pend): a kept m-...1900 whose a.json
        # was rewritten to hold m-...2000.
        self.keep("m-20261213-1900", "a.json")
        a = self.repo / rig.QUEUE / "a.json"
        a.write_text(json.dumps({"id": "m-20261213-2000", "steps": ["versions"]}))
        self.assertEqual(rig.handle(self.repo, self.conf, lambda *x: self.fail("ran"), self.tries, "y"),
                         ("done", "m-20261213-1900"))
        self.assertTrue((self.repo / "results/m-20261213-1900/result.json").exists())
        self.assertTrue(a.exists())
        # And m-...2000 then runs.
        self.assertEqual(rig.handle(self.repo, self.conf, lambda argv, limit: (0, OK_OUT), self.tries, "z"),
                         ("done", "m-20261213-2000"))

    def test_am4_a_kept_queue_value_that_is_not_a_bare_json_name_removes_nothing(self):
        (self.repo / "state.json").write_text("{}")
        for bad in ("../../state.json", "../state.json", "sub/a.json", "a", ".json", "a.json/", "/abs.json"):
            with self.subTest(queue=bad):
                rid = "m-20261213-19%02d" % len(bad)
                self.keep(rid, bad)
                rig.handle(self.repo, self.conf, lambda *x: self.fail("ran"), self.tries, "y")
                self.assertTrue((self.repo / "state.json").exists())
                self.assertFalse(self.pending.exists())

    def test_am4_a_queue_name_that_is_a_link_is_not_removed(self):
        target = self.d / "target.json"
        target.write_text(json.dumps({"id": "m-20261213-1900"}))
        (self.repo / rig.QUEUE / "a.json").symlink_to(target)
        self.keep("m-20261213-1900", "a.json")
        with self.assertRaises(rig.LinkError):
            rig.handle(self.repo, self.conf, lambda *x: self.fail("ran"), self.tries, "y")
        self.assertTrue(target.exists())

    def test_am3_the_kept_file_is_scrubbed_and_0600(self):
        (self.repo / rig.QUEUE / "m-20261213-1900.json").write_text(
            json.dumps({"id": "m-20261213-1900", "steps": ["versions"]}))

        @contextlib.contextmanager
        def failing(phase):
            if phase == "write":
                raise rig.LinkError("a link")
            yield

        with self.assertRaises(rig.LinkError):
            rig.handle(self.repo, self.conf, lambda argv, limit: (0, OK_OUT + "key s3cretvalue here\n"), self.tries,
                       "y", locked=failing)
        self.assertNotIn("s3cretvalue", self.pending.read_text())
        self.assertEqual(os.stat(self.pending).st_mode & 0o777, 0o600)

    def test_am3_the_kept_file_is_never_written_through_a_link_at_its_temporary_name(self):
        target = self.d / "elsewhere"
        target.write_text("keep me\n")
        tmp = self.pending.with_name(self.pending.name + ".new")
        tmp.symlink_to(target)
        rig._save_kept(self.pending, {"id": "m-20261213-1900", "runs": []})
        self.assertEqual(target.read_text(), "keep me\n")
        self.assertEqual(json.loads(self.pending.read_text())["id"], "m-20261213-1900")
        self.assertFalse(tmp.is_symlink())
        self.assertEqual(os.stat(self.pending).st_mode & 0o777, 0o600)


UNDO_OUT = "mac-run: step undo as root\nundo: started\nmac-run: step undo exit 0\n"


class UndoGrant(unittest.TestCase):
    """Tony, 13 Dec (confirmed 16:00): "allowUndo only when I set it in root's
    mac.json, and the run that uses it sets it back to false." derm-auto
    cannot write root's mac.json, so the grant is one-shot from its side: an
    undo under allowUndo true is recorded as spent, keyed to mac.json's
    sha256, mtime and ctime, and any later undo is refused until mac.json
    changes and says true again. Then Tony is told, with the one command."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.repo = self.d / "repo"
        (self.repo / rig.QUEUE).mkdir(parents=True)
        self.pins = Path(pins(self.d, conf={"addr": ADDR, "user": "derm-runner", "allowUndo": True}))
        self.tries = self.d / "mac-tries.json"
        self.spent = self.d / "mac-undo-spent.json"
        self.calls, self.sent = [], []

    def alert(self, key, line, priority="default"):
        self.sent.append((key, line, priority))
        return True

    def handle(self, rid, answers=None, steps=("undo",)):
        (self.repo / rig.QUEUE / (rid + ".json")).write_text(json.dumps({"id": rid, "steps": list(steps)}))
        answers = answers or {"undo": (0, UNDO_OUT), "versions": (0, OK_OUT)}

        def run(argv, limit):
            self.calls.append(argv[-1])
            return answers[argv[-1]]
        return rig.handle(self.repo, rig.load_conf(self.pins), run, self.tries, "2026-12-13T19:00:00Z", alert=self.alert)

    def regrant(self, allow=True, at=1800000000):
        p = self.pins / "mac.json"
        p.write_text(json.dumps({"addr": ADDR, "user": "derm-runner", "allowUndo": allow}))
        os.utime(p, ns=(at * 10**9, at * 10**9))

    def why(self, rid):
        return json.loads((self.repo / "results" / rid / "result.json").read_text()).get("why")

    def test_the_first_undo_runs_and_is_recorded_as_spent_against_mac_json(self):
        self.assertEqual(self.handle("m-20261213-1900"), ("done", "m-20261213-1900"))
        self.assertEqual(self.calls, ["undo"])
        st = os.lstat(self.spent)
        self.assertTrue(stat_is_reg(st) and st.st_mode & 0o777 == 0o600)
        rec = json.loads(self.spent.read_text())
        m = os.stat(self.pins / "mac.json")
        import hashlib
        # Changed in review round 23: no ctime (the nit), and "done" once its
        # steps have run (AU-1).
        self.assertEqual(rec, {"id": "m-20261213-1900", "at": "2026-12-13T19:00:00Z", "done": True,
                               "sha256": hashlib.sha256((self.pins / "mac.json").read_bytes()).hexdigest(),
                               "mtime_ns": m.st_mtime_ns})

    def test_a_later_undo_under_the_same_grant_is_refused_and_runs_nothing(self):
        self.handle("m-20261213-1900")
        self.calls = []
        self.assertEqual(self.handle("m-20261213-2000"), ("refused", "m-20261213-2000"))
        self.assertEqual(self.calls, [])
        self.assertIn("allowUndo was used by m-20261213-1900", " ".join(self.why("m-20261213-2000")))
        # Other steps still run under the same pins.
        self.assertEqual(self.handle("m-20261213-2100", steps=("versions",)), ("done", "m-20261213-2100"))

    def test_a_new_grant_after_mac_json_changes_and_says_true_again_runs_one_more(self):
        self.handle("m-20261213-1900")
        self.regrant(False, 1800000000)
        self.assertEqual(self.handle("m-20261213-2000"), ("refused", "m-20261213-2000"))
        self.regrant(True, 1800000100)
        self.calls = []
        self.assertEqual(self.handle("m-20261213-2100"), ("done", "m-20261213-2100"))
        self.assertEqual(self.calls, ["undo"])
        self.assertEqual(json.loads(self.spent.read_text())["id"], "m-20261213-2100")
        self.assertEqual(self.handle("m-20261213-2200")[0], "refused")

    def test_only_the_same_bytes_and_times_are_the_same_grant(self):
        self.handle("m-20261213-1900")
        p = self.pins / "mac.json"
        m = os.stat(p)
        # Same bytes, another mtime (a touch by root): a new grant.
        os.utime(p, ns=(m.st_atime_ns, m.st_mtime_ns + 10**9))
        self.assertEqual(self.handle("m-20261213-2000")[0], "done")

    def test_a_request_held_for_an_unreachable_mac_keeps_its_own_grant(self):
        for n in range(1, rig.TRIES):
            self.assertEqual(self.handle("m-20261213-1900", {"undo": (255, "ssh: connect to host x")})[0], "held", n)
            self.assertIs(json.loads(self.spent.read_text())["done"], False)
        self.assertEqual(self.handle("m-20261213-1900")[0], "done")
        self.assertEqual(self.handle("m-20261213-2000")[0], "refused")

    def test_au1_a_finished_id_queued_again_after_its_result_is_deleted_is_refused(self):
        """Review round 23, AU-1 (the reviewer's case, /tmp/r23): one grant ran
        undo for m-...1900 and refused m-...1901; then results/m-...1900 was
        deleted and the same id queued again, and undo ran a second time."""
        self.assertEqual(self.handle("m-20261213-1900")[0], "done")
        self.assertEqual(self.handle("m-20261213-1901")[0], "refused")
        import shutil
        shutil.rmtree(self.repo / "results" / "m-20261213-1900")
        self.calls = []
        self.assertEqual(self.handle("m-20261213-1900"), ("refused", "m-20261213-1900"))
        self.assertEqual(self.calls, [])
        self.assertIn("allowUndo was used by m-20261213-1900", " ".join(self.why("m-20261213-1900")))
        self.assertEqual([k for k, _, _ in self.sent], ["mac-undo-spent:m-20261213-1900"])

    def test_root_changing_only_mac_jsons_mode_or_owner_is_no_new_grant(self):
        """Round 23 nit: the grant is mac.json's sha256 and mtime, not its
        ctime, so a chmod or chown by root gives no second undo. A touch
        sets mtime, so it is a new grant (touch(1))."""
        self.handle("m-20261213-1900")
        p = self.pins / "mac.json"
        p.chmod(0o640)
        os.chown(p, os.getuid(), os.getgid())
        self.assertEqual(self.handle("m-20261213-2000")[0], "refused")

    def test_au2_a_run_killed_between_the_kept_result_and_the_done_mark_is_finished_next_run(self):
        """Review round 24, AU-2 (the reviewer's /tmp/r24/crash): a run killed
        between its two writes after the steps (the kept result and the spent
        record's done mark) must leave the next run to finish the job: the
        result is the undo's, Tony is told once, and the id is done."""
        class Killed(BaseException):
            pass
        real, after = rig._save_kept, []

        def save(path, obj):
            if self.calls:  # the steps have run
                after.append(Path(path).name)
                if len(after) == 2:
                    raise Killed(path)
            return real(path, obj)
        with unittest.mock.patch.object(rig, "_save_kept", save), self.assertRaises(Killed):
            self.handle("m-20261213-1900")
        self.assertEqual(self.calls, ["undo"])
        self.calls = []
        self.assertEqual(self.handle("m-20261213-1900"), ("done", "m-20261213-1900"))
        self.assertEqual(self.calls, [])
        r = json.loads((self.repo / "results/m-20261213-1900/result.json").read_text())
        self.assertEqual((r["status"], r["steps"]["undo"]["result"]), ("done", "pass"))
        self.assertEqual([k for k, _, _ in self.sent], ["mac-undo-spent:m-20261213-1900"])
        self.assertIs(json.loads(self.spent.read_text())["done"], True)
        import shutil
        shutil.rmtree(self.repo / "results/m-20261213-1900")
        self.assertEqual(self.handle("m-20261213-1900")[0], "refused")

    def test_an_undo_that_never_reached_the_mac_says_the_grant_was_spent_without_it(self):
        for _ in range(rig.TRIES):
            self.handle("m-20261213-1900", {"undo": (255, "ssh: connect to host x")})
        (key, line, priority), = self.sent
        self.assertIn("never reached the Mac", line)
        self.assertIn("grant is spent", line)
        self.assertLessEqual(len(line), 200)
        self.assertTrue(line.endswith(rig.RESET), line)

    def test_au3_a_run_killed_as_it_sends_the_alert_sends_it_next_run(self):
        """Review round 25, AU-3: once the kept result was removed, a run that
        died before the alert left it lost for good. It is queued in the
        outbox before the kept result goes, and sent from there."""
        class Killed(BaseException):
            pass

        def dying(key, line, priority="default"):
            raise Killed(key)
        rid = "m-20261213-1900"
        (self.repo / rig.QUEUE / (rid + ".json")).write_text(json.dumps({"id": rid, "steps": ["undo"]}))
        with self.assertRaises(Killed):
            rig.handle(self.repo, rig.load_conf(self.pins), lambda argv, limit: (0, UNDO_OUT), self.tries,
                       "2026-12-13T19:00:00Z", alert=dying)
        self.assertFalse((self.d / "mac-pending.json").exists())
        self.assertEqual(self.handle("m-20261213-2000", steps=("versions",))[0], "done")
        self.assertEqual([k for k, _, _ in self.sent], ["mac-undo-spent:" + rid])
        self.handle("m-20261213-2100", steps=("versions",))
        self.assertEqual(len(self.sent), 1, "sent once")

    def test_au3_an_alert_that_cannot_leave_waits_in_the_outbox_and_blocks_nothing(self):
        down = []

        def no_network(key, line, priority="default"):
            down.append(key)
            return False
        rid = "m-20261213-1900"
        (self.repo / rig.QUEUE / (rid + ".json")).write_text(json.dumps({"id": rid, "steps": ["undo"]}))
        rig.handle(self.repo, rig.load_conf(self.pins), lambda argv, limit: (0, UNDO_OUT), self.tries,
                   "2026-12-13T19:00:00Z", alert=no_network)
        self.assertEqual(down, ["mac-undo-spent:" + rid])
        box = self.d / "mac-outbox.json"
        self.assertEqual(os.lstat(box).st_mode & 0o777, 0o600)
        self.assertEqual([e["key"] for e in json.loads(box.read_text())], ["mac-undo-spent:" + rid])
        # The next run runs its own request and sends what waited, once.
        self.assertEqual(self.handle("m-20261213-2000", steps=("versions",)), ("done", "m-20261213-2000"))
        self.assertEqual([k for k, _, _ in self.sent], ["mac-undo-spent:" + rid])
        self.assertEqual(json.loads(box.read_text()), [])

    def test_an_undo_the_mac_refused_says_it_never_ran_and_the_grant_is_spent(self):
        """Review round 25: mac-run's refusal (64, its list has no undo) or
        its floor (75) is before the step runs, so the undo never ran."""
        for rc, word in ((64, "refused"), (75, "floor")):
            with self.subTest(rc=rc):
                self.sent = []
                rid = "m-20261213-19%02d" % rc
                self.regrant(True, 1800000000 + rc)
                self.handle(rid, {"undo": (rc, "mac-run: %s: no step run\n" % word)})
                (key, line, priority), = self.sent
                self.assertIn("never ran", line)
                self.assertIn("grant is spent anyway", line)
                self.assertNotIn("used the allowUndo grant", line)
                self.assertLessEqual(len(line), 200)
                self.assertTrue(line.endswith(rig.RESET), line)

    def queue_one(self):
        """An undo whose alert could not leave: one entry in the outbox."""
        rid = "m-20261213-1900"
        (self.repo / rig.QUEUE / (rid + ".json")).write_text(json.dumps({"id": rid, "steps": ["undo"]}))
        rig.handle(self.repo, rig.load_conf(self.pins), lambda argv, limit: (0, UNDO_OUT), self.tries,
                   "2026-12-13T19:00:00Z", alert=lambda *a, **k: False)
        return self.d / "mac-outbox.json"

    def test_au4_an_alert_that_raises_keeps_its_entry_and_blocks_no_run(self):
        """Review round 26, AU-4 (the reviewer's /tmp/r26/block): a send that
        raised (SecretError from a bad ntfy-topic, an HTTPException, an
        OSError) made every Mac run fail before it took any work."""
        from autolib import common
        import http.client
        box = self.queue_one()
        for n, err in enumerate((common.SecretError("ntfy-topic is a link"), http.client.BadStatusLine("x"),
                                 OSError("no route"))):
            with self.subTest(err=type(err).__name__):
                def raising(*a, err=err, **k):
                    raise err
                rid = "m-20261213-20%02d" % n
                (self.repo / rig.QUEUE / (rid + ".json")).write_text(json.dumps({"id": rid, "steps": ["versions"]}))
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    what = rig.handle(self.repo, rig.load_conf(self.pins), lambda argv, limit: (0, OK_OUT), self.tries,
                                      "2026-12-13T19:00:00Z", alert=raising)
                self.assertEqual(what, ("done", rid))
                self.assertEqual([e["key"] for e in json.loads(box.read_text())], ["mac-undo-spent:m-20261213-1900"])
                self.assertIn("auto-mac: could not send (%s), kept for the next run" % type(err).__name__, out.getvalue())
        self.handle("m-20261213-2100", steps=("versions",))
        self.assertEqual([k for k, _, _ in self.sent], ["mac-undo-spent:m-20261213-1900"])

    def test_au5_the_outbox_is_sent_only_under_the_lock_and_never_by_a_busy_run(self):
        """Review round 26, AU-5: two auto-mac runs could rewrite each other's
        outbox. It is flushed only while the results lock is held, and a run
        that finds the Mac runner busy leaves it alone."""
        box = self.queue_one()
        held, phases = [], []

        @contextlib.contextmanager
        def locked(phase):
            held.append(phase)
            try:
                yield
            finally:
                held.pop()

        def alert(key, line, priority="default"):
            phases.append(tuple(held))
            return True
        rig._mark(self.d / "mac-inflight.json", "m-20261213-0000")  # another run owns the Mac
        self.assertEqual(rig.handle(self.repo, rig.load_conf(self.pins), None, self.tries, "2026-12-13T19:00:00Z",
                                    locked=locked, alert=alert)[0], "busy")
        self.assertEqual(phases, [])
        self.assertEqual(len(json.loads(box.read_text())), 1)
        (self.d / "mac-inflight.json").unlink()
        rig.handle(self.repo, rig.load_conf(self.pins), None, self.tries, "2026-12-13T19:00:00Z", locked=locked, alert=alert)
        self.assertEqual(phases, [("take",)])
        self.assertEqual(json.loads(box.read_text()), [])

    def test_after_the_undo_tony_is_told_with_the_one_command(self):
        self.handle("m-20261213-1900")
        self.assertEqual(len(self.sent), 1, self.sent)
        key, line, priority = self.sent[0]
        self.assertEqual((key, priority), ("mac-undo-spent:m-20261213-1900", "high"))
        self.assertLessEqual(len(line), 200)
        self.assertNotIn("\n", line)
        self.assertIn("m-20261213-1900", line)
        self.assertIn("/etc/derm-auto/mac/mac.json", line)
        cmd = line.split("Set it back to false: ", 1)[1]
        self.assertTrue(cmd.startswith("sudo "), cmd)
        # The command, without sudo, on mac.json as the rig block writes it and
        # as Tony may type it: allowUndo false after, nothing else changed.
        for text in ('{"addr": "%s", "user": "derm-runner", "allowUndo": true}\n' % ADDR,
                     '{"addr":"%s","user":"derm-runner","allowUndo":true}\n' % ADDR,
                     '{"addr": "%s", "user": "derm-runner", "allowUndo" :  true }\n' % ADDR):
            with self.subTest(text=text):
                p = self.pins / "mac.json"
                p.write_text(text)
                subprocess.run(["sh", "-c", cmd[len("sudo "):].replace("/etc/derm-auto/mac/mac.json", str(p))],
                               check=True)
                c = rig.load_conf(self.pins)
                self.assertEqual((c["addr"], c["user"], c["allowUndo"]), (ADDR, "derm-runner", False))

    def test_an_undo_that_never_reached_the_mac_still_spends_the_grant_and_says_so(self):
        for _ in range(rig.TRIES):
            self.handle("m-20261213-1900", {"undo": (255, "ssh: connect to host x")})
        self.assertEqual(json.loads((self.repo / "results/m-20261213-1900/result.json").read_text())["status"],
                         "unreachable")
        self.assertEqual([k for k, _, _ in self.sent], ["mac-undo-spent:m-20261213-1900"])
        self.assertEqual(self.handle("m-20261213-2000")[0], "refused")

    def test_a_spent_record_that_is_a_link_or_not_0600_refuses_every_undo(self):
        target = self.d / "elsewhere.json"
        target.write_text("{}\n")
        cases = {"a link": lambda: self.spent.symlink_to(target),
                 "mode 0644": lambda: (self.spent.write_text('{"id": "m-20261201-0000"}\n'), self.spent.chmod(0o644)),
                 "not JSON": lambda: (self.spent.write_text("x"), self.spent.chmod(0o600))}
        for name, make in cases.items():
            with self.subTest(name):
                if os.path.lexists(self.spent):
                    os.unlink(self.spent)
                make()
                rid = "m-20261213-19%02d" % len(self.calls)
                self.calls = []
                self.assertEqual(self.handle(rid)[0], "refused")
                self.assertEqual(self.calls, [])
                self.assertIn("spent record", " ".join(self.why(rid)))
                self.assertEqual(target.read_text(), "{}\n")

    def test_the_spent_record_is_written_new_never_through_a_link(self):
        target = self.d / "elsewhere"
        target.write_text("keep me\n")
        (self.d / "mac-undo-spent.json.new").symlink_to(target)
        self.handle("m-20261213-1900")
        self.assertEqual(target.read_text(), "keep me\n")
        self.assertFalse(self.spent.is_symlink())

    def test_without_a_readable_grant_no_undo_runs(self):
        p = self.pins / "mac.json"
        real = self.d / "real-mac.json"
        os.replace(p, real)
        p.symlink_to(real)
        with self.assertRaises(rig.ConfError):
            rig.load_conf(self.pins)


def stat_is_reg(st):
    import stat as st_
    return st_.S_ISREG(st.st_mode)
