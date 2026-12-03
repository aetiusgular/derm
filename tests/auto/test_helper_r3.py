"""The root helper's third review (round 3; plans/parallel/auto_setup.md):
the output tar's header walk, tries a killed run still counts, the one VM
probe per check, hard client deadlines, threads that outlive a call, and the
stop at the end of every suite."""

import io
import json
import socket
import tarfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from helpers import AutoCase
from autolib import limits, triage, vmhelper, watch, worker
from test_vmhelper import Served, unit_seconds
from test_worker import FakeVm, WorkerBase



def raw_header(name, kind, size, fmt=tarfile.GNU_FORMAT):
    ti = tarfile.TarInfo(name)
    ti.size = 0
    hdr = bytearray(ti.tobuf(fmt))
    hdr[156] = ord(kind)
    hdr[124:136] = ("%011o\0" % size).encode()
    hdr[148:156] = b" " * 8
    hdr[148:156] = ("%06o\0 " % sum(hdr[:512])).encode()
    return bytes(hdr[:512])


def pax_record(key, value):
    body = " %s=%s\n" % (key, value)
    n = len(body) + 1
    while len(str(n)) + len(body) != n:
        n = len(str(n)) + len(body)
    return ("%d%s" % (n, body)).encode()


def pad(n):
    return b"\0" * ((512 - n % 512) % 512)


class TarWalk(AutoCase):
    def extract(self, data):
        p = self.tmp / "o.tar"
        p.write_bytes(data + b"\0" * 1024)
        out = self.tmp / "x"
        out.mkdir(exist_ok=True)
        worker.extract_output(p, out)
        return out

    def test_r3_1a_a_solaris_x_header_is_refused(self):
        rec = pax_record("comment", "a" * (4 << 20))
        with self.assertRaises(RuntimeError):
            self.extract(raw_header("h", "X", len(rec)) + rec + pad(len(rec)) + raw_header("f", "0", 0))

    def test_r3_1b_a_directory_cannot_hide_a_huge_long_name_in_its_size(self):
        big = 4 << 20
        hidden = raw_header("././@LongLink", "L", big) + b"a" * big + pad(big) + raw_header("f", "0", 0)
        with self.assertRaises(RuntimeError):
            self.extract(raw_header("d/", "5", len(hidden)) + hidden)

    def test_r3_1c_any_pax_header_is_refused(self):
        rec = pax_record("comment", "hi")
        with self.assertRaises(RuntimeError):
            self.extract(raw_header("p", "x", len(rec)) + rec + pad(len(rec)) + raw_header("f", "0", 0))

    def test_r3_1d_long_names_may_not_chain(self):
        one = raw_header("././@LongLink", "L", 600) + b"a" * 600 + pad(600)
        with self.assertRaises(RuntimeError):
            self.extract(one * 3 + raw_header("f", "0", 0))

    def test_r3_1e_an_ordinary_gnu_tar_with_a_long_name_extracts(self):
        buf = io.BytesIO()
        name = "steps/" + "n" * 150 + ".log"
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            ti = tarfile.TarInfo(name)
            ti.size = 3
            tf.addfile(ti, io.BytesIO(b"abc"))
        out = self.extract(buf.getvalue()[:-1024])
        self.assertEqual((out / name).read_bytes(), b"abc")

    def test_r3_1f_the_vm_writes_its_output_in_gnu_format(self):
        sv = Served(self.tmp)
        try:
            self.write_cfg(vm_socket=sv.path)
            vm = worker.HelperVm(worker.load_cfg())
            src = self.tmp / "src"
            src.mkdir()
            vm.push_tree(src, "/root/derm-src")
            vm.push_tree(src, "/root/derm-suite")
            out = self.tmp / "out"
            out.mkdir()
            vm.run_suite(["r02"], out, 300)
            tar_c = [c["args"] for c in sv.calls() if "-c" in c["args"]]
            self.assertIn("--format=gnu", tar_c[0])
            # R3-9: the helper stops the VM after every suite, not only a failed one.
            self.assertEqual(sv.calls()[-1]["args"], ["stop", "derm-vm", "--force"])
        finally:
            sv.close()


class Tries(WorkerBase):
    def test_r3_2_a_try_is_counted_before_the_run(self):
        self.req("r-20261204-0301")
        seen = []

        class Peek(FakeVm):
            def run_suite(inner, steps, out_dir, timeout):
                seen.append(json.loads((Path(self.cfg["root"]) / "tries.json").read_text()))
                super().run_suite(steps, out_dir, timeout)
        worker.run_once(worker.load_cfg(), Peek())
        self.assertEqual(seen, [{"r-20261204-0301": 1}])
        self.assertEqual(json.loads((Path(self.cfg["root"]) / "tries.json").read_text() or "{}"), {})

    def test_r3_2_a_request_whose_runs_were_all_killed_is_parked_without_a_fourth(self):
        self.req("r-20261204-0302")
        (Path(self.cfg["root"]) / "tries.json").write_text(json.dumps({"r-20261204-0302": worker.TRIES}))
        vm = FakeVm()
        with mock.patch.object(worker, "_alert"):
            worker.run_once(worker.load_cfg(), vm)
        self.assertEqual([c for c in vm.calls if c[0] == "run"], [])
        res = json.loads(self.remote_file("results/r-20261204-0302/result.json"))
        self.assertEqual(res["status"], "error")

    def test_r3_2_a_machine_error_counts_no_try(self):
        self.req("r-20261204-0303")

        class Broken(FakeVm):
            def restore(self, snap):
                raise RuntimeError("incus: no")
        with mock.patch.object(worker, "_alert"):
            worker.run_once(worker.load_cfg(), Broken())
        tries = json.loads((Path(self.cfg["root"]) / "tries.json").read_text() or "{}")
        self.assertNotIn("r-20261204-0303", tries)

    def test_r3_5_triage_asks_no_model_past_its_time(self):
        self.req("r-20261204-0304", steps=("r02", "r03"))
        asks = []
        real = triage.triage_step

        def spy(*a, **kw):
            asks.append(kw.get("ask", True))
            kw["ask"] = False
            return real(*a, **kw)
        with mock.patch.object(worker, "TRIAGE_TIME", 0), mock.patch.object(triage, "triage_step", spy):
            worker.run_once(worker.load_cfg(), FakeVm({"r02": (1, "boom"), "r03": (1, "bang")}))
        self.assertEqual(asks, [False, False])

    def test_r3_5_triage_without_asking_calls_no_model(self):
        with mock.patch.object(triage.jev, "ask", side_effect=AssertionError("asked")):
            rec = triage.triage_step(worker.load_cfg(), step="r02", text="boom", screen="", attempt=1,
                                     harnesses=[], ask=False)
        self.assertEqual(rec["jev"], {"error": "time"})


class Probes(AutoCase):
    T = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)

    def store(self):
        s = limits.Store(self.tmp / "var" / "limits.json")
        return s

    def test_r3_3_a_probe_not_run_this_check_does_not_use_up_its_slot(self):
        s = self.store()
        s.open("claude-code", None, self.T - timedelta(hours=1))
        s.open("codex", None, self.T - timedelta(hours=1))
        out = limits.check(worker.load_cfg(), s, probe=lambda k: {"codex": True}.get(k), now=self.T)
        self.assertEqual(out["probed"], ["codex"])
        self.assertEqual(out["cleared"], ["codex"])

    def test_r3_4_a_busy_worker_is_not_a_failed_probe(self):
        cfg = worker.load_cfg()
        with mock.patch.object(worker, "Lock") as L:
            L.return_value.__enter__.return_value = False
            self.assertIsNone(worker.probe(cfg, "codex", vm=FakeVm()))

    def test_r3_4_a_socket_error_in_the_watchers_probe_is_journalled_not_fatal(self):
        cfg = worker.load_cfg()
        s = limits.Store(Path(cfg["root"]) / "limits.json")
        s.open("codex", None, watch.now() - timedelta(hours=1))
        with mock.patch.object(worker, "probe", side_effect=ConnectionRefusedError(111, "refused")):
            self.assertEqual(watch.probe_one_vm(cfg), {})
        with mock.patch.object(worker, "probe", return_value=None):
            self.assertEqual(watch.probe_one_vm(cfg), {"codex": None})


class Deadlines(AutoCase):
    def test_r3_5_the_clients_deadline_is_hard(self):
        a, b = socket.socketpair(socket.AF_UNIX)
        with a, b:
            b.settimeout(100)
            t0 = time.monotonic()
            with self.assertRaises((RuntimeError, OSError)):
                vmhelper.read_frames(b, io.BytesIO(), io.BytesIO(), time.monotonic() + 1)
            self.assertLess(time.monotonic() - t0, 5)

    def test_r3_5_the_budget_counts_two_waits_per_frame_write_and_the_suites_log_line(self):
        per_step = vmhelper.TERM_GRACE + vmhelper.KILL_WAIT + 3 * vmhelper.JOIN_WAIT
        frames = vmhelper.REQ_TIMEOUT + 2 * 2 * vmhelper.SEND_TIMEOUT
        self.assertGreaterEqual(vmhelper.budget("stop"), vmhelper.LOCK_WAIT + vmhelper.T_STOP + per_step + frames)
        steps = [vmhelper.T_CLEAN, vmhelper.T_TAR_IN, 3600, vmhelper.T_TAR_OUT, vmhelper.T_STOP]
        self.assertGreaterEqual(vmhelper.budget("run-suite", 3600),
                                vmhelper.LOCK_WAIT + sum(steps) + per_step * 5 + frames + 2 * vmhelper.SEND_TIMEOUT)

    def test_r3_6_the_watchers_unit_covers_its_probe_and_the_results_lock(self):
        probe = sum(vmhelper.budget(v) + 60 for v in ("restore", "start", "probe", "stop"))
        self.assertLess(probe + 1800 + 600, unit_seconds("derm-auto-watch.service"))

    def test_r3_6_the_workers_unit_covers_its_run_with_client_deadlines(self):
        run = sum(vmhelper.budget(v) + 60 for v in ("restore", "start", "stop"))
        run += vmhelper.budget("run-suite") + 60
        self.assertLess(run + 1800 + worker.TRIAGE_TIME + 600, unit_seconds("derm-auto-worker.service"))

    def test_r3_7_a_stream_thread_that_outlives_its_call_fails_the_call(self):
        class Slow:
            def write(self, b):
                time.sleep(3)
        h = vmhelper.Helper({"vm": "derm-vm"}, incus="/bin/echo", out=io.BytesIO(), err=io.BytesIO())
        with mock.patch.object(vmhelper, "JOIN_WAIT", 0.3), self.assertRaises(RuntimeError):
            h._call(["hello"], timeout=30, out=Slow())

    def test_r3_8_a_stop_that_fails_after_a_failed_suite_keeps_the_first_error(self):
        Served(self.tmp).close()
        stub = self.tmp / "incus"
        text = stub.read_text().replace('if "-x" in args:\n', 'if "-x" in args:\n    sys.exit(3)\n')
        text = text.replace('if args[:1] == ["list"]:',
                            'if args[:1] == ["stop"]:\n    import time; time.sleep(20)\nelif args[:1] == ["list"]:')
        stub.write_text(text)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            tf.addfile(tarfile.TarInfo("derm-src/a"), io.BytesIO(b""))
        h = vmhelper.Helper({"vm": "derm-vm"}, incus=str(stub), out=io.BytesIO(), err=io.BytesIO(),
                            stdin=io.BytesIO(buf.getvalue()))
        with mock.patch.object(vmhelper, "T_STOP", 1), mock.patch.object(vmhelper, "TERM_GRACE", 1), \
                self.assertRaises(RuntimeError) as cm:
            h.run_suite(["r02"], 60)
        self.assertIn("exited 3", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
