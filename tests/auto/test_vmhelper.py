"""auto-vm, the root helper (vmhelper.py; Tony's call of 3 Dec 13:39, option
(c) of auto_setup.md Look out for 2): derm-auto leaves incus-admin, and its
only way to the VM is this helper, a socket-activated root service with fixed
verbs."""

import io
import json
import time
import re
import fcntl
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import socket
import unittest
from pathlib import Path
from unittest import mock

from helpers import AutoCase, REPO
from autolib import health, vmhelper, worker

AUTO = REPO / "scripts" / "auto"

STUB = r'''#!/usr/bin/python3
import json, sys, os, io, tarfile
log = %(log)r
args = sys.argv[1:]
data = b""
if "-x" in args:
    data = sys.stdin.buffer.read()
with open(log, "a") as f:
    f.write(json.dumps({"args": args, "stdin": len(data), "env": sorted(os.environ)}) + "\n")
if args[:3] == ["config", "device", "list"]:
    print("root\nsignin")
elif args[:1] == ["list"]:
    print(json.dumps([{"name": "derm-vm", "status": "Stopped"}]))
elif "run-suite.sh" in " ".join(args):
    print("SUITE TALKS ON STDOUT")
elif args[-3:] == ["-C", "/root/out", "."]:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        d = b"{\"steps\": {}}"
        ti = tarfile.TarInfo("./result.json"); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    sys.stdout.buffer.write(b.getvalue())
'''


class Parse(unittest.TestCase):
    def test_the_verbs_and_only_them(self):
        ok = [["status"], ["start"], ["stop"], ["restore", "clean"], ["restore", "clean-prev"],
              ["probe", "claude-code"], ["probe", "codex"], ["run-suite", "r01", "ba05"],
              ["run-suite", "r01", "--timeout", "600"]]
        for a in ok:
            vmhelper.parse(a)
        bad = [[], ["shell"], ["status", "x"], ["restore", "other"], ["restore"], ["probe", "pi"],
               ["run-suite"], ["run-suite", "../x"], ["run-suite", "r01;id"], ["run-suite", "-c"],
               ["run-suite", "r01", "--timeout", "10"], ["run-suite", "r01", "--timeout", "99999"],
               ["start", "--", "bash"], ["exec"], ["restore", "clean", "extra"]]
        for a in bad:
            with self.assertRaises(vmhelper.Refused, msg=a):
                vmhelper.parse(a)

    def test_a_vm_name_from_the_config_is_checked(self):
        for name in ("derm-vm", "x1"):
            self.assertEqual(vmhelper.vm_name({"vm": name}), name)
        for name in ("../x", "a b", "-x", "", 3):
            with self.assertRaises(vmhelper.Refused):
                vmhelper.vm_name({"vm": name})


class Helper(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.log = self.d / "log"
        self.stub = self.d / "incus"
        self.stub.write_text(STUB % {"log": str(self.log)})
        self.stub.chmod(0o755)
        self.out, self.err = io.BytesIO(), io.BytesIO()

    def tearDown(self):
        shutil.rmtree(self.d)

    def helper(self, stdin=b"", suite_dir=None):
        return vmhelper.Helper({"vm": "derm-vm"}, incus=str(self.stub), suite_dir=str(suite_dir or self.d),
                               out=self.out, err=self.err, stdin=io.BytesIO(stdin))

    def calls(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()]

    def test_restore_stops_then_restores_only_the_named_snapshot(self):
        self.helper().do("restore", {"snap": "clean"})
        self.assertEqual([c["args"] for c in self.calls()],
                         [["stop", "derm-vm", "--force"], ["snapshot", "restore", "derm-vm", "clean"]])

    def test_children_get_only_the_helpers_environment(self):
        with mock.patch.dict(os.environ, {"PYTHONPATH": "/tmp/evil", "DERM_AUTO_CONFIG": "/tmp/x"}):
            self.helper().do("stop", {})
        self.assertEqual(self.calls()[0]["env"], ["HOME", "INCUS_CONF", "LANG", "PATH"])

    def test_run_suite_pipes_stdin_into_the_vm_and_writes_only_the_out_tar_to_stdout(self):
        payload = b"x" * 5000
        self.helper(stdin=payload).do("run-suite", {"steps": ["r01", "r02"], "timeout": 600})
        calls = [c["args"] for c in self.calls()]
        self.assertIn(["exec", "derm-vm", "--", "tar", "-x", "--no-same-owner", "-C", "/root"], calls)
        x = [c for c in self.calls() if "-x" in c["args"]][0]
        self.assertEqual(x["stdin"], 5000)
        run = [c for c in calls if "run-suite.sh" in " ".join(c)][0]
        self.assertEqual(run[-2:], ["r01", "r02"])
        with tarfile.open(fileobj=io.BytesIO(self.out.getvalue())) as t:
            self.assertEqual([m.name for m in t.getmembers()], ["./result.json"])
        self.assertIn(b"SUITE TALKS ON STDOUT", self.err.getvalue())

    def test_probe_pushes_only_a_root_owned_probe_script(self):
        sd = self.d / "suite"
        sd.mkdir()
        p = sd / "probe.sh"
        p.write_text("echo derm-probe-ok\n")
        p.chmod(0o755)
        if os.geteuid() == 0:
            self.helper(suite_dir=sd).do("probe", {"kind": "codex"})
            self.assertEqual(self.calls()[0]["args"], ["file", "push", str(p), "derm-vm/root/probe.sh"])
            p.chmod(0o777)
        with self.assertRaises(vmhelper.Refused):
            self.helper(suite_dir=sd).do("probe", {"kind": "codex"})

    def test_the_tolerant_stops_stderr_is_marked_and_a_restores_is_not(self):
        # Tony's sitting, 19 Dec: auto-tony run printed incus's own
        # "Error: The instance is already stopped" from the stop before the
        # restore, which may fail on purpose (check=False).
        self.stub.write_text(STUB.replace(
            "if args[:3] ==",
            'if args[:1] == ["stop"]:\n'
            '    sys.stderr.write("Error: The instance is already stopped\\n"); sys.exit(1)\n'
            'elif args[:2] == ["snapshot", "restore"]:\n'
            '    sys.stderr.write("Error: snapshot gone\\n"); sys.exit(1)\n'
            "elif args[:3] ==", 1) % {"log": str(self.log)})
        with self.assertRaises(RuntimeError):
            self.helper().do("restore", {"snap": "clean"})
        err = self.err.getvalue().decode()
        lines = err.splitlines()
        self.assertNotIn("Error: The instance is already stopped", lines)
        marked = "auto-vm: incus stop (exit 1; allowed to fail, as when the VM is not running): "
        self.assertIn(marked + "Error: The instance is already stopped", lines)
        self.assertIn("Error: snapshot gone", lines)  # a call whose failure matters keeps its own words

    def test_a_tolerant_stop_that_times_out_still_shows_what_incus_said(self):
        # Fix round 1, R2: the stop's stderr is held until the stop ends; a
        # stop that raises (here its time limit) must not lose it.
        self.stub.write_text(STUB.replace(
            "if args[:3] ==",
            'if args[:1] == ["stop"]:\n'
            '    sys.stderr.write("Error: stuck\\n"); sys.stderr.flush()\n'
            '    import time; time.sleep(30)\n'
            "elif args[:3] ==", 1) % {"log": str(self.log)})
        with mock.patch.object(vmhelper, "T_STOP", 1), self.assertRaises(RuntimeError):
            self.helper().do("stop", {})
        self.assertIn("Error: stuck", self.err.getvalue().decode())

    def test_status_prints_the_vms_state(self):
        self.helper().do("status", {})
        self.assertEqual(self.out.getvalue(), b"Stopped\n")

    def test_the_root_config_is_never_taken_from_the_environment(self):
        seen = []

        def spy(path=vmhelper.ROOT_CONFIG):
            seen.append(path)
            raise vmhelper.Refused("stop here")
        a, b = socket.socketpair(socket.AF_UNIX)
        saved = os.dup(3) if self._fd_open(3) else None
        os.dup2(a.fileno(), 3)
        try:
            env = {"DERM_AUTO_CONFIG": str(self.d / "evil.json"), "LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
            with mock.patch.object(vmhelper, "load_root_cfg", spy), mock.patch.dict(os.environ, env), \
                    mock.patch.object(vmhelper.os, "geteuid", return_value=0), mock.patch.object(vmhelper.signal, "signal"):
                self.assertEqual(vmhelper.main(["--socket"]), 1)
        finally:
            if saved is not None:
                os.dup2(saved, 3)
                os.close(saved)
            a.close()
            b.close()
        self.assertEqual(seen, [vmhelper.ROOT_CONFIG])

    @staticmethod
    def _fd_open(fd):
        try:
            os.fstat(fd)
            return True
        except OSError:
            return False


STUB_VM = r'''#!/usr/bin/python3
import io, json, sys, tarfile
log = %(log)r
args = sys.argv[1:]
names = []
if "-x" in args:
    data = sys.stdin.buffer.read()
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        names = sorted(m.name for m in t.getmembers())
with open(log, "a") as f:
    f.write(json.dumps({"args": args, "names": names}) + "\n")
if args[:3] == ["config", "device", "list"]:
    print("root\nsignin")
elif args[:1] == ["list"]:
    print(json.dumps([{"name": "derm-vm", "status": "Running"}]))
elif "run-suite.sh" in " ".join(args):
    print("suite log line")
elif args[-3:] == ["-C", "/root/out", "."]:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        d = json.dumps({"steps": {"r02": {"rc": 0, "turns": 1}}}).encode()
        ti = tarfile.TarInfo("./result.json"); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
        ln = tarfile.TarInfo("./evil"); ln.type = tarfile.SYMTYPE; ln.linkname = "/etc/passwd"; t.addfile(ln)
    sys.stdout.buffer.write(b.getvalue())
elif "/root/probe.sh" in args:
    print("derm-probe-ok")
'''


class Served:
    """A real AF_UNIX socket served by vmhelper.serve in a thread, with a
    stand-in incus: the protocol end to end, without systemd."""

    def __init__(self, tmp, allowed=None):
        self.log = tmp / "incus.log"
        stub = tmp / "incus"
        stub.write_text(STUB_VM % {"log": str(self.log)})
        stub.chmod(0o755)
        suite = tmp / "suite"
        suite.mkdir(exist_ok=True)
        (suite / "probe.sh").write_text("echo derm-probe-ok\n")
        os.chmod(suite / "probe.sh", 0o755)
        self.path = str(tmp / "vm.sock")
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(4)
        self.allowed = allowed if allowed is not None else {os.getuid()}
        kw = {"incus": str(stub), "suite_dir": str(suite), "state": str(tmp)}
        lock = str(tmp / "vm.lock")

        def loop():
            while True:
                try:
                    c, _ = self.srv.accept()
                except OSError:
                    return
                with c:
                    vmhelper.serve(c, {"vm": "derm-vm"}, self.allowed, lock=lock, **kw)
        self.t = threading.Thread(target=loop, daemon=True)
        self.t.start()

    def calls(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def close(self):
        # shutdown wakes the thread blocked in accept; close alone does not,
        # and a restarted accept then took the connection of whatever socket
        # had the descriptor's number next (test_watch's FireServer, A3 run 5).
        self.srv.shutdown(socket.SHUT_RDWR)
        self.t.join(5)
        self.srv.close()


class Protocol(AutoCase):
    def test_a_peer_that_is_not_derm_auto_or_root_is_refused(self):
        sv = Served(self.tmp, allowed={123456})
        try:
            self.write_cfg(vm_socket=sv.path)
            with self.assertRaises(RuntimeError) as cm:
                worker.HelperVm(worker.load_cfg()).status()
            self.assertIn("may not use the VM", str(cm.exception))
            self.assertEqual(sv.calls(), [])
        finally:
            sv.close()

    def test_a_request_outside_the_verbs_is_refused_before_incus_runs(self):
        sv = Served(self.tmp)
        try:
            for argv in (["exec", "derm-vm", "--", "id"], ["restore", "other"], ["run-suite", "../x"]):
                with socket.socket(socket.AF_UNIX) as s:
                    s.connect(sv.path)
                    s.sendall(json.dumps({"argv": argv}).encode() + b"\n")
                    s.shutdown(socket.SHUT_WR)
                    err = io.BytesIO()
                    self.assertEqual(vmhelper.read_frames(s, io.BytesIO(), err), 2, argv)
            self.assertEqual(sv.calls(), [])
        finally:
            sv.close()

    def test_the_peer_uid_is_the_kernels_word(self):
        a, b = socket.socketpair(socket.AF_UNIX)
        with a, b:
            self.assertEqual(vmhelper.peer_uid(a), os.getuid())

    def test_a_vm_whose_output_never_ends_is_cut_at_its_cap(self):
        h = vmhelper.Helper({"vm": "derm-vm"}, incus="/usr/bin/yes", out=io.BytesIO(), err=io.BytesIO())
        with self.assertRaises(RuntimeError) as cm:
            h._call(["x"], timeout=60, out=h.out, out_cap=1 << 20)
        self.assertIn("cap", str(cm.exception))
        self.assertLessEqual(len(h.out.getvalue()), 1 << 20)


class NoDeadlock(AutoCase):
    def test_a_large_build_goes_in_while_the_helper_logs_a_lot(self):
        sv = Served(self.tmp)
        try:
            noisy = self.tmp / "incus"
            text = noisy.read_text().replace('if "-x" in args:', 'if "-x" in args:\n    sys.stderr.write("x" * 4_000_000)')
            noisy.write_text(text)
            self.write_cfg(vm_socket=sv.path)
            vm = worker.HelperVm(worker.load_cfg())
            big = self.tmp / "big"
            big.mkdir()
            (big / "blob").write_bytes(os.urandom(8 << 20))
            vm.push_tree(big, "/root/derm-src")
            vm.push_tree(big, "/root/derm-suite")
            out = self.tmp / "out"
            out.mkdir()
            vm.run_suite(["r02"], out, 300)
            self.assertTrue((out / "result.json").exists())
            self.assertFalse((out / "evil").exists())
        finally:
            sv.close()


def unit_seconds(name):
    """TimeoutStartSec= of a unit, in seconds (h, min or s)."""
    text = (AUTO / "units" / name).read_text()
    v = re.search(r"^TimeoutStartSec=(\S+)$", text, re.M).group(1)
    m = re.fullmatch(r"(\d+)(h|min|s)?", v)
    return int(m.group(1)) * {"h": 3600, "min": 60, "s": 1, None: 1}[m.group(2)]


def hold_lock(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def serve_in_thread(conn, tmp, **kw):
    box = {}

    def go():
        box["rc"] = vmhelper.serve(conn, {"vm": "derm-vm"}, {os.getuid()}, lock=str(tmp / "vm.lock"),
                                   incus=str(tmp / "incus"), suite_dir=str(tmp / "suite"), state=str(tmp), **kw)
    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t, box


class Round1(AutoCase):
    """The helper review's round 1 (plans/parallel/auto_setup.md)."""

    def test_r1_1_status_answers_while_a_suite_holds_the_lock(self):
        sv = Served(self.tmp)
        fd = hold_lock(str(self.tmp / "vm.lock"))
        try:
            self.write_cfg(vm_socket=sv.path)
            t0 = time.monotonic()
            self.assertEqual(worker.HelperVm(worker.load_cfg()).status(), "Running")
            self.assertLess(time.monotonic() - t0, 10)
        finally:
            os.close(fd)
            sv.close()

    def test_r1_1_a_caller_that_leaves_while_waiting_for_the_lock_frees_its_instance(self):
        Served(self.tmp).close()  # writes the stand-in incus
        fd = hold_lock(str(self.tmp / "vm.lock"))
        a, b = socket.socketpair(socket.AF_UNIX)
        try:
            t, _ = serve_in_thread(a, self.tmp)
            b.sendall(b'{"argv": ["start"]}\n')
            b.shutdown(socket.SHUT_WR)
            time.sleep(0.5)
            b.close()
            t.join(timeout=8)
            self.assertFalse(t.is_alive(), "serve still waits for the lock after its caller left")
        finally:
            os.close(fd)
            a.close()

    def test_r1_2_a_caller_that_sends_nothing_is_dropped(self):
        Served(self.tmp).close()
        a, b = socket.socketpair(socket.AF_UNIX)
        with mock.patch.object(vmhelper, "REQ_TIMEOUT", 1):
            t, _ = serve_in_thread(a, self.tmp)
            t.join(timeout=8)
        self.assertFalse(t.is_alive(), "serve still waits for a request line")
        a.close()
        b.close()

    def test_r1_2_a_caller_that_stops_reading_is_dropped(self):
        Served(self.tmp).close()
        stub = self.tmp / "incus"
        stub.write_text(stub.read_text().replace('elif "run-suite.sh" in " ".join(args):\n    print("suite log line")',
                                                 'elif "run-suite.sh" in " ".join(args):\n'
                                                 '    sys.stderr.write("y" * 12_000_000)'))
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            ti = tarfile.TarInfo("derm-src/a")
            tf.addfile(ti, io.BytesIO(b""))
        a, b = socket.socketpair(socket.AF_UNIX)
        with mock.patch.object(vmhelper, "SEND_TIMEOUT", 1):
            t, _ = serve_in_thread(a, self.tmp)
            b.sendall(b'{"argv": ["run-suite", "r02"]}\n' + buf.getvalue())
            b.shutdown(socket.SHUT_WR)
            t.join(timeout=30)
        self.assertFalse(t.is_alive(), "serve still blocks on a caller that reads nothing")
        a.close()
        b.close()

    def test_r1_3_connection_instances_are_collected_and_bounded(self):
        svc = (AUTO / "units" / "derm-auto-vm@.service").read_text()
        for line in ("CollectMode=inactive-or-failed", "TasksMax=", "MemoryMax="):
            self.assertIn(line, svc)
        # CollectMode= is a [Unit] option (systemd.unit(5)); in [Service] systemd
        # ignores it (the rig's journal, S0-5, 3 Dec 18:47).
        unit = svc[svc.index("[Unit]"):svc.index("[Service]")]
        self.assertIn("CollectMode=inactive-or-failed", unit)

    def test_every_unit_has_only_keys_systemd_knows(self):
        tool = shutil.which("systemd-analyze")
        if not tool:
            self.skipTest("no systemd-analyze")
        with tempfile.TemporaryDirectory() as d:
            for u in (AUTO / "units").iterdir():
                shutil.copy(u, d)
            bad = []
            for u in sorted(Path(d).iterdir()):
                p = subprocess.run([tool, "verify", "--man=no", str(u)], capture_output=True, text=True,
                                   timeout=60, cwd=d)
                bad += [line for line in (p.stdout + p.stderr).splitlines()
                        if re.search(r"Unknown (key|section)|Invalid section", line)]
        self.assertEqual(sorted(set(bad)), [])

    def test_r1_4_a_child_past_its_log_cap_is_ended_at_once(self):
        noisy = self.tmp / "noisy"
        noisy.write_text("#!/bin/sh\nexec yes >&2\n")
        noisy.chmod(0o755)
        h = vmhelper.Helper({"vm": "derm-vm"}, incus=str(noisy), out=io.BytesIO(), err=io.BytesIO())
        t0 = time.monotonic()
        with mock.patch.object(vmhelper, "MAX_ERR", 1 << 16), self.assertRaises(RuntimeError):
            h._call(["x"], timeout=60)
        self.assertLess(time.monotonic() - t0, 15)

    def test_r1_5_a_timeout_sends_sigterm_before_sigkill(self):
        mark = self.tmp / "termed"
        slow = self.tmp / "slow"
        slow.write_text("#!/bin/sh\ntrap 'touch %s; exit 0' TERM\nwhile :; do sleep 0.1; done\n" % mark)
        slow.chmod(0o755)
        h = vmhelper.Helper({"vm": "derm-vm"}, incus=str(slow), out=io.BytesIO(), err=io.BytesIO())
        with self.assertRaises(RuntimeError):
            h._call(["x"], timeout=1)
        self.assertTrue(mark.exists(), "the child was not sent SIGTERM first")

    def test_r1_5_a_failed_suite_stops_the_vm_before_the_lock_goes(self):
        sv = Served(self.tmp)
        try:
            stub = self.tmp / "incus"
            stub.write_text(stub.read_text().replace('if "-x" in args:\n', 'if "-x" in args:\n    sys.exit(3)\n'))
            self.write_cfg(vm_socket=sv.path)
            vm = worker.HelperVm(worker.load_cfg())
            src = self.tmp / "src"
            src.mkdir()
            vm.push_tree(src, "/root/derm-src")
            vm.push_tree(src, "/root/derm-suite")
            with self.assertRaises(RuntimeError):
                vm.run_suite(["r02"], self.tmp, 300)
            self.assertEqual(sv.calls()[-1]["args"], ["stop", "derm-vm", "--force"])
        finally:
            sv.close()

    def test_r1_6_every_budget_fits_its_unit(self):
        run = vmhelper.budget("run-suite", vmhelper.MAX_TIMEOUT)
        self.assertLess(run, unit_seconds("derm-auto-vm@.service"))
        for verb in ("status", "restore", "start", "stop", "probe"):
            self.assertLess(vmhelper.budget(verb), unit_seconds("derm-auto-vm@.service"), verb)
        # The worker's run: restore, start, the suite, stop, plus 30 min of git.
        worker_run = sum(vmhelper.budget(v) for v in ("restore", "start", "stop")) + run + 1800
        self.assertLess(worker_run, unit_seconds("derm-auto-worker.service"))
        # The watcher's limit probe: restore, start, probe, stop, plus 10 min.
        probe = sum(vmhelper.budget(v) for v in ("restore", "start", "probe", "stop")) + 600
        self.assertLess(probe, unit_seconds("derm-auto-watch.service"))

    def test_r1_6_the_worker_never_asks_for_more_than_the_helper_allows(self):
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
            vm.run_suite(["r02"], out, 10 * 3600)
            self.assertTrue((out / "result.json").exists())
        finally:
            sv.close()

    def test_r1_7_and_9_setup_and_undo_remove_the_old_sudo_rule_and_undo_stops_what_runs(self):
        setup = (AUTO / "rig-setup.sh").read_text()
        undo = (AUTO / "rig-undo.sh").read_text()
        self.assertIn('rm -f "$PREFIX/etc/sudoers.d/derm-auto-vm"', setup)
        self.assertIn('rm -f "$PREFIX/etc/sudoers.d/derm-auto-vm"', undo)
        self.assertIn("stop 'derm-auto-vm@*.service' derm-auto-worker.service derm-auto-watch.service", undo)
        self.assertNotIn("by sudo", setup)

    def _out_tar(self, members):
        p = self.tmp / "o.tar"
        with tarfile.open(p, "w", format=tarfile.GNU_FORMAT) as tf:
            for ti, data in members:
                tf.addfile(ti, io.BytesIO(data) if data is not None else None)
        return p

    def test_r1_10_a_sparse_member_from_the_vm_is_refused(self):
        p = self._out_tar([])
        raw = bytearray(p.read_bytes())
        ti = tarfile.TarInfo("big")
        ti.size = 0
        hdr = bytearray(ti.tobuf(tarfile.GNU_FORMAT))
        hdr[156] = ord("S")  # GNUTYPE_SPARSE, no map: an empty sparse file
        hdr[148:156] = b" " * 8
        chk = sum(hdr[:512])
        hdr[148:156] = ("%06o\0 " % chk).encode()
        p.write_bytes(bytes(hdr) + bytes(raw))
        out = self.tmp / "x"
        out.mkdir()
        with self.assertRaises(RuntimeError):
            worker.extract_output(p, out)

    def test_r1_10_too_many_members_are_refused(self):
        p = self._out_tar([(tarfile.TarInfo("f%d" % i), b"") for i in range(50)])
        out = self.tmp / "x"
        out.mkdir()
        with mock.patch.object(worker, "MAX_OUT_MEMBERS", 20), self.assertRaises(RuntimeError):
            worker.extract_output(p, out)


class Round2(AutoCase):
    """The helper re-review's findings (round 2; plans/parallel/auto_setup.md)."""

    def test_r2_1_a_huge_extended_header_is_refused_before_it_is_read(self):
        import tracemalloc
        p = self.tmp / "o.tar"
        size = 40 << 20
        ti = tarfile.TarInfo("././@PaxHeader")
        ti.type = tarfile.XHDTYPE
        ti.size = size
        with open(p, "wb") as f:
            f.write(ti.tobuf(tarfile.USTAR_FORMAT))
            f.seek(size, 1)
            f.write(b"\0" * 1024)
        out = self.tmp / "x"
        out.mkdir()
        tracemalloc.start()
        try:
            with self.assertRaises(RuntimeError):
                worker.extract_output(p, out)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 8 << 20)

    def test_r2_1_a_compressed_output_tar_is_refused(self):
        p = self.tmp / "o.tar.gz"
        with tarfile.open(p, "w:gz") as tf:
            tf.addfile(tarfile.TarInfo("a"), io.BytesIO(b""))
        out = self.tmp / "x"
        out.mkdir()
        with self.assertRaises(RuntimeError):
            worker.extract_output(p, out)

    def test_r2_1_the_worker_has_a_memory_ceiling(self):
        self.assertIn("MemoryMax=", (AUTO / "units" / "derm-auto-worker.service").read_text())

    def test_r2_2_one_check_probes_at_most_one_vm_kind(self):
        from autolib import limits
        from datetime import datetime, timedelta, timezone
        t = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
        store = limits.Store(self.tmp / "var" / "limits.json")
        store.open("claude-code", None, t - timedelta(hours=1))
        store.open("codex", None, t - timedelta(hours=1))
        probed = []
        limits.check(worker.load_cfg(), store, probe=lambda k: probed.append(k) or False, now=t)
        self.assertEqual(len([k for k in probed if k != "driver"]), 1, probed)

    def test_r2_2_the_watchers_vm_probe_runs_outside_the_results_lock(self):
        from autolib import common, limits, watch
        from datetime import timedelta
        cfg = worker.load_cfg()
        store = limits.Store(Path(cfg["root"]) / "limits.json")
        t = common.now() if hasattr(common, "now") else watch.now()
        store.open("codex", None, t - timedelta(hours=1))
        seen = []

        def probe(c, kind, vm=None):
            seen.append((kind, dict(common._held)))
            return False
        with mock.patch.object(worker, "probe", probe), \
                mock.patch.object(watch, "run_check", lambda cfg, **kw: seen.append(("run", kw.get("vm_probed")))):
            watch.main([])
        self.assertEqual(seen[0][0], "codex")
        self.assertFalse(any(seen[0][1].values()), "the probe ran under the results lock")
        self.assertEqual(seen[1], ("run", {"codex": False}))

    def _noisy_server(self, stub_patch):
        Served(self.tmp).close()
        stub = self.tmp / "incus"
        text = stub.read_text()
        for a, b in stub_patch:
            assert a in text, a
            text = text.replace(a, b)
        stub.write_text(text)

    def _build_tar(self, extra=b""):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            tf.addfile(tarfile.TarInfo("derm-src/a"), io.BytesIO(b""))
        return buf.getvalue()

    def test_r2_3_and_4_a_caller_that_leaves_mid_suite_ends_it_and_the_vm_stops(self):
        done = self.tmp / "stopped"
        self._noisy_server([
            ('elif "run-suite.sh" in " ".join(args):\n    print("suite log line")',
             'elif "run-suite.sh" in " ".join(args):\n    import time; time.sleep(60)'),
            ('if args[:1] == ["list"]:',
             'if args[:1] == ["stop"]:\n    sys.stderr.write("stopping\\n"); sys.stderr.flush()\n'
             '    open(%r, "w").close()\nelif args[:1] == ["list"]:' % str(done))])
        a, b = socket.socketpair(socket.AF_UNIX)
        t, _ = serve_in_thread(a, self.tmp)
        b.sendall(b'{"argv": ["run-suite", "r02"]}\n' + self._build_tar())
        b.shutdown(socket.SHUT_WR)
        time.sleep(2)
        b.close()
        t.join(timeout=30)
        self.assertFalse(t.is_alive(), "the suite ran on after its caller left")
        self.assertTrue(done.exists(), "the VM was not stopped")
        a.close()

    def test_r2_4_the_stop_after_a_failure_keeps_the_first_error(self):
        done = self.tmp / "stopped"
        self._noisy_server([
            ('if "-x" in args:\n', 'if "-x" in args:\n    sys.exit(3)\n'),
            ('if args[:1] == ["list"]:',
             'if args[:1] == ["stop"]:\n    sys.stderr.write("stopping\\n"); sys.stderr.flush()\n'
             '    import time; time.sleep(1)\n'
             '    open(%r, "w").close()\nelif args[:1] == ["list"]:' % str(done))])

        class Gone:
            def write(self, b):
                raise BrokenPipeError(32, "gone")
        h = vmhelper.Helper({"vm": "derm-vm"}, incus=str(self.tmp / "incus"), out=io.BytesIO(), err=Gone(),
                            stdin=io.BytesIO(self._build_tar()))
        with self.assertRaises(RuntimeError) as cm:
            h.run_suite(["r02"], 60)
        self.assertIn("exited 3", str(cm.exception))
        self.assertTrue(done.exists(), "the stop did not finish")

    def test_r2_5_frames_from_two_streams_are_never_cut(self):
        self._noisy_server([
            ('elif args[-3:] == ["-C", "/root/out", "."]:\n',
             'elif args[-3:] == ["-C", "/root/out", "."]:\n'
             '    import threading\n'
             '    def noise():\n'
             '        for _ in range(400):\n'
             '            sys.stderr.write("e" * 9000); sys.stderr.flush()\n'
             '    th = threading.Thread(target=noise); th.start()\n'
             '    for _ in range(400):\n'
             '        sys.stdout.buffer.write(b"\\0" * 9000); sys.stdout.flush()\n'
             '    th.join(); sys.exit(0)\n')])
        for _ in range(3):
            a, b = socket.socketpair(socket.AF_UNIX)
            t, _ = serve_in_thread(a, self.tmp)
            b.sendall(b'{"argv": ["run-suite", "r02"]}\n' + self._build_tar())
            b.shutdown(socket.SHUT_WR)
            out, err = io.BytesIO(), io.BytesIO()
            self.assertEqual(vmhelper.read_frames(b, out, err), 0)
            self.assertEqual(len(out.getvalue()), 400 * 9000)
            t.join(timeout=10)
            a.close()
            b.close()

    def test_r2_5_the_client_refuses_a_frame_over_its_size(self):
        import tracemalloc
        a, b = socket.socketpair(socket.AF_UNIX)

        def send():
            try:
                a.sendall(b"o" + (2 ** 31).to_bytes(4, "big") + b"\0" * (32 << 20))
                a.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        th = threading.Thread(target=send, daemon=True)
        th.start()
        tracemalloc.start()
        try:
            with self.assertRaises(RuntimeError):
                vmhelper.read_frames(b, io.BytesIO(), io.BytesIO())
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
            b.close()
            th.join(timeout=5)
            a.close()
        self.assertLess(peak, 8 << 20)

    def test_r2_6_a_request_line_sent_a_byte_at_a_time_is_cut_at_its_deadline(self):
        Served(self.tmp).close()
        a, b = socket.socketpair(socket.AF_UNIX)
        with mock.patch.object(vmhelper, "REQ_TIMEOUT", 1.5):
            t, _ = serve_in_thread(a, self.tmp)
            t0 = time.monotonic()
            try:
                while t.is_alive() and time.monotonic() < t0 + 8:
                    b.sendall(b" ")
                    time.sleep(0.3)
            except OSError:
                pass
            took = time.monotonic() - t0
            t.join(timeout=3)
        self.assertLess(took, 4, "a trickled request line kept the instance")
        a.close()
        b.close()

    def test_r2_7_the_budget_counts_kills_joins_and_the_error_frames(self):
        per_step = vmhelper.TERM_GRACE + vmhelper.KILL_WAIT + 3 * vmhelper.JOIN_WAIT
        self.assertGreaterEqual(vmhelper.budget("stop"),
                                vmhelper.LOCK_WAIT + vmhelper.T_STOP + per_step + 2 * vmhelper.SEND_TIMEOUT)

    def test_r2_8_and_9_tasks_room_for_incus_and_undo_stops_the_vm(self):
        svc = (AUTO / "units" / "derm-auto-vm@.service").read_text()
        n = int(re.search(r"^TasksMax=(\d+)$", svc, re.M).group(1))
        self.assertGreaterEqual(n, 256)
        undo = (AUTO / "rig-undo.sh").read_text()
        one = undo[undo.index('say "1.'):undo.index('say "2.')]
        self.assertIn("stop --force", one)


class Units(unittest.TestCase):
    def test_the_helper_is_a_socket_activated_root_service_for_group_derm_auto(self):
        sock = (AUTO / "units" / "derm-auto-vm.socket").read_text()
        for line in ("ListenStream=/run/derm-auto-vm.sock", "SocketUser=root", "SocketGroup=derm-auto",
                     "SocketMode=0660", "Accept=yes"):
            self.assertIn(line, sock)
        svc = (AUTO / "units" / "derm-auto-vm@.service").read_text()
        self.assertIn("ExecStart=/usr/local/lib/derm-auto/bin/auto-vm --socket", svc)
        self.assertIn("NoNewPrivileges=yes", svc)
        self.assertNotIn("User=", svc)


class Install(unittest.TestCase):
    def test_derm_auto_is_not_in_incus_admin_and_keeps_no_new_privileges(self):
        setup = (AUTO / "rig-setup.sh").read_text()
        self.assertNotIn("--groups incus-admin", setup)
        self.assertIn("enable --now derm-auto-vm.socket", setup)
        self.assertNotIn("sudoers-derm-auto-vm.in", setup)
        for u in ("derm-auto-worker.service", "derm-auto-watch.service"):
            text = (AUTO / "units" / u).read_text()
            self.assertNotIn("SupplementaryGroups=incus-admin", text, u)
            self.assertIn("NoNewPrivileges=yes", text, u)
        self.assertIn("derm-auto-vm.socket", (AUTO / "rig-undo.sh").read_text())

    def test_the_install_lays_down_the_helper_and_its_units(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(["bash", str(AUTO / "rig-setup.sh"), "--no-system", "--prefix=" + d],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            helper = Path(d) / "usr/local/lib/derm-auto/bin/auto-vm"
            self.assertEqual(stat.S_IMODE(helper.stat().st_mode), 0o755)
            for u in ("derm-auto-vm.socket", "derm-auto-vm@.service"):
                self.assertTrue((Path(d) / "etc/systemd/system" / u).exists(), u)
            self.assertEqual(stat.S_IMODE((Path(d) / "var/lib/derm-auto-root/incus").stat().st_mode), 0o700)


class WorkerThroughTheHelper(AutoCase):
    def setUp(self):
        super().setUp()
        self.sv = Served(self.tmp)
        self.write_cfg(vm_socket=self.sv.path)

    def tearDown(self):
        self.sv.close()
        super().tearDown()

    def calls(self):
        return self.sv.calls()

    def test_the_worker_reaches_the_vm_only_through_the_helper(self):
        src = self.tmp / "src"
        (src / "a").mkdir(parents=True)
        (src / "a" / "f").write_text("1")
        os.symlink("/etc/passwd", src / "link")
        suite = self.tmp / "suite"
        (suite / "tests" / "vm").mkdir(parents=True)
        (suite / "tests" / "vm" / "run-suite.sh").write_text("#!/bin/sh\n")
        out = self.tmp / "out"
        out.mkdir()
        vm = worker.HelperVm(worker.load_cfg())
        vm.restore("clean")
        vm.start()
        vm.push_tree(src, "/root/derm-src")
        vm.push_tree(suite, "/root/derm-suite")
        vm.run_suite(["r02"], out, 600)
        vm.stop()
        args = [c["args"] for c in self.calls()]
        self.assertEqual(args[:4], [["stop", "derm-vm", "--force"], ["snapshot", "restore", "derm-vm", "clean"],
                                    ["config", "device", "list", "derm-vm"], ["start", "derm-vm"]])
        run = [a for a in args if "run-suite.sh" in " ".join(a)][0]
        self.assertEqual(run[-1], "r02")
        self.assertEqual(args[-1], ["stop", "derm-vm", "--force"])
        names = [c for c in self.calls() if "-x" in c["args"]][0]["names"]
        self.assertIn("derm-src/a/f", names)
        self.assertIn("derm-src/link", names)  # a link stays a link; its target is not read
        self.assertIn("derm-suite/tests/vm/run-suite.sh", names)
        self.assertTrue((out / "result.json").exists())
        self.assertFalse((out / "evil").exists())

    def test_a_link_in_the_build_is_sent_as_a_link_not_its_target(self):
        src = self.tmp / "src2"
        src.mkdir()
        os.symlink("/etc/hostname", src / "h")
        vm = worker.HelperVm(worker.load_cfg())
        b = vm._tar({"/root/derm-src": src})
        with tarfile.open(fileobj=io.BytesIO(b)) as t:
            m = t.getmember("derm-src/h")
        self.assertTrue(m.issym())

    def test_health_reads_the_vm_through_the_helper(self):
        checks = {c["name"]: c for c in health.run_checks(health.load_cfg())}
        self.assertTrue(checks["vm"]["ok"], checks["vm"])
        self.assertEqual(checks["vm"]["detail"], "Running")

    def test_the_probe_goes_through_the_helper(self):
        if os.geteuid() != 0:
            self.skipTest("the probe script must be root's")
        self.assertTrue(worker.probe(worker.load_cfg(), "codex", vm=worker.HelperVm(worker.load_cfg())))
        self.assertIn(["exec", "derm-vm", "--env", "TZ=UTC", "--", "/bin/bash", "/root/probe.sh", "codex"],
                      [c["args"] for c in self.calls()])


if __name__ == "__main__":
    unittest.main()
