"""The RAM gate before a VM start (Tony's yes, 13 Dec; vm2_research.md section
1.6 and 4, vm2_status.md decision 3). The worker asks llama-swap's /running
what is loaded and starts no VM while a model on the root-owned list
vm_blocking_models is (default the Flash-Next entry, qwen-flashnext); it keeps
a MemAvailable floor of 20 GiB for everything else. /running's answer at
llama-swap v266 is {"running": [{model, state, cmd, proxy, ttl, name,
description}]} for each process not stopped or shut down
(internal/server/api.go:327-367, internal/router/base.go:374-386); anything
else fails closed, with the reason. A stand-in llama-swap and a stand-in
meminfo here; nothing else is reached."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from helpers import AutoCase
from autolib import common, ramgate, worker
from test_worker import FakeVm, WorkerBase

V266 = {"model": "qwen4-35b", "state": "ready", "cmd": "llama-server --port ${PORT}", "proxy": "http://127.0.0.1:${PORT}",
        "ttl": 600, "name": "", "description": ""}


def running(*models):
    return json.dumps({"running": [dict(V266, model=m, state=s) for m, s in models]})


class StandIn:
    """A stand-in llama-swap on loopback: GET /running answers `body` with
    `status` and `ctype`."""

    def __init__(self, body=None, status=200, ctype="application/json"):
        self.body = running() if body is None else body
        self.status, self.ctype, self.paths = status, ctype, []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer.paths.append(self.path)
                data = outer.body.encode() if isinstance(outer.body, str) else outer.body
                self.send_response(outer.status)
                self.send_header("Content-Type", outer.ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Gate(AutoCase):
    RAM_GATE = "real"

    def setUp(self):
        super().setUp()
        self.llama = StandIn()
        self.addCleanup(self.llama.close)
        self.meminfo = self.tmp / "meminfo"
        self.mem(64)
        # A stand-in /proc (pid 1, no llama-server): never the host's.
        proc = self.tmp / "proc" / "1"
        proc.mkdir(parents=True, exist_ok=True)
        (proc / "comm").write_text("systemd\n")
        (proc / "cmdline").write_bytes(b"/sbin/init\0")
        self.write_cfg(vm_llama_url=self.llama.url, meminfo=str(self.meminfo), proc=str(self.tmp / "proc"))

    def mem(self, gib):
        self.meminfo.write_text("MemTotal:       131072000 kB\nMemFree:          1000000 kB\n"
                                "MemAvailable:   %d kB\nBuffers:            1000 kB\n" % int(gib * 1024 * 1024))

    def refusal(self):
        return ramgate.refusal(common.load_cfg())

    def test_the_defaults_are_tonys(self):
        self.assertEqual(common.DEFAULTS["vm_blocking_models"], ["qwen-flashnext"])
        self.assertEqual(common.DEFAULTS["vm_mem_floor_gib"], 20)
        self.assertEqual(common.DEFAULTS["vm_llama_url"], "http://10.211.77.1:8080")

    def test_v266s_answer_is_read(self):
        self.assertEqual(ramgate.parse_running(running(("qwen4-35b", "ready"), ("qwen27b-q4", "stopping")).encode()),
                         [("qwen4-35b", "ready"), ("qwen27b-q4", "stopping")])
        self.assertEqual(ramgate.parse_running(b'{"running": []}'), [])
        self.assertEqual(ramgate.parse_running(b'{"running": [{"model": "a", "state": "starting"}]}'), [("a", "starting")])

    def test_any_other_answer_is_refused_with_what_was_wrong(self):
        for body in (b"", b"not json", b"[]", b'{"running": {}}', b'{"running": [], "extra": 1}', b'{"models": []}',
                     b'{"running": ["qwen"]}', b'{"running": [{"state": "ready"}]}', b'{"running": [{"model": "a"}]}',
                     b'{"running": [{"model": "", "state": "ready"}]}', b'{"running": [{"model": 7, "state": "ready"}]}',
                     b'{"running": [{"model": "a", "state": "loading"}]}',
                     b'{"running": [{"model": "a", "state": "ready", "pid": 1}]}',
                     b'{"running": [{"model": "a", "state": "stopped"}]}'):
            with self.subTest(body=body):
                with self.assertRaises(ramgate.GateError):
                    ramgate.parse_running(body)

    def test_a_blocking_model_loaded_in_any_state_stops_the_start(self):
        for state in ("starting", "ready", "stopping"):
            with self.subTest(state=state):
                self.llama.body = running(("qwen4-35b", "ready"), ("qwen-flashnext", state))
                why = self.refusal()
                self.assertIn("qwen-flashnext", why)
                self.assertIn(state, why)
        self.assertEqual(self.llama.paths[-1], "/running")

    def test_another_model_loaded_and_memory_enough_lets_it_start(self):
        self.llama.body = running(("qwen4-35b", "ready"))
        self.assertIsNone(self.refusal())
        self.llama.body = running()
        self.assertIsNone(self.refusal())

    def test_the_list_is_the_root_configs(self):
        self.write_cfg(vm_blocking_models=["qwen4-35b"])
        self.llama.body = running(("qwen4-35b", "ready"))
        self.assertIn("qwen4-35b", self.refusal())
        self.llama.body = running(("qwen-flashnext", "ready"))
        self.assertIsNone(self.refusal())
        for bad in ("qwen-flashnext", [], [""], [7], None):
            with self.subTest(bad=bad):
                self.write_cfg(vm_blocking_models=bad)
                self.assertIn("vm_blocking_models", self.refusal())

    def test_memavailable_under_the_floor_stops_the_start(self):
        self.mem(19.9)
        self.assertIn("MemAvailable", self.refusal())
        self.mem(20)
        self.assertIsNone(self.refusal())
        self.write_cfg(vm_mem_floor_gib=40)
        self.mem(30)
        self.assertIn("under the 40 GiB floor", self.refusal())

    def test_what_cannot_be_read_fails_closed(self):
        cases = {"no meminfo line": lambda: self.meminfo.write_text("MemTotal: 1 kB\n"),
                 "no meminfo": lambda: self.meminfo.unlink(),
                 # Changed in review round 28 (RG-10): llama-swap down is no
                 # longer refused at once; Down covers it, with its scan.
                 "HTTP 401": lambda: setattr(self.llama, "status", 401),
                 "not JSON's type": lambda: setattr(self.llama, "ctype", "text/html"),
                 "too long": lambda: setattr(self.llama, "body", "x" * (ramgate.MAX_BODY + 1))}
        for name, spoil in cases.items():
            with self.subTest(name):
                self.setUp()
                spoil()
                why = self.refusal()
                self.assertTrue(why, name)
                self.assertLessEqual(len(why), 150, why)

    def test_the_reason_fits_an_alert_line(self):
        self.llama.body = b'{"running": [{"model": "' + b"m" * 500 + b'", "state": "ready", "pid": 1}]}'
        why = self.refusal()
        self.assertLessEqual(len(why), 150)
        self.assertNotIn("\n", why)


class Down(AutoCase):
    """Review round 28, RG-10: when /running gives no answer at all (refused,
    or timed out), the gate scans /proc as recover.gpu_users does and lets the
    start through only if no llama-server names a blocking model and
    MemAvailable clears the floor. A live but wrong answer is refused as
    before, and the scan fails closed."""

    RAM_GATE = "real"

    def setUp(self):
        super().setUp()
        self.proc = self.tmp / "proc"
        self.ps(1, "systemd", "/sbin/init")
        self.ps(4242, "bash", "-bash")
        self.meminfo = self.tmp / "meminfo"
        self.meminfo.write_text("MemAvailable:   %d kB\n" % (64 * 1024 * 1024))
        # Nothing listens on port 9: refused at once.
        self.write_cfg(vm_llama_url="http://127.0.0.1:9", meminfo=str(self.meminfo), proc=str(self.proc))

    def ps(self, pid, comm, *argv):
        d = self.proc / str(pid)
        d.mkdir(parents=True)
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in argv))
        return d

    def refusal(self):
        return ramgate.refusal(common.load_cfg())

    FLASH = ("/opt/llama.cpp/bin/llama-server", "--port", "5801", "--alias", "Qwen-FlashNext", "-m", "/m/next.gguf")

    def test_down_with_no_llama_server_lets_it_start(self):
        self.assertIsNone(self.refusal())

    def test_down_with_a_llama_server_naming_flash_next_is_refused(self):
        self.ps(5801, "llama-server", *self.FLASH)
        why = self.refusal()
        self.assertIn("did not answer", why)
        self.assertIn("qwen-flashnext", why)

    def test_down_with_another_model_in_llama_server_lets_it_start(self):
        self.ps(5802, "llama-server", "/opt/llama-server", "--alias", "qwen4-35b", "-m", "/m/q4.gguf")
        self.assertIsNone(self.refusal())

    def test_a_cmdline_or_comm_that_cannot_be_read_is_refused(self):
        d = self.ps(5803, "llama-server", "x")
        (d / "cmdline").unlink()
        (d / "cmdline").mkdir()  # reading it fails, for root too
        self.assertIn("5803", self.refusal())
        (d / "cmdline").rmdir()
        (d / "cmdline").write_bytes(b"")
        self.assertIn("5803", self.refusal())  # a llama-server with no cmdline: not shown harmless
        (d / "comm").unlink()
        (d / "comm").mkdir()
        self.assertIn("5803", self.refusal())

    def test_a_proc_that_hides_other_users_or_cannot_be_read_is_refused(self):
        import shutil
        shutil.rmtree(self.proc / "1")  # hidepid: pid 1 is not to be seen
        self.assertIn("/proc", self.refusal())
        self.write_cfg(proc=str(self.tmp / "no-proc"))
        self.assertIn("/proc", self.refusal())

    def test_down_and_under_the_floor_is_refused(self):
        self.meminfo.write_text("MemAvailable:   %d kB\n" % (10 * 1024 * 1024))
        self.assertIn("MemAvailable", self.refusal())

    def partial(self, sent, close=False):
        """A listener that accepts and sends `sent`, then holds the connection
        (or closes it). The gate's URL points at it."""
        import socket
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        held = []

        def serve():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                if sent:
                    c.sendall(sent)
                if close:
                    c.close()
                else:
                    held.append(c)
        t = threading.Thread(target=serve, name="ramgate-partial", daemon=True)
        t.start()

        def stop():
            """Review round 30, RG-17: close() alone does not wake a thread
            blocked in accept(), which then took later tests' connections.
            shutdown() wakes it (Linux: EINVAL), and it must have ended."""
            for c in held:
                c.close()
            try:
                srv.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # not connected (a listener, on some systems): close() below
            t.join(5)
            srv.close()
            t.join(5)
            self.assertFalse(t.is_alive(), "partial()'s accept thread still runs")
        self.addCleanup(stop)
        self.write_cfg(vm_llama_url="http://127.0.0.1:%d" % srv.getsockname()[1])

    def test_rg17_a_partial_listener_leaves_no_thread_after_its_cleanup(self):
        """Review round 30, RG-17: the accept threads partial() starts end
        with their test, so none can take a later test's connection."""
        before = set(threading.enumerate())
        for sent, close in ((b"", False), (b"", True), (b"HTTP/1.1 2", False)):
            self.partial(sent, close)
        self.doCleanups()
        time.sleep(0.2)
        self.assertEqual([t.name for t in set(threading.enumerate()) - before if t.is_alive()], [])

    def test_rg11_a_silent_or_half_answering_llama_swap_is_refused_not_scanned(self):
        """Review round 29, RG-11 (reverses round 28's test that a timeout is
        no answer): a port that accepts is a live llama-swap, whose children
        run. Only a refused connection is a stopped one; every timeout and
        every answer that stops short is refused, with no scan."""
        cases = (b"", b"HTTP/1.1 2", b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\r\nContent-Type: appl",
                 b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"running\": [")
        with mock.patch.object(ramgate, "TIMEOUT", 0.5):
            for sent in cases:
                for close in (False, True):
                    with self.subTest(sent=sent, close=close):
                        self.partial(sent, close)
                        why = self.refusal()
                        self.assertIsNotNone(why, (sent, close))
                        self.assertIn("cannot be read", why)
                        self.assertNotIn("did not answer, and", why)

    def test_rg11_only_a_refused_connection_reaches_the_scan(self):
        self.assertIsNone(self.refusal())  # port 9: refused, and a clean /proc
        with self.assertRaises(ramgate.GateDown):
            ramgate.fetch_running("http://127.0.0.1:9")

    def test_rg12_a_renamed_llama_server_is_seen_by_its_prefix(self):
        # comm is cut to 15 bytes: llama-server-ec9e0301 shows as llama-server-ec.
        self.ps(5810, "llama-server-ec", "/opt/llama-server-ec9e0301", "--port", "5810", "--alias", "qwen-flashnext")
        self.assertIn("5810", self.refusal())

    def test_rg12_a_prefix_in_argv0_alone_is_seen_too(self):
        self.ps(5811, "llama", "/opt/bin/llama-server-ec9e0301", "-a", "Qwen-FlashNext", "-m", "/m/x.gguf")
        self.assertIn("5811", self.refusal())

    def test_rg13_a_llama_server_with_no_alias_refuses_and_says_why(self):
        self.ps(5812, "llama-server", "/opt/llama-server", "--port", "5812", "-m", "/m/Qwen3-Next-80B-A3B.gguf")
        why = self.refusal()
        self.assertIn("5812", why)
        self.assertIn("no --alias", why)
        self.assertIn("README", why)

    def test_rg13_every_alias_form_is_read(self):
        for argv in (("--alias", "qwen4-35b"), ("--alias=qwen4-35b",), ("-a", "qwen4-35b")):
            with self.subTest(argv=argv):
                d = self.ps(5813, "llama-server", "/opt/llama-server", "--port", "5813", *argv)
                self.assertIsNone(self.refusal())
                import shutil
                shutil.rmtree(d)
        for argv in (("--alias", "QWEN-flashnext"), ("--alias= qwen-flashnext",), ("-a", "qwen-flashnext")):
            with self.subTest(blocking=argv):
                d = self.ps(5814, "llama-server", "/opt/llama-server", *argv)
                self.assertIn("5814", self.refusal())
                shutil.rmtree(d)

    def test_nit_an_empty_alias_refuses(self):
        """Review round 30's nit: an empty argument was dropped, so in
        `--alias "" -m x` the alias read as -m. An empty alias refuses."""
        for argv in (("--alias", "", "-m", "/m/x.gguf"), ("--alias=", "-m", "/m/x.gguf"), ("-a", "", "--port", "1"),
                     ("--alias", " ", "-m", "/m/x.gguf"), ("--alias", "qwen4-35b", "--alias", "")):
            with self.subTest(argv=argv):
                d = self.ps(5817, "llama-server", "/opt/llama-server", *argv)
                try:
                    why = self.refusal()
                finally:
                    shutil.rmtree(d)
                self.assertIsNotNone(why)
                self.assertIn("5817", why)
                self.assertIn("empty --alias", why)

    def test_rg13_one_llama_server_without_an_alias_among_others_refuses(self):
        self.ps(5815, "llama-server", "/opt/llama-server", "--alias", "qwen4-35b")
        self.ps(5816, "llama-server", "/opt/llama-server", "-m", "/m/next.gguf")
        self.assertIn("5816", self.refusal())

    def test_a_live_but_wrong_answer_is_refused_and_no_scan_lets_it_through(self):
        llama = StandIn(status=401)
        self.addCleanup(llama.close)
        self.write_cfg(vm_llama_url=llama.url)
        self.assertIn("HTTP 401", self.refusal())
        for status, body, ctype in ((200, b"{}", "application/json"), (200, running(), "text/plain"),
                                    (200, "x" * (ramgate.MAX_BODY + 1), "application/json"), (500, b"", "application/json")):
            with self.subTest(status=status, ctype=ctype, n=len(body)):
                llama.status, llama.body, llama.ctype = status, body, ctype
                self.assertIn("cannot be read", self.refusal())

    def test_nit_ids_match_whatever_their_case_and_surrounding_space(self):
        llama = StandIn(running((" QWEN-FlashNext ", "ready")))
        self.addCleanup(llama.close)
        self.write_cfg(vm_llama_url=llama.url)
        self.assertIn("QWEN-FlashNext", self.refusal())
        self.write_cfg(vm_blocking_models=[" Qwen-FlashNext\t"])
        llama.body = running(("qwen-flashnext", "ready"))
        self.assertIn("qwen-flashnext", self.refusal())

    def test_nit_the_install_check_lists_running_ids(self):
        from helpers import REPO
        readme = (REPO / "scripts/auto/README.md").read_text()
        self.assertIn("curl -s http://10.211.77.1:8080/running | python3 -c 'import json,sys; "
                      "print(\" \".join(e[\"model\"] for e in json.load(sys.stdin)[\"running\"]))'", readme)
        self.assertIn("ps -C llama-server -o pid=,args=", readme)
        # Review round 30, RG-16 (Tony's yaml check): the alias is llama-swap's id.
        self.assertIn("must equal llama-swap's id for that entry, character for character", " ".join(readme.split()))


@unittest.skipUnless(sys.platform.startswith("linux") and os.path.exists("/proc/self/comm"),
                     "needs Linux's /proc")
class RealProc(unittest.TestCase):
    """Review round 29, RG-15: the scan against the kernel's own /proc, not
    a hand-built tree: a real process started through a link named as
    llama-swap names its binaries (llama-server-ec9e0301), so its comm is the
    link's name cut to 15 bytes, with --alias on its command line."""

    def start(self, *args, name="llama-server-ec9e0301"):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        link = os.path.join(d, name)
        os.symlink(sys.executable, link)
        p = subprocess.Popen([link, "-c", "import time; time.sleep(60)", *args])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        # Until the kernel shows the exec'd name and the test's own arguments
        # (review round 31, RG-19: comm is set before the command line).
        want = [a.encode() for a in args]
        for _ in range(250):
            try:
                with open("/proc/%d/comm" % p.pid) as f:
                    comm = f.read().strip()
                with open("/proc/%d/cmdline" % p.pid, "rb") as f:
                    argv = f.read().split(b"\0")[:-1]
            except OSError:
                comm, argv = "", []
            if comm == name[:15] and argv[len(argv) - len(want):] == want:
                return p.pid
            time.sleep(0.02)
        self.fail("pid %d never showed %s with %s" % (p.pid, name[:15], args))

    def test_rg19_start_returns_once_the_kernel_shows_the_arguments(self):
        """Review round 31, RG-19: comm is set before the command line, so a
        scan right after start() could read an empty cmdline (24 of 300 in
        the review). start() now waits for the test's own arguments."""
        for i in range(40):
            pid = self.start("--alias", "qwen4-35b-%d" % i)
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                argv = f.read().split(b"\0")
            self.assertIn(("qwen4-35b-%d" % i).encode(), argv, i)

    def scan(self, *pids):
        """Review round 30, RG-18: the kernel's own files for pid 1 and the
        given pids alone, so another llama-server on the host (the rig's,
        with no alias) changes no answer here. Links, not copies: the scan
        still reads what the kernel shows for each."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for pid in (1,) + pids:
            os.symlink("/proc/%d" % pid, os.path.join(d, str(pid)))
        return ramgate.scan_llama(d, ["qwen-flashnext"])

    def test_a_real_renamed_llama_server_with_a_blocking_alias_is_seen(self):
        pid = self.start("--alias", "Qwen-FlashNext")
        why = self.scan(pid)
        self.assertIsNotNone(why)
        self.assertIn(str(pid), why)
        self.assertIn("qwen-flashnext", why)

    def test_a_real_llama_server_with_another_alias_passes_and_one_with_none_refuses(self):
        other = self.start("--alias", "qwen4-35b")
        self.assertIsNone(self.scan(other))
        pid = self.start("-m", "/m/next.gguf")
        why = self.scan(other, pid)
        self.assertIn(str(pid), why)
        self.assertIn("no --alias", why)

    def test_rg18_another_llama_server_on_the_host_changes_no_answer(self):
        """Review round 30, RG-18: on the rig an alias-less llama-server may
        run while these tests do; the scan here reads only the processes the
        test starts (and pid 1)."""
        self.start("-m", "/m/other.gguf", name="llama-server")  # the host's, alias-less
        mine = self.start("--alias", "qwen4-35b")
        self.assertIsNone(self.scan(mine))
        hot = self.start("--alias", "Qwen-FlashNext")
        self.assertIn(str(hot), self.scan(mine, hot))


class WorkerGate(WorkerBase):
    """The worker starts no VM while the gate refuses: the request waits in
    the queue, nothing is counted, and Tony is told once; the probe too."""

    RAM_GATE = "real"

    def setUp(self):
        super().setUp()
        self.llama = StandIn(running(("qwen-flashnext", "ready")))
        self.addCleanup(self.llama.close)
        meminfo = self.tmp / "meminfo"
        meminfo.write_text("MemAvailable:   %d kB\n" % (64 * 1024 * 1024))
        # Review round 30, RG-17: a stand-in /proc, so a fallback here never
        # reads the host's process list.
        proc = self.tmp / "proc" / "1"
        proc.mkdir(parents=True, exist_ok=True)
        (proc / "comm").write_text("systemd\n")
        (proc / "cmdline").write_bytes(b"/sbin/init\0")
        self.write_cfg(vm_llama_url=self.llama.url, meminfo=str(meminfo), proc=str(self.tmp / "proc"))
        self.alerts = []
        p = mock.patch.object(worker, "_alert", lambda key, line, priority="default", clear=False:
                              self.alerts.append((key, line, clear)) or True)
        p.start()
        self.addCleanup(p.stop)

    def test_rg17_the_gate_here_reads_a_stand_in_proc(self):
        self.assertEqual(Path(worker.load_cfg()["proc"]), self.tmp / "proc")

    def test_no_vm_starts_while_flash_next_is_loaded_and_the_request_waits(self):
        self.req("r-20261213-2200")
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls, [])
        self.assertIsNotNone(self.remote_file("queue/r-20261213-2200.json"))
        self.assertIsNone(self.remote_file("results/r-20261213-2200/result.json"))
        self.assertFalse((self.tmp / "var" / "inflight.json").exists())
        said = [(k, ln) for k, ln, clear in self.alerts if not clear]
        self.assertEqual([k for k, _ in said], ["vm-ram"])
        self.assertIn("qwen-flashnext", said[0][1])
        self.assertLessEqual(len(said[0][1]), 200)

    def test_once_it_is_unloaded_the_run_goes_on_and_the_alert_clears(self):
        self.req("r-20261213-2201")
        worker.run_once(worker.load_cfg(), FakeVm())
        self.llama.body = running(("qwen4-35b", "ready"))
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertEqual(vm.calls[0], ("restore", "clean"))
        self.assertIn(("vm-ram", True), [(k, clear) for k, _, clear in self.alerts])

    def test_the_probe_starts_no_vm_while_the_gate_refuses(self):
        vm = FakeVm()
        self.assertIsNone(worker.probe(worker.load_cfg(), "claude-code", vm))
        self.assertEqual(vm.calls, [])


if __name__ == "__main__":
    unittest.main()
