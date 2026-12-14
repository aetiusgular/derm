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
import threading
import unittest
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
        self.write_cfg(vm_llama_url=self.llama.url, meminfo=str(self.meminfo))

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
                 "llama-swap down": lambda: self.write_cfg(vm_llama_url="http://127.0.0.1:9/"),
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
        self.write_cfg(vm_llama_url=self.llama.url, meminfo=str(meminfo))
        self.alerts = []
        p = mock.patch.object(worker, "_alert", lambda key, line, priority="default", clear=False:
                              self.alerts.append((key, line, clear)) or True)
        p.start()
        self.addCleanup(p.stop)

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
