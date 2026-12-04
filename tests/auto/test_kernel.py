"""The VM's kernel against the rig's (Tony, 3 Dec 16:15): auto-health reports
a mismatch, the watcher sends one ntfy alert naming both versions and the
rebuild line, and the worker holds requests whose steps depend on the kernel
until the versions match. A step depends on it unless its header says
`# kernel: no`."""

import json
import os
import unittest
from pathlib import Path

from helpers import AutoCase, git
from autolib import health, watch, worker
from test_worker import FakeVm, WorkerBase

AUTO = Path(__file__).resolve().parents[2] / "scripts" / "auto"
RIG = os.uname().release


class Health(AutoCase):
    def test_matching_kernels_are_ok(self):
        self.assertIsNone(health.kernel_mismatch(health.load_cfg()))
        c = health.kernel_check(health.load_cfg())
        self.assertEqual(c["name"], "vm-kernel")
        self.assertTrue(c["ok"])

    def test_a_mismatch_names_both_versions(self):
        (self.tmp / "vm-kernel").write_text("7.0.0-43-generic\n")
        self.assertEqual(health.kernel_mismatch(health.load_cfg()), (RIG, "7.0.0-43-generic"))
        c = health.kernel_check(health.load_cfg())
        self.assertFalse(c["ok"])
        self.assertIn(RIG, c["detail"])
        self.assertIn("7.0.0-43-generic", c["detail"])

    def test_an_unrecorded_vm_kernel_is_a_mismatch(self):
        (self.tmp / "vm-kernel").unlink()
        self.assertEqual(health.kernel_mismatch(health.load_cfg()), (RIG, "unknown"))

    def test_auto_health_runs_the_check(self):
        names = [c["name"] for c in health.run_checks(health.load_cfg())]
        self.assertIn("vm-kernel", names)


class Alert(AutoCase):
    def test_one_alert_names_both_versions_and_the_rebuild_line(self):
        (self.tmp / "vm-kernel").write_text("7.0.0-43-generic\n")
        self.write_cfg(ci_api="")
        sent = []
        for _ in range(3):
            watch.run_check(watch.load_cfg(), health=lambda cfg: [],
                            alert=lambda key, line, **kw: sent.append((key, line)))
        k = [s for s in sent if s[0].startswith("kernel")]
        self.assertEqual(len(k), 1, sent)
        line = k[0][1]
        for part in (RIG, "7.0.0-43-generic", "sudo bash", "rig-setup.sh --rebuild-vm"):
            self.assertIn(part, line)

    def test_no_alert_when_they_match(self):
        self.write_cfg(ci_api="")
        sent = []
        watch.run_check(watch.load_cfg(), health=lambda cfg: [],
                        alert=lambda key, line, **kw: sent.append((key, line)))
        self.assertEqual([s for s in sent if s[0].startswith("kernel")], [])


class Hold(WorkerBase):
    def suite_with(self, name, header):
        src = self.tmp / "dermsrc"
        git(src, "checkout", "-q", "integration/acct-p2")
        (src / "tests" / "vm" / "steps" / (name + ".sh")).write_text(header)
        git(src, "add", "-A")
        git(src, "commit", "-qm", "step " + name)
        git(src, "push", "-q", "origin", "integration/acct-p2")
        return git(src, "rev-parse", "HEAD").strip()

    def queue(self, rid, suite, steps):
        r = {"id": rid, "commit": self.c2, "branch": "integration/acct-p2", "suiteRef": suite,
             "suiteBranch": "integration/acct-p2", "steps": list(steps), "harnesses": []}
        (self.results / "queue" / (rid + ".json")).write_text(json.dumps(r))
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "req")
        git(self.results, "push", "-q")

    def test_a_kernel_step_is_held_while_the_kernels_differ(self):
        (self.tmp / "vm-kernel").write_text("7.0.0-43-generic\n")
        self.req("r-20261204-0401")
        vm = FakeVm()
        self.assertIsNone(worker.run_once(worker.load_cfg(), vm))
        self.assertEqual(vm.calls, [])
        self.assertIsNotNone(self.remote_file("queue/r-20261204-0401.json"))

    def test_the_held_request_runs_once_they_match(self):
        (self.tmp / "vm-kernel").write_text("7.0.0-43-generic\n")
        self.req("r-20261204-0402")
        worker.run_once(worker.load_cfg(), FakeVm())
        (self.tmp / "vm-kernel").write_text(RIG + "\n")
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertIn(("run", ("r02",)), vm.calls)

    def test_a_step_marked_kernel_no_still_runs(self):
        suite = self.suite_with("r09", "# tag: auto\n# kernel: no\n")
        (self.tmp / "vm-kernel").write_text("7.0.0-43-generic\n")
        self.queue("r-20261204-0403", suite, ["r09"])
        vm = FakeVm()
        worker.run_once(worker.load_cfg(), vm)
        self.assertIn(("run", ("r09",)), vm.calls)


class Setup(unittest.TestCase):
    def test_setup_records_the_vms_kernel_after_checking_it(self):
        text = (AUTO / "rig-setup.sh").read_text()
        check = text.index('test "$(uname -r)" = "')
        record = text.index('"$ETC/vm-kernel"')
        self.assertLess(check, record)
        self.assertIn('"$ETC/vm-kernel"', text)

    def test_the_config_names_the_file(self):
        text = (AUTO / "rig-setup.sh").read_text()
        self.assertIn('"vm_kernel_file": "/etc/derm-auto/vm-kernel"', text)


if __name__ == "__main__":
    unittest.main()
