"""auto-vm, the root helper (vmhelper.py; Tony's call of 3 Dec 13:39, option
(c) of auto_setup.md Look out for 2): derm-auto leaves incus-admin, and its
only way to the VM is this helper through sudo, with fixed verbs."""

import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import AutoCase, REPO
from autolib import health, vmhelper, worker

AUTO = REPO / "scripts" / "auto"
SUDOERS_IN = AUTO / "conf" / "sudoers-derm-auto-vm.in"

STUB = r'''#!/usr/bin/python3
import json, sys, os, io, tarfile
log = %(log)r
args = sys.argv[1:]
data = b""
if "-x" in args:
    data = sys.stdin.buffer.read()
with open(log, "a") as f:
    f.write(json.dumps({"args": args, "stdin": len(data), "env": sorted(os.environ)}) + "\n")
if args[:1] == ["list"]:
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
        self.assertEqual(self.calls()[0]["env"], ["HOME", "LANG", "PATH"])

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

    def test_status_prints_the_vms_state(self):
        self.helper().do("status", {})
        self.assertEqual(self.out.getvalue(), b"Stopped\n")

    def test_the_root_config_is_never_taken_from_the_environment(self):
        seen = []
        real = vmhelper.load_root_cfg

        def spy(path=vmhelper.ROOT_CONFIG):
            seen.append(path)
            raise vmhelper.Refused("stop here")
        with mock.patch.object(vmhelper, "load_root_cfg", spy), \
                mock.patch.dict(os.environ, {"DERM_AUTO_CONFIG": str(self.d / "evil.json")}), \
                mock.patch.object(vmhelper.os, "geteuid", return_value=0):
            self.assertEqual(vmhelper.main(["status"]), 2)
        self.assertEqual(seen, [vmhelper.ROOT_CONFIG])
        self.assertIs(real, vmhelper.load_root_cfg)


class Sudoers(unittest.TestCase):
    def rendered(self, user="derm-auto", helper="/usr/local/lib/derm-auto/bin/auto-vm"):
        return SUDOERS_IN.read_text().replace("@USER@", user).replace("@HELPER@", helper)

    def test_the_rule_names_each_verb_and_nothing_wider(self):
        text = self.rendered()
        rule = [x for x in text.splitlines() if x and not x.startswith("#")]
        self.assertEqual(len(rule), 1)
        self.assertNotIn("SETENV", rule[0])
        self.assertNotIn("ALL :", rule[0])
        self.assertIn("ALL=(root) NOPASSWD:", rule[0])
        cmds = [c.strip() for c in rule[0].split("NOPASSWD:", 1)[1].split(",")]
        self.assertEqual(sorted(cmds), sorted("/usr/local/lib/derm-auto/bin/auto-vm " + v for v in (
            "status", "restore clean", "restore clean-prev", "start", "stop", "run-suite *",
            "probe claude-code", "probe codex")))

    @unittest.skipUnless(shutil.which("visudo"), "no visudo here")
    def test_visudo_accepts_it(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write(self.rendered())
        try:
            p = subprocess.run(["visudo", "-c", "-f", f.name], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        finally:
            os.unlink(f.name)


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("sudo") and shutil.which("useradd"), "root and sudo only")
class SudoEndToEnd(unittest.TestCase):
    """As root in a throwaway workspace (the cloud, CI's root-linux): a real
    sudo lets a test user run the verbs and refuses everything else. Classic
    sudo here; the rig runs sudo-rs 0.2.13, whose run is rig-setup's own check
    and S0-5."""

    USER = "dermvmtest"

    def setUp(self):
        subprocess.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", self.USER],
                       check=True, capture_output=True)
        self.dir = Path(tempfile.mkdtemp(prefix="dermvm-"))
        os.chmod(self.dir, 0o755)
        self.helper = self.dir / "auto-vm"
        self.helper.write_text("#!/bin/sh\n[ \"$1\" = run-suite ] && [ \"$2\" = bin ] && exec cat\n"
                               "echo \"verb:$*\" \"path:$PATH\" \"py:${PYTHONPATH:-}\"\n")
        os.chmod(self.helper, 0o755)
        self.sudoers = Path("/etc/sudoers.d/dermvmtest")
        text = SUDOERS_IN.read_text().replace("@USER@", self.USER).replace("@HELPER@", str(self.helper))
        self.sudoers.write_text(text)
        os.chmod(self.sudoers, 0o440)

    def tearDown(self):
        self.sudoers.unlink()
        subprocess.run(["userdel", self.USER], capture_output=True)
        shutil.rmtree(self.dir)

    def as_user(self, *args, env=None):
        e = {"PATH": "/tmp/evil:/usr/bin:/bin", "PYTHONPATH": "/tmp/evil"}
        return subprocess.run(["runuser", "-u", self.USER, "--", "env", *("%s=%s" % kv for kv in e.items()),
                               "sudo", "-n", str(self.helper), *args], capture_output=True, text=True)

    def test_each_verb_runs_and_nothing_else_does(self):
        for a in (["status"], ["restore", "clean"], ["start"], ["stop"], ["run-suite", "r01", "r02"],
                  ["probe", "codex"]):
            p = self.as_user(*a)
            self.assertEqual(p.returncode, 0, (a, p.stderr))
            self.assertIn("verb:" + " ".join(a), p.stdout)
            self.assertNotIn("/tmp/evil", p.stdout)
        for a in (["restore", "other"], ["probe", "pi"], ["shell"], ["status", "x"], []):
            p = self.as_user(*a)
            self.assertNotEqual(p.returncode, 0, a)
        p = subprocess.run(["runuser", "-u", self.USER, "--", "sudo", "-n", "/bin/id"], capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)

    def test_binary_streams_pass_through_sudo_unchanged_with_no_terminal(self):
        data = os.urandom(1 << 20) + b"\r\n\x00\x03\x04\x1a"
        p = subprocess.run(["runuser", "-u", self.USER, "--", "sudo", "-n", str(self.helper), "run-suite", "bin"],
                           input=data, capture_output=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, data)


class Install(unittest.TestCase):
    def test_derm_auto_is_not_in_incus_admin_and_its_units_can_reach_sudo(self):
        setup = (AUTO / "rig-setup.sh").read_text()
        self.assertNotIn("--groups incus-admin", setup)
        self.assertIn("sudoers-derm-auto-vm.in", setup)
        for u in ("derm-auto-worker.service", "derm-auto-watch.service"):
            text = (AUTO / "units" / u).read_text()
            self.assertNotIn("SupplementaryGroups=incus-admin", text, u)
            self.assertNotIn("NoNewPrivileges=yes", text, u)
        self.assertIn("/etc/sudoers.d/derm-auto-vm", (AUTO / "rig-undo.sh").read_text())

    def test_the_install_lays_down_the_helper_and_its_sudoers_file_with_their_modes(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(["bash", str(AUTO / "rig-setup.sh"), "--no-system", "--prefix=" + d],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            helper = Path(d) / "usr/local/lib/derm-auto/bin/auto-vm"
            self.assertEqual(stat.S_IMODE(helper.stat().st_mode), 0o755)
            s = Path(d) / "etc/sudoers.d/derm-auto-vm"
            self.assertEqual(stat.S_IMODE(s.stat().st_mode), 0o440)
            self.assertIn("derm-auto ALL=(root) NOPASSWD: /usr/local/lib/derm-auto/bin/auto-vm status", s.read_text())


class WorkerThroughTheHelper(AutoCase):
    def setUp(self):
        super().setUp()
        self.log = self.tmp / "calls"
        fake = self.tmp / "fake-auto-vm"
        fake.write_text(r'''#!/usr/bin/python3
import io, json, sys, tarfile
args = sys.argv[1:]
data = sys.stdin.buffer.read() if args[:1] == ["run-suite"] else b""
names = []
if data:
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        names = sorted(m.name for m in t.getmembers())
with open(%r, "a") as f:
    f.write(json.dumps({"args": args, "names": names}) + "\n")
if args[:1] == ["run-suite"]:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        d = json.dumps({"steps": {"r02": {"rc": 0, "turns": 1}}}).encode()
        ti = tarfile.TarInfo("./result.json"); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
        ln = tarfile.TarInfo("./evil"); ln.type = tarfile.SYMTYPE; ln.linkname = "/etc/passwd"; t.addfile(ln)
    sys.stdout.buffer.write(b.getvalue())
elif args[:1] == ["status"]:
    print("Running")
elif args[:1] == ["probe"]:
    print("derm-probe-ok")
''' % str(self.log))
        fake.chmod(0o755)
        self.write_cfg(vm_cmd=[str(fake)])

    def calls(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()]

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
        self.assertEqual(args[:2], [["restore", "clean"], ["start"]])
        self.assertEqual(args[2][:2], ["run-suite", "r02"])
        self.assertEqual(args[3], ["stop"])
        names = self.calls()[2]["names"]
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
        self.assertTrue(worker.probe(worker.load_cfg(), "codex", vm=worker.HelperVm(worker.load_cfg())))
        self.assertIn(["probe", "codex"], [c["args"] for c in self.calls()])


if __name__ == "__main__":
    unittest.main()
