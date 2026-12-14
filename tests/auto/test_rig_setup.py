"""rig-setup.sh and rig-undo.sh (plan 4.1 T2): in the cloud, with a prefix
and no system commands, the install lays out root-owned copies, the config
and derm's ntfy topic with the modes it says, and the undo leaves nothing of
derm's behind. The system half (apt, users, Incus, UFW, units, the VM) runs
only on the rig, on Tony's yes (S0-5)."""

import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import REPO, URL_KEYS

SETUP = REPO / "scripts" / "auto" / "rig-setup.sh"
UNDO = REPO / "scripts" / "auto" / "rig-undo.sh"


def sh(*args):
    return subprocess.run(["bash", *map(str, args)], capture_output=True, text=True, timeout=120)


class Setup(unittest.TestCase):
    def test_a_dry_run_names_every_stage_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            p = sh(SETUP, "--dry-run", "--no-system", "--prefix=" + d)
            self.assertEqual(p.returncode, 0, p.stderr)
            for n in range(1, 12):
                self.assertIn("== %d. " % n, p.stdout)
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_the_install_and_its_undo_with_a_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            p = sh(SETUP, "--no-system", "--prefix=" + d)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            lib = root / "usr/local/lib/derm-auto"
            self.assertEqual(sorted(x.name for x in (lib / "bin").iterdir()),
                             sorted(x.name for x in (REPO / "scripts/auto/bin").iterdir()))
            for f in (lib / "bin").iterdir():
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o755, f)
            for f in (lib / "lib/autolib").iterdir():
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o644, f)
            # S-10: the agents' list, as shipped: no line in force.
            hosts = lib / "net/agent-hosts"
            self.assertEqual(stat.S_IMODE(hosts.stat().st_mode), 0o644)
            self.assertEqual(hosts.read_text(), (REPO / "scripts/auto/net/agent-hosts").read_text())
            sums = (root / "etc/derm-auto/install.sha256").read_text()
            self.assertIn("./bin/auto-watch", sums)
            cfg = json.loads((root / "etc/derm-auto/config.json").read_text())
            self.assertEqual(cfg["results_remote"], "git@github.com:aetiusgular/derm-vm-results.git")
            topic = root / "etc/derm-auto/secrets/ntfy-topic"
            self.assertEqual(stat.S_IMODE(topic.stat().st_mode), 0o640)
            self.assertGreaterEqual(len(topic.read_text().strip()), 40)
            self.assertNotIn(topic.read_text().strip(), p.stdout)
            self.assertEqual(stat.S_IMODE((root / "var/lib/derm-auto-pause").stat().st_mode), 0o2770)
            for u in (REPO / "scripts/auto/units").iterdir():
                self.assertTrue((root / "etc/systemd/system" / u.name).exists(), u.name)
            self.assertTrue((root / "etc/systemd/system.conf.d/20-derm-watchdog.conf").exists())
            self.assertTrue((root / "etc/sysctl.d/90-derm-recover.conf").exists())
            # A second run keeps the topic.
            before = topic.read_text()
            self.assertEqual(sh(SETUP, "--no-system", "--prefix=" + d).returncode, 0)
            self.assertEqual(topic.read_text(), before)

            u = sh(UNDO, "--no-system", "--prefix=" + d)
            self.assertEqual(u.returncode, 0, u.stdout + u.stderr)
            left = [str(p.relative_to(root)) for p in root.rglob("*") if "derm" in p.name]
            self.assertEqual(left, [])

    def test_the_launchers_run_from_the_installed_copy(self):
        with tempfile.TemporaryDirectory() as d:
            sh(SETUP, "--no-system", "--prefix=" + d)
            # A stand-in config of the test's own (review round 19, TG-2): a
            # missing one gives DEFAULTS, which name real hosts, and under
            # DERM_AUTO_TEST=1 load_cfg refuses them (common.RealHostError).
            cfg = Path(d) / "test-config.json"
            cfg.write_text(json.dumps({"results_remote": str(Path(d) / "results.git"),
                                       **{k: "http://127.0.0.1:9/" for k in URL_KEYS}}))
            env = dict(os.environ, DERM_AUTO_CONFIG=str(cfg))
            p = subprocess.run([str(Path(d) / "usr/local/lib/derm-auto/bin/auto-limits"), "detect", "codex",
                                str(REPO / "tests/auto/standins/limits/codex-nodate.txt")],
                               capture_output=True, text=True, env=env)
            self.assertEqual(json.loads(p.stdout)["kind"], "codex", p.stderr)


def can_netns():
    return (
        os.geteuid() == 0
        and Path("/usr/sbin/nft").exists()
        and subprocess.run(["unshare", "-n", "/usr/sbin/nft", "list", "ruleset"], capture_output=True).returncode == 0
    )


@unittest.skipUnless(can_netns(), "needs root, nft and network namespaces (cloud or CI)")
class HostRules(unittest.TestCase):
    def test_derms_nftables_table_loads_and_goes(self):
        # In a network namespace of its own, with its own empty ruleset, as
        # test_egress.Real: never the ruleset of the host it runs on, where
        # on the rig `inet derm_auto` is the VM bridge's live table (HR-1).
        f = REPO / "scripts/auto/net/derm_auto.nft"
        script = ('/usr/sbin/nft -f "$1" && /usr/sbin/nft list table inet derm_auto'
                  ' && /usr/sbin/nft delete table inet derm_auto && echo "left: $(/usr/sbin/nft list ruleset | wc -l)"')
        p = subprocess.run(["unshare", "-n", "/bin/sh", "-c", script, "sh", str(f)], capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('iifname "dermvm" counter', p.stdout)
        self.assertTrue(p.stdout.rstrip().endswith("left: 0"), p.stdout)


@unittest.skipUnless(can_netns(), "needs root, nft and network namespaces (cloud or CI)")
class HostRulesStayInTheirNamespace(unittest.TestCase):
    """Review round 22, HR-1: on the rig, `inet derm_auto` is the live table
    of the VM's bridge, so HostRules must never load or delete it in the
    ruleset of the host it runs on. A network namespace of this test's own
    stands in for the rig: it holds a live `inet derm_auto` with a chain of
    its own, HostRules runs inside it, and that chain must still be there.
    Firewall rules are per network namespace (network_namespaces(7))."""

    def test_hostrules_leaves_the_rulesets_own_derm_auto_alone(self):
        script = (
            "set -e\n"
            "nft add table inet derm_auto\n"
            "nft add chain inet derm_auto host_live\n"
            "before=$(nft list ruleset | sha256sum)\n"
            'cd "$1" && "$2" -m unittest test_rig_setup.HostRules.test_derms_nftables_table_loads_and_goes 2>&1\n'
            'after=$(nft list ruleset | sha256sum)\n'
            '[ "$before" = "$after" ] || { echo "the ruleset changed"; exit 3; }\n'
            "nft list chain inet derm_auto host_live >/dev/null\n"
            "echo kept\n"
        )
        p = subprocess.run(["unshare", "-n", "/bin/sh", "-c", script, "sh", str(REPO / "tests/auto"), sys.executable],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("\nOK\n", p.stdout)
        self.assertNotIn("skipped", p.stdout)
        self.assertTrue(p.stdout.rstrip().endswith("kept"), p.stdout)


class Units(unittest.TestCase):
    def test_every_unit_names_installed_paths_only_and_the_timers_have_services(self):
        units = REPO / "scripts/auto/units"
        for u in units.iterdir():
            text = u.read_text()
            for line in text.splitlines():
                if line.startswith("ExecStart="):
                    prog = line.split("=", 1)[1].split()[0]
                    self.assertTrue(prog.startswith("/usr/local/lib/derm-auto/") or prog == "/usr/sbin/modprobe",
                                    (u.name, prog))
            if u.suffix == ".timer":
                self.assertTrue((units / (u.stem + ".service")).exists(), u.name)
        for name in ("derm-auto-watch.service", "derm-auto-worker.service"):
            t = (units / name).read_text()
            self.assertIn("User=derm-auto", t)
            # The VM is reached through the root helper's socket, so the
            # units keep no-new-privileges (the helper review's finding 2).
            self.assertIn("NoNewPrivileges=yes", t)
            self.assertNotIn("incus-admin", t)
            self.assertIn("ConditionPathExists=!/var/lib/derm-auto-root/bootloop", t)



class HostPause(unittest.TestCase):
    """S0-5 (3 Dec 18:48): `--only host` reinstalls /usr/local/lib/derm-auto
    (step 4 removes and copies it) and the units (step 10); with the timers on,
    that would pull the files from under a running worker or helper. The host
    part stops both timers and waits for a run to end first, as the VM part
    does, and starts them again after."""

    def test_the_host_part_pauses_the_worker_around_the_copies(self):
        text = (Path(__file__).resolve().parents[2] / "scripts" / "auto" / "rig-setup.sh").read_text()
        body = text[text.index("host() {"):text.index("\n}\n", text.index("host() {"))]
        pause = body.index("pause_worker")
        self.assertLess(body.index("trap resume_worker EXIT"), pause)
        self.assertLess(pause, body.index('say "4. root-owned copies, hashed"'))
        self.assertGreater(body.rindex("resume_worker"), body.index('say "10. units"'))



class WorkersFolder(unittest.TestCase):
    """Review R2-1: root acts on nothing inside /var/lib/derm-auto, where that
    user could have put a link."""

    LINES = [x.strip() for x in SETUP.read_text().replace("\\\n", " ").splitlines()]
    LINES = [x for x in LINES if "$VAR/" in x and not x.startswith("#")]

    def test_every_step_there_is_the_users(self):
        for x in self.LINES:
            self.assertRegex(x, r"(^|! )as_auto ", x)

    @unittest.skipUnless(os.geteuid() == 0, "needs root")
    def test_a_planted_link_changes_nothing(self):
        """The script's own lines, as root, on stand-ins; `nobody` is derm-auto."""
        text = SETUP.read_text()
        helper = re.search(r"(?ms)^as_auto\(\) \{.*?^\}$", text)
        steps = [x for x in self.LINES if re.search(r"mkdir|install |chown", x)]
        steps += [x for x in self.LINES if "known_hosts" in x and x not in steps]
        self.assertGreaterEqual(len(steps), 3)
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            var, real = Path(d, "var"), Path(d, "real")
            for p in (var, real):
                p.mkdir(mode=0o755)
            (real / "known_hosts").write_text("root's\n")
            (var / "tasks").symlink_to(real)
            (var / ".ssh").symlink_to(real)
            os.chown(var, pwd.getpwnam("nobody").pw_uid, -1)
            Path(d, "known_hosts.new").write_text("new\n")
            script = 'run() { "$@"; }\nSYSTEM=1\n' + (helper[0] if helper else "") + "\n" + "\n".join(steps)
            script = re.sub(r"derm-auto:derm-auto", "nobody", script).replace("-g derm-auto", "").replace("derm-auto", "nobody")
            subprocess.run(["bash", "-c", script], env=dict(os.environ, VAR=str(var), ETC=d), capture_output=True, cwd="/")
            s = real.stat()
            self.assertEqual((s.st_uid, s.st_mode & 0o7777), (0, 0o755), "root gave away what the link points at")
            s = (real / "known_hosts").stat()
            self.assertEqual((s.st_uid, (real / "known_hosts").read_text()), (0, "root's\n"))


if __name__ == "__main__":
    unittest.main()


class Sync(unittest.TestCase):
    """S0-5, 4 Dec 00:02: a forced panic seconds after `--only host` left
    every file that run wrote at 0 bytes (45 files: the units, so every
    derm-auto unit read as masked; the watchdog drop-in; the sysctl file,
    so kernel.panic read 0; the scripts). ext4 had not yet written them
    out. Setup and undo now sync before they say done."""

    def test_setup_and_undo_sync_before_done(self):
        for name in ("rig-setup.sh", "rig-undo.sh"):
            text = (REPO / "scripts" / "auto" / name).read_text()
            done = text.rindex('say "done.')
            self.assertIn("run /usr/bin/sync", text[:done], name)
            self.assertLess(text.rindex("run /usr/bin/sync"), done, name)
            # Nothing that writes comes after the sync.
            tail = text[text.rindex("run /usr/bin/sync"):done]
            self.assertNotRegex(tail, r"\binstall\b|>\s*\"?\$|\bcp\b|\bmv\b", name)


class CrashLoop(unittest.TestCase):
    """S0-5, 4 Dec 00:26: after an install left recover.py empty, the worker
    and the watcher failed at import and systemd restarted them (Restart=
    on-failure): ActiveState `activating`, SubState `auto-restart`, no
    process. `--only host` waited for them forever. A unit waiting to be
    restarted is running nothing: it is not busy, and the pause stops it."""

    def busy(self, active, sub):
        text = (REPO / "scripts" / "auto" / "rig-setup.sh").read_text()
        fn = text[text.index("unit_busy() {"):text.index("\n}\n", text.index("unit_busy() {")) + 3]
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "systemctl"
            stub.write_text('#!/bin/sh\ncase "$*" in *SubState*) echo %s ;; *) echo %s ;; esac\n' % (sub, active))
            stub.chmod(0o755)
            fn = fn.replace("/usr/bin/systemctl", str(stub))
            return subprocess.run(["bash", "-c", fn + '\nunit_busy x.service'], check=False).returncode == 0

    def test_a_unit_waiting_to_restart_is_not_busy(self):
        self.assertFalse(self.busy("activating", "auto-restart"))

    def test_a_running_unit_is_busy(self):
        self.assertTrue(self.busy("activating", "start"))
        self.assertTrue(self.busy("active", "running"))

    def test_the_pause_waits_for_a_running_agent_too(self):
        # S-10, test 16: an agent's files are copied from under it as well.
        text = (REPO / "scripts" / "auto" / "rig-setup.sh").read_text()
        body = text[text.index("pause_worker() {"):text.index("\n}\n", text.index("pause_worker() {"))]
        self.assertEqual(body.count("agents_busy"), 2)
        fn = text[text.index("agents_busy() {"):text.index("\n}\n", text.index("agents_busy() {")) + 3]
        for listed, busy in (("", False), ("derm-auto-agent@pi.one.service loaded active running x\n", True)):
            with tempfile.TemporaryDirectory() as d:
                stub = Path(d) / "systemctl"
                stub.write_text("#!/bin/sh\nprintf '%s'\n" % listed)
                stub.chmod(0o755)
                code = fn.replace("/usr/bin/systemctl", str(stub)) + "\nagents_busy"
                self.assertEqual(subprocess.run(["bash", "-c", code]).returncode == 0, busy, listed)

    def test_setup_starts_the_agents_proxy_socket_and_undo_stops_it(self):
        setup = (REPO / "scripts" / "auto" / "rig-setup.sh").read_text()
        undo = (REPO / "scripts" / "auto" / "rig-undo.sh").read_text()
        self.assertIn("systemctl enable --now derm-auto-agent-proxy.socket", setup)
        self.assertIn("derm-auto-agent-proxy.socket; do", undo)
        self.assertIn("'derm-auto-agent@*.service' derm-auto-agent-proxy.service", undo)

    def test_undo_stops_what_runs_and_takes_an_unknown_unit_as_nothing_to_stop(self):
        # Review B-L2: the units every version has stop on a line of their own;
        # a newer unit this rig does not know is nothing to stop, never a fault.
        text = UNDO.read_text()
        stop = [x for x in text.replace("\\\n", " ").splitlines() if x.startswith("sys /usr/bin/systemctl stop")]
        self.assertEqual(len(stop), 1, stop)
        self.assertEqual(stop[0].split()[3:], ["'derm-auto-vm@*.service'", "derm-auto-worker.service",
                                               "derm-auto-watch.service"])
        self.assertIn("stop_known derm-auto-mac.service 'derm-auto-agent@*.service' derm-auto-agent-proxy.service", text)
        fn = text[text.index("stop_known() {"):text.index("\n}\n", text.index("stop_known() {")) + 3]
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "systemctl"
            stub.write_text('#!/bin/sh\n[ "$1" = cat ] && [ "$2" = derm-auto-mac.service ]\n')
            stub.chmod(0o755)
            code = 'SYSTEM=1\nsys() { echo "STOP $*"; }\n' + fn.replace("/usr/bin/systemctl cat", str(stub) + " cat")
            code += "\nstop_known derm-auto-mac.service derm-auto-agent-proxy.service\necho rc=$?"
            p = subprocess.run(["bash", "-c", code], capture_output=True, text=True)
        self.assertIn("STOP /usr/bin/systemctl stop derm-auto-mac.service", p.stdout)
        self.assertNotIn("STOP /usr/bin/systemctl stop derm-auto-agent-proxy.service", p.stdout)
        self.assertIn("nothing to stop) derm-auto-agent-proxy.service", p.stdout)
        self.assertIn("rc=0", p.stdout)

    def test_the_pause_stops_the_services_waiting_to_restart(self):
        text = (REPO / "scripts" / "auto" / "rig-setup.sh").read_text()
        body = text[text.index("pause_worker() {"):text.index("\n}\n", text.index("pause_worker() {"))]
        self.assertIn("auto-restart", body)
        self.assertRegex(body, r"systemctl stop \"\$s\"")
