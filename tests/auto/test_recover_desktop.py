"""3.9's guards and reports, read against the rig on 3 Dec at 23:00 (Tony's
question, 22:59: does an idle desktop session block every layer-4 reboot?).

What the rig showed (`loginctl list-sessions` and `show-session`, read only):
- no desktop login and no auto-login (`/etc/gdm3/custom.conf` has none); the
  gnome-shell in nvidia-smi is GDM's greeter (class greeter, IdleHint yes),
  which the guard already skips;
- session c19, `State=closing`, no terminal, Service tailscaled: Orca's remote
  daemon left running after its SSH login ended at 16:34. A login with no
  terminal held a reboot whatever its state, so this one held every layer-4
  reboot. A closing session is a login that has ended (logind's State);
  what it left running is not a person at the rig;
- GNOME's idle-delay is 600 s with the lock on and lock-delay 0: a desktop
  left alone is idle after 10 minutes and locked at once. A locked screen
  is nobody using it, even when an app holds the idle hint off.
Two report gaps, found reading the code for the Wi-Fi drill:
- a held reboot's alert, sent while the network is down, failed and was
  never tried again (the held key was kept);
- auto-recover's own reboot is recorded as planned, and its alert before the
  reboot cannot leave while the network is down, so the watcher never said
  the rig rebooted itself (3.9: "every recovery is reported").
"""

import contextlib
import io
import json
from unittest import mock
import os
from datetime import timedelta

from helpers import AutoCase, REPO  # noqa: F401
from autolib import recover, watch
from standins.http import FireServer

T0 = recover.parse_iso("2026-12-04T07:00:00Z")


class Sessions(AutoCase):
    def test_a_closing_session_with_no_terminal_holds_no_reboot(self):
        s = [{"class": "user", "type": "tty", "no_tty": True, "state": "closing"}]
        self.assertFalse(recover.active_login(s, T0))

    def test_an_active_session_with_no_terminal_still_holds(self):
        s = [{"class": "user", "type": "tty", "no_tty": True, "state": "active"}]
        self.assertTrue(recover.active_login(s, T0))

    def test_a_locked_desktop_holds_no_reboot_even_when_not_idle(self):
        s = [{"class": "user", "type": "wayland", "idle_hint": False, "locked": True, "state": "active"}]
        self.assertFalse(recover.active_login(s, T0))

    def test_an_unlocked_desktop_in_use_holds(self):
        s = [{"class": "user", "type": "wayland", "idle_hint": False, "locked": False, "state": "active"}]
        self.assertTrue(recover.active_login(s, T0))

    def test_the_rigs_sessions_as_read_hold_no_reboot(self):
        # loginctl's answers on the rig at 23:00, through a stand-in.
        stand = self.tmp / "loginctl"
        rows = [{"session": "c1", "uid": 60578, "user": "gdm-greeter", "seat": "seat0", "tty": "tty1"},
                {"session": "c19", "uid": 1000, "user": "opone", "seat": None, "tty": None},
                {"session": "3", "uid": 1000, "user": "opone", "seat": None, "tty": None}]
        props = {"c1": "Class=greeter\nType=wayland\nTTY=tty1\nIdleHint=yes\nLockedHint=no\nState=active\n",
                 "c19": "Class=user\nType=tty\nTTY=\nIdleHint=no\nLockedHint=no\nState=closing\n",
                 "3": "Class=manager\nType=unspecified\nTTY=\nIdleHint=no\nLockedHint=no\nState=active\n"}
        (self.tmp / "rows.json").write_text(json.dumps(rows))
        for k, v in props.items():
            (self.tmp / ("p-" + k)).write_text(v)
        # As systemd 259's loginctl on the rig (4 Dec 03:15): list-sessions
        # prints JSON only for --json=short; `-o json` is journal formatting
        # for user-status and session-status, and the table comes out.
        stand.write_text("#!/bin/sh\nif [ \"$1\" = list-sessions ]; then\n"
                         "  case \" $* \" in\n"
                         "    *\" --json=short \"*) cat %s/rows.json ;;\n"
                         "    *) echo '  1  1001 agent - 2473 manager - no -' ;;\n"
                         "  esac\n"
                         "else cat %s/p-$2; fi\n" % (self.tmp, self.tmp))
        stand.chmod(0o755)
        sessions = recover._sessions({"bins": {"loginctl": str(stand)}}, T0)
        self.assertEqual({s.get("state") for s in sessions}, {"active", "closing"})
        self.assertFalse(recover.active_login(sessions, T0))


class HeldAlert(AutoCase):
    def test_a_held_alert_that_could_not_be_sent_is_tried_again(self):
        rs = self.tmp / "rs"
        rs.mkdir()
        self.write_cfg(root_state=str(rs))
        cfg = recover.load_cfg()
        o = {"net_ok": False, "inet_ok": False, "gpu_ok": True, "disk_pct": 50, "paused": True,
             "active_login": False, "foreign_gpu_job": False, "upgrade_running": False, "bootloop": False}
        tries = []

        def down(key, line, **kw):
            tries.append(key)
            return False  # the network is down: ntfy unreachable
        for m in range(0, 50, 5):
            recover.check_with(cfg, o, T0 + timedelta(minutes=m), down)
        held = [k for k in tries if k == "reboot-held:paused"]
        self.assertGreaterEqual(len(held), 2, tries)

        sent = []

        def up(key, line, **kw):
            sent.append(key)
            return True
        recover.check_with(cfg, o, T0 + timedelta(minutes=50), up)
        recover.check_with(cfg, o, T0 + timedelta(minutes=55), up)
        self.assertEqual(sent.count("reboot-held:paused"), 1)


class Outbox(AutoCase):
    """A derm alert that could not leave (the network down, or not up yet at
    boot) waits in root's outbox and goes out at the next check that can
    send it. The rig, 3 Dec 23:49: the boot record ran before the network
    (Tony's own GPU watchdog logged "ntfy-fail" at the same second), so a
    boot-loop alert sent from it would be lost; and a held reboot's alert
    whose condition cleared before the network came back was never sent."""

    def root_cfg(self):
        rs = self.tmp / "rs"
        rs.mkdir(exist_ok=True)
        self.write_cfg(root_state=str(rs))
        return recover.load_cfg(), rs

    def test_a_held_alert_goes_out_once_the_network_is_back_even_if_the_hold_has_cleared(self):
        cfg, rs = self.root_cfg()
        down = dict(net_ok=False, inet_ok=False, gpu_ok=True, disk_pct=50, paused=True, active_login=False,
                    foreign_gpu_job=False, upgrade_running=False, bootloop=False)
        fail = lambda key, line, **kw: False  # noqa: E731
        for m in range(0, 40, 5):
            recover.check_with(cfg, down, T0 + timedelta(minutes=m), fail)
        up = dict(down, net_ok=True, inet_ok=True)
        sent = []
        for m in (40, 45):
            recover.check_with(cfg, up, T0 + timedelta(minutes=m),
                               lambda key, line, **kw: sent.append((key, line)) or True)
        self.assertEqual([k for k, _ in sent], ["reboot-held:paused"])
        self.assertIn("paused", sent[0][1])

    def test_a_boot_loop_alert_at_boot_goes_out_at_the_first_check(self):
        cfg, rs = self.root_cfg()
        tried = []
        for i in range(4):
            (rs / "boot-report.json").unlink(missing_ok=True)
            with_boot = recover.BootLog(rs)
            tripped = with_boot.record(T0 + timedelta(minutes=5 * i), False, "kernel panic")
        self.assertTrue(tripped)
        recover.boot_alert(cfg, lambda key, line, **kw: tried.append(key) or False, tripped)
        self.assertEqual(tried, ["bootloop"])
        sent = []
        ok = dict(net_ok=True, inet_ok=True, gpu_ok=True, disk_pct=50, paused=False, active_login=False,
                  foreign_gpu_job=False, upgrade_running=False, bootloop=True)
        for m in (30, 35):
            recover.check_with(cfg, ok, T0 + timedelta(minutes=m),
                               lambda key, line, priority="default", **kw: sent.append((key, priority)) or True)
        self.assertEqual(sent, [("bootloop", "high")])

    def test_an_entry_older_than_six_hours_is_dropped(self):
        cfg, rs = self.root_cfg()
        ok = dict(net_ok=True, inet_ok=True, gpu_ok=True, disk_pct=50, paused=False, active_login=False,
                  foreign_gpu_job=False, upgrade_running=False, bootloop=False)
        recover.boot_alert(cfg, lambda key, line, **kw: False, True, t=T0)
        sent = []
        recover.check_with(cfg, ok, T0 + timedelta(hours=6, minutes=1),
                           lambda key, line, **kw: sent.append(key) or True)
        self.assertEqual(sent, [])


class RecoveryReboot(AutoCase):
    def run_watch(self, report, result=True):
        rs = self.tmp / "rootstate"
        rs.mkdir(exist_ok=True)
        (rs / "boot-report.json").write_text(json.dumps(report))
        os.chmod(rs / "boot-report.json", 0o644)
        self.write_cfg(root_state=str(rs), ci_api="")
        sent = []
        with FireServer() as srv:
            self.secret("fire-token", srv.token)
            self.write_cfg(fire_url=srv.url + "/v1/claude_code/routines/{trigger}/fire")
            for r in (result if isinstance(result, list) else [result, result]):
                watch.run_check(watch.load_cfg(), health=lambda cfg: [], probe=lambda k: False,
                                alert=lambda key, line, _r=r, **kw: (sent.append((key, line, _r)), _r)[1])
        return [s for s in sent if s[0].startswith("boot-")]

    def test_auto_recovers_own_reboot_is_reported_once(self):
        boots = self.run_watch({"bootId": "b3", "at": "2026-12-04T07:31:00Z", "unplanned": False,
                                "cause": "auto-recover: network", "prevTail": []})
        self.assertEqual(len([b for b in boots if b[2]]), 1)
        self.assertIn("auto-recover: network", boots[0][1])

    def test_a_boot_report_that_could_not_be_sent_is_tried_again(self):
        boots = self.run_watch({"bootId": "b4", "at": "2026-12-04T07:31:00Z", "unplanned": True,
                                "cause": "kernel panic", "prevTail": []}, result=[False, True, True])
        self.assertEqual([b[2] for b in boots], [False, True])

    def test_a_clean_boot_is_still_not_reported(self):
        boots = self.run_watch({"bootId": "b5", "at": "2026-12-04T07:31:00Z", "unplanned": False,
                                "cause": "clean", "prevTail": []})
        self.assertEqual(boots, [])


class Reachability(AutoCase):
    """The network-cut drill (4 Dec 01:35 to 02:15): every outbound packet
    dropped for 40 minutes, DHCP failing in NetworkManager's log, SSH out;
    auto-recover ran every 5 minutes and acted on nothing. NetworkManager
    still said `connected` and Tailscale still reported itself Online, and
    net_ok was read from those two alone. The internet answering is now part
    of net_ok: a link that is up but carries nothing is down."""

    def observe(self, inet):
        import os
        from unittest import mock
        bins = REPO / "tests" / "auto" / "standins" / "bin"
        nmcli = self.tmp / "nmcli"
        nmcli.write_text("#!/bin/sh\necho connected\n")
        nmcli.chmod(0o755)
        self.write_cfg(bins={"nvidia-smi": str(bins / "nvidia-smi"), "tailscale": str(bins / "tailscale"),
                             "nmcli": str(nmcli), "loginctl": self.absent, "journalctl": self.absent},
                       pause_dir=str(self.tmp / "p"), root_state=str(self.tmp / "rs"), proc=str(self.tmp / "noproc"))
        with mock.patch.object(recover, "internet_ok", lambda *a, **k: inet), \
                mock.patch.dict(os.environ, {"STANDIN_TAILSCALE_SELF_ONLINE": "true"}):
            return recover.observe(recover.load_cfg())

    def test_connected_and_online_but_no_internet_is_down(self):
        o = self.observe(False)
        self.assertFalse(o["net_ok"])
        self.assertFalse(o["inet_ok"])

    def test_connected_online_and_answering_is_up(self):
        o = self.observe(True)
        self.assertTrue(o["net_ok"])


class Upgrade(AutoCase):
    """Both network-cut drills (4 Dec 01:35 and 02:27): auto-recover did
    nothing at all, recover.json stayed `{}`. Its upgrade check was
    `pgrep -x 'apt|apt-get|dpkg|unattended-upgr|aptitude'`, and Ubuntu runs
    `unattended-upgrade-shutdown --wait-for-signal` all the time (comm
    `unattended-upgr`, pid 2291 on the rig), so every check read "an upgrade
    is running" and acted on nothing. Read on the rig at 03:11. Only the
    upgrader itself (/usr/bin/unattended-upgrade), apt, apt-get, dpkg or
    aptitude count now."""

    def proc(self, procs):
        root = self.tmp / "proc"
        for pid, comm, argv in procs:
            d = root / str(pid)
            d.mkdir(parents=True)
            (d / "comm").write_text(comm + "\n")
            (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
        return root

    def test_the_shutdown_helper_is_not_an_upgrade(self):
        p = self.proc([(2291, "unattended-upgr", ["/usr/bin/python3",
                                                   "/usr/share/unattended-upgrades/unattended-upgrade-shutdown",
                                                   "--wait-for-signal"]),
                       (1, "systemd", ["/sbin/init"])])
        self.assertFalse(recover.upgrade_running(p))

    def test_the_upgrader_and_apt_are(self):
        self.assertTrue(recover.upgrade_running(self.proc(
            [(10, "unattended-upgr", ["/usr/bin/python3", "/usr/bin/unattended-upgrade"])])))
        self.assertTrue(recover.upgrade_running(self.proc([(11, "apt-get", ["apt-get", "install", "x"])])))
        self.assertTrue(recover.upgrade_running(self.proc([(12, "dpkg", ["/usr/bin/dpkg", "--configure", "-a"])])))


class GpuQuery(AutoCase):
    """The third network-cut drill (4 Dec 07:41, host at acf8410): at 08:16
    auto-recover restarted NetworkManager and tailscaled, then held the reboot
    with "a GPU job of yours runs" while no compute job ran (nvidia-smi listed
    none at 08:24, no llama-swap). nvidia-smi itself opens /dev/nvidia-uvm
    (V, strace on the rig, 08:30: both the temperature query Tony's
    vram-watchdog runs every few seconds and the compute-apps query), so a
    check that read /proc while any nvidia-smi ran saw a GPU job. A job holds
    the device for its whole run; a query for under a second."""

    def _proc(self, rows, name="proc"):
        proc = self.tmp / name
        for pid, comm, dev in rows:
            fd = proc / str(pid) / "fd"
            fd.mkdir(parents=True)
            (proc / str(pid) / "comm").write_text(comm + "\n")
            os.symlink(dev, fd / "3")
        return proc

    def test_nvidia_smi_holding_cuda_is_not_a_job(self):
        proc = self._proc([(40, "nvidia-smi", "/dev/nvidia-uvm")])
        self.assertFalse(recover.foreign_gpu_job([], "", recover.gpu_users(proc)))

    def test_a_holder_seen_in_one_read_only_is_not_a_job(self):
        first = recover.gpu_users(self._proc([(41, "gddr6", "/dev/nvidia-uvm")], "p1"))
        second = recover.gpu_users(self._proc([(42, "bash", "/dev/null")], "p2"))
        self.assertEqual(recover.steady_gpu_users(first, second), [])
        self.assertEqual(recover.steady_gpu_users(["python3"], ["python3", "x"]), ["python3"])
        self.assertIsNone(recover.steady_gpu_users(None, ["python3"]))

    def test_the_held_alert_names_the_program(self):
        rs = self.tmp / "rs"
        rs.mkdir()
        self.write_cfg(root_state=str(rs))
        cfg = recover.load_cfg()
        o = {"net_ok": False, "inet_ok": False, "gpu_ok": True, "disk_pct": 50, "paused": False,
             "active_login": False, "foreign_gpu_job": True, "gpu_holders": ["python3"],
             "upgrade_running": False, "bootloop": False}
        lines = []

        def up(key, line, **kw):
            lines.append((key, line))
            return True
        for m in range(0, 40, 5):
            recover.check_with(cfg, o, T0 + timedelta(minutes=m), up)
        held = [ln for k, ln in lines if k == "reboot-held:foreign_gpu_job"]
        self.assertEqual(len(held), 1, lines)
        self.assertIn("python3", held[0])

    def test_a_later_outage_held_by_the_same_guard_alerts_again(self):
        # On the rig after the drill (08:30), recover.json kept
        # `held: alert:reboot-held:foreign_gpu_job` with the network back:
        # the next outage held by a GPU job would have said nothing.
        st = {}
        down = {"net_ok": False, "inet_ok": False, "gpu_ok": True, "disk_pct": 50, "paused": False,
                "active_login": False, "foreign_gpu_job": True, "gpu_holders": ["python3"],
                "upgrade_running": False, "bootloop": False}
        up = dict(down, net_ok=True, inet_ok=True)
        acts = []
        for m in range(0, 40, 5):
            acts += recover.decide(down, st, T0 + timedelta(minutes=m))
        recover.decide(up, st, T0 + timedelta(minutes=45))
        for m in range(60, 100, 5):
            acts += recover.decide(down, st, T0 + timedelta(minutes=m))
        self.assertEqual(acts.count("alert:reboot-held:foreign_gpu_job"), 2, acts)

    def test_lacts_daemon_is_not_a_job(self):
        # The fifth drill (cut 09:34:09, host at e993f27): the reboot held at
        # 10:11:11 named the holder, "held (lact)": LACT's GPU control daemon
        # (unit lactd, comm lact) held /dev/nvidia-uvm across both reads. A
        # system daemon running since boot, not a job of Tony's.
        proc = self._proc([(50, "lact", "/dev/nvidia-uvm")])
        self.assertFalse(recover.foreign_gpu_job([], "", recover.gpu_users(proc)))

    def test_more_daemons_can_be_named_in_the_config(self):
        proc = self._proc([(51, "my-gpu-daemon", "/dev/nvidia-uvm")])
        users = recover.gpu_users(proc)
        self.assertTrue(recover.foreign_gpu_job([], "", users))
        self.assertFalse(recover.foreign_gpu_job([], "", users, not_a_job=["my-gpu-daemon"]))


class Census(AutoCase):
    """research-notes/CJ_layer4_guards.md: NVIDIA documents
    `--query-compute-apps` (NVML's running compute processes) as the list of
    active compute jobs; holding /dev/nvidia-uvm is not running one (nvidia-smi
    itself, nvidia-persistenced, LACT all hold it). The /proc read is for the
    case it was added for (the re-review's RR-8): a GPU that no longer answers
    nvidia-smi. And the documented signal that a package upgrade runs is a
    holder of dpkg's frontend lock, which unattended-upgrades keeps for its
    whole run (Launchpad 1789637)."""

    def _cfg(self, rows):
        proc = self.tmp / "proc"
        for pid, comm, dev in rows:
            fd = proc / str(pid) / "fd"
            fd.mkdir(parents=True)
            (proc / str(pid) / "comm").write_text(comm + "\n")
            os.symlink(dev, fd / "3")
        bins = REPO / "tests" / "auto" / "standins" / "bin"
        self.write_cfg(bins={"nvidia-smi": str(bins / "nvidia-smi"), "tailscale": str(bins / "tailscale"),
                             "loginctl": self.absent, "nmcli": self.absent, "journalctl": self.absent},
                       proc=str(proc), pause_dir=str(self.tmp / "p"), root_state=str(self.tmp / "rs"))
        return recover.load_cfg()

    def test_an_answering_gpu_with_no_compute_apps_runs_no_job(self):
        cfg = self._cfg([(60, "some-gpu-daemon", "/dev/nvidia-uvm")])
        with mock.patch.dict(os.environ, {"STANDIN_NVSMI": "ok", "STANDIN_NVSMI_APPS": ""}):
            o = recover.observe(cfg)
        self.assertTrue(o["gpu_ok"])
        self.assertFalse(o["foreign_gpu_job"], o)

    def test_a_compute_app_is_a_job(self):
        cfg = self._cfg([])
        with mock.patch.dict(os.environ, {"STANDIN_NVSMI": "ok", "STANDIN_NVSMI_APPS": "4242, /usr/bin/python3"}):
            o = recover.observe(cfg)
        self.assertTrue(o["foreign_gpu_job"])
        self.assertEqual(o["gpu_holders"], ["python3"])

    def test_a_held_dpkg_frontend_lock_is_an_upgrade(self):
        lock = self.tmp / "lock-frontend"
        lock.write_text("")
        st = os.stat(lock)
        dev = "%02x:%02x:%d" % (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
        locks = self.tmp / "locks"
        locks.write_text("1: POSIX  ADVISORY  WRITE 4176 %s 0 EOF\n" % dev)
        self.assertTrue(recover.dpkg_lock_held(str(lock), str(locks)))
        locks.write_text("1: POSIX  ADVISORY  WRITE 4176 00:01:999999 0 EOF\n")
        self.assertFalse(recover.dpkg_lock_held(str(lock), str(locks)))
        self.assertFalse(recover.dpkg_lock_held(str(self.tmp / "none"), str(locks)))


class AToolThatCannotRun(AutoCase):
    """Review round 20, CR-1: a tool that is there but cannot be started
    (no execute bit, no format exec knows, a file where a folder should be;
    nvidia-smi in the middle of a driver upgrade) reads as down, rc 126 as a
    shell gives it, and the ladder goes on; before, run raised out of
    observe and no check got as far as decide."""

    def stand_ins(self):
        plain = self.tmp / "no-x-bit"
        plain.write_text("#!/bin/sh\necho ok\n")
        plain.chmod(0o644)
        garbage = self.tmp / "no-format"
        garbage.write_bytes(b"\x00\x01not a program\n")
        garbage.chmod(0o755)
        return {"EACCES": str(plain), "ENOEXEC": str(garbage), "ENOTDIR": str(plain / "prog")}

    def test_run_reads_a_tool_that_cannot_start_as_126_with_its_errno(self):
        for name, path in self.stand_ins().items():
            with self.subTest(name):
                rc, out, err = recover.run([path, "-L"], timeout=10)
                self.assertEqual((rc, out), (126, ""))
                self.assertIn(path, err)
                self.assertIn(name, err)
        self.assertEqual(recover.run([self.absent], timeout=10), (127, "", "not found: " + self.absent))

    def test_a_check_with_an_nvidia_smi_that_cannot_run_reads_the_gpu_down(self):
        calls = self.tmp / "systemctl.calls"
        systemctl = self.tmp / "systemctl"
        systemctl.write_text('#!/bin/sh\necho "$@" >>"%s"\n' % calls)
        systemctl.chmod(0o755)
        nft = self.tmp / "nft"
        nft.write_text("#!/bin/sh\nexit 0\n")
        nft.chmod(0o755)
        bins = REPO / "tests" / "auto" / "standins" / "bin"
        rs = self.tmp / "rs"
        for name, path in self.stand_ins().items():
            with self.subTest(name):
                self.write_cfg(bins={"nvidia-smi": path, "tailscale": str(bins / "tailscale"), "nmcli": self.absent,
                                     "loginctl": self.absent, "journalctl": self.absent, "nft": str(nft),
                                     "systemctl": str(systemctl)},
                               proc=str(self.tmp / "noproc"), pause_dir=str(self.tmp / "p"), root_state=str(rs))
                with mock.patch.object(recover, "internet_ok", lambda *a, **k: True):
                    o = recover.observe(recover.load_cfg())
                    self.assertFalse(o["gpu_ok"])
                    recover.check(recover.load_cfg(), lambda *a, **k: True)
                st = json.loads((rs / "recover.json").read_text())
                self.assertIn("gpuBad", st)
                self.assertFalse(calls.exists(), "nothing restarted or rebooted on the first bad check")


class AnActionThatFails(AutoCase):
    """Review round 21, CR-2: act journals each action's return code and
    stderr; a restart or reboot that does not happen is said at once, high,
    and a reboot that did not happen holds no 6-hour wait. `systemctl reboot`
    returns once the job is queued (systemctl(1), systemd 259), so a non-zero
    return is a reboot that will not come. pkill's 1 (nothing matched) is
    normal."""

    def setUp(self):
        super().setUp()
        self.rs = self.tmp / "rs"
        self.rs.mkdir()
        self.sent = []

    def alert(self, key, line, priority="default", clear=False):
        self.sent.append((key, line, priority))
        return True

    def systemctl(self, body):
        p = self.tmp / "systemctl"
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)
        return str(p)

    def cannot_run(self):
        p = self.tmp / "systemctl-no-x"
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o644)
        return str(p)

    def act(self, acts, systemctl, st=None, pkill=None):
        self.write_cfg(bins={"systemctl": systemctl, "pkill": pkill or self.absent}, root_state=str(self.rs))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            recover.act(recover.load_cfg(), acts, self.alert, st)
        return out.getvalue()

    def reboot_st(self):
        st = {"rebooted": "gpu", "rebootedAt": {"gpu": "2026-12-04T10:00:00Z", "network": "2026-12-04T09:00:00Z"},
              "gpuActs": ["stop", "reboot"]}
        (self.rs / "recover.json").write_text(json.dumps(st))
        return st

    def test_a_reboot_that_cannot_run_or_is_refused_is_said_and_holds_no_wait(self):
        cases = {"126": (self.cannot_run(), "EACCES"),
                 "1": (self.systemctl('echo "Call to Reboot failed: Access denied" >&2; exit 1'),
                       "Call to Reboot failed: Access denied")}
        for rc, (systemctl, why) in cases.items():
            with self.subTest(rc=rc):
                self.sent = []
                st = self.reboot_st()
                log = self.act(["reboot:gpu"], systemctl, st)
                self.assertIn("auto-recover: systemctl reboot: rc %s" % rc, log)
                self.assertIn(why, log)
                self.assertEqual(self.sent[0][0], "reboot-gpu")
                key, line, priority = self.sent[-1]
                self.assertEqual((key, priority), ("reboot-failed:gpu", "high"))
                self.assertTrue(line.startswith("rig could not reboot itself: gpu: "), line)
                self.assertIn(why, line)
                self.assertFalse((self.rs / "last-reboot.json").exists())
                kept = json.loads((self.rs / "recover.json").read_text())
                for s in (st, kept):
                    self.assertEqual(s["rebootedAt"], {"network": "2026-12-04T09:00:00Z"})

    def test_a_reboot_that_is_queued_keeps_its_record_and_says_nothing_more(self):
        st = self.reboot_st()
        log = self.act(["reboot:gpu"], self.systemctl("exit 0"), st)
        self.assertIn("auto-recover: systemctl reboot: rc 0", log)
        self.assertEqual([k for k, _, _ in self.sent], ["reboot-gpu"])
        self.assertTrue((self.rs / "last-reboot.json").exists())
        self.assertEqual(st["rebootedAt"]["gpu"], "2026-12-04T10:00:00Z")

    def test_a_restart_that_cannot_run_or_fails_is_said_high(self):
        cases = {"126": (self.cannot_run(), "EACCES"),
                 "5": (self.systemctl('echo "Unit tailscaled.service not found." >&2; exit 5'),
                       "Unit tailscaled.service not found.")}
        for rc, (systemctl, why) in cases.items():
            with self.subTest(rc=rc):
                self.sent = []
                log = self.act(["restart:tailscaled"], systemctl)
                self.assertRegex(log, r"auto-recover: systemctl restart tailscaled: rc (126|5)")
                self.assertEqual(len(self.sent), 1, self.sent)
                key, line, priority = self.sent[0]
                self.assertEqual((key, priority), ("restart-failed:tailscaled", "high"))
                self.assertTrue(line.startswith("rig could not restart tailscaled: "), line)
                self.assertIn(why, line)

    def test_a_restart_that_works_is_journaled_and_says_nothing(self):
        log = self.act(["restart:tailscaled"], self.systemctl("exit 0"))
        self.assertIn("auto-recover: systemctl restart tailscaled: rc 0", log)
        self.assertEqual(self.sent, [])

    def test_pkill_finding_nothing_is_journaled_and_never_alerted(self):
        calls = self.tmp / "pkill.calls"
        pkill = self.tmp / "pkill"
        pkill.write_text('#!/bin/sh\necho "$@" >>"%s"\nexit 1\n' % calls)
        pkill.chmod(0o755)
        log = self.act(["stop:llama-swap"], self.systemctl("exit 0"), pkill=str(pkill))
        self.assertEqual(calls.read_text().splitlines(),
                         ["-TERM -x llama-swap", "-TERM -x llama-swap-linu", "-TERM -x llama-server"])
        self.assertEqual(log.count(": rc 1"), 3, log)
        self.assertIn("auto-recover: pkill llama-swap: rc 1", log)
        self.assertEqual(self.sent, [])

    def test_the_vm_net_restart_that_fails_is_said_high_not_as_loaded(self):
        nft = self.tmp / "nft"
        nft.write_text("#!/bin/sh\nexit 1\n")
        nft.chmod(0o755)
        self.write_cfg(bins={"nft": str(nft), "systemctl": self.systemctl('echo "Job failed." >&2; exit 1')})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            acts = recover.net_rules(recover.load_cfg(), self.alert)
        self.assertEqual(acts, [])
        self.assertEqual([(k, p) for k, _, p in self.sent], [("restart-failed:derm-auto-net", "high")])
        self.assertIn("Job failed.", self.sent[0][1])
        self.assertIn("auto-recover: systemctl restart derm-auto-net: rc 1", out.getvalue())


class ARebootThatFailed(AutoCase):
    """Review round 22, RB-1: a reboot that systemctl refused did not
    happen, so it does not count as the outage's reboot. One more try comes
    after NET_REBOOT (network) or WAIT (GPU) past the failure, through the
    same holds; a second failure is said too, and then no more tries until
    the outage clears or the rig boots."""

    DOWN = {"net_ok": False, "inet_ok": False, "gpu_ok": True, "disk_pct": 50, "paused": False,
            "active_login": False, "foreign_gpu_job": False, "upgrade_running": False, "bootloop": False}

    def setUp(self):
        super().setUp()
        self.rs = self.tmp / "rs"
        self.rs.mkdir()
        self.calls = self.tmp / "systemctl.calls"
        self.sent = []

    def systemctl(self, fail_reboots):
        """A stand-in whose first `fail_reboots` reboots are refused."""
        p = self.tmp / "systemctl"
        p.write_text('#!/bin/sh\necho "$@" >>"%s"\n[ "$1" = reboot ] || exit 0\n'
                     'n=$(grep -c "^reboot" "%s")\n[ "$n" -gt %d ] && exit 0\n'
                     'echo "Call to Reboot failed: Access denied" >&2; exit 1\n' % (self.calls, self.calls, fail_reboots))
        p.chmod(0o755)
        self.write_cfg(bins={"systemctl": str(p)}, root_state=str(self.rs))
        return recover.load_cfg()

    def alert(self, key, line, priority="default", **kw):
        self.sent.append((key, line, priority))
        return True

    def run_checks(self, cfg, o, start, minutes, every=5):
        for m in range(0, minutes, every):
            recover.check_with(cfg, o, start + timedelta(minutes=m), self.alert)

    def reboots(self):
        return [x for x in (self.calls.read_text().splitlines() if self.calls.exists() else []) if x == "reboot"]

    def st(self):
        return json.loads((self.rs / "recover.json").read_text())

    def test_a_refused_network_reboot_is_tried_once_more_after_net_reboot_and_then_said_twice(self):
        cfg = self.systemctl(fail_reboots=5)
        self.run_checks(cfg, self.DOWN, T0, 30 + 1)          # the first try, at 30 min
        self.assertEqual(len(self.reboots()), 1)
        self.assertNotIn("rebooted", self.st())
        self.run_checks(cfg, self.DOWN, T0 + timedelta(minutes=35), 25)  # 35 to 55: waits
        self.assertEqual(len(self.reboots()), 1)
        self.run_checks(cfg, self.DOWN, T0 + timedelta(minutes=60), 120)  # 60: the second try, then none
        self.assertEqual(len(self.reboots()), 2)
        failed = [(k, p) for k, _, p in self.sent if k.startswith("reboot-failed")]
        self.assertEqual(failed, [("reboot-failed:network", "high"), ("reboot-failed:network:2", "high")])
        lines = [ln for k, ln, _ in self.sent if k.startswith("reboot-failed")]
        self.assertIn("one more try in 30 min", lines[0])
        self.assertIn("no more tries until it clears or the rig boots", lines[1])
        self.assertNotIn("rebooted", self.st())

    def test_a_refused_gpu_reboot_is_tried_once_more_after_wait(self):
        cfg = self.systemctl(fail_reboots=5)
        gpu = dict(self.DOWN, net_ok=True, inet_ok=True, gpu_ok=False)
        self.run_checks(cfg, gpu, T0, 120)
        self.assertEqual(len(self.reboots()), 2)
        at = [k for k, _, _ in self.sent if k.startswith("reboot-failed")]
        self.assertEqual(at, ["reboot-failed:gpu", "reboot-failed:gpu:2"])

    def test_the_second_try_waits_on_the_same_holds(self):
        cfg = self.systemctl(fail_reboots=1)
        self.run_checks(cfg, self.DOWN, T0, 31)
        paused = dict(self.DOWN, paused=True)
        self.run_checks(cfg, paused, T0 + timedelta(minutes=35), 60)
        self.assertEqual(len(self.reboots()), 1)
        self.assertIn("reboot-held:paused", [k for k, _, _ in self.sent])
        self.run_checks(cfg, self.DOWN, T0 + timedelta(minutes=95), 10)
        self.assertEqual(len(self.reboots()), 2)
        self.assertTrue((self.rs / "last-reboot.json").exists())  # the second was queued
        self.assertEqual(self.st()["rebooted"], "network")
        self.assertIn("network", self.st()["rebootedAt"])

    def test_an_outage_that_clears_or_a_boot_forgets_the_failures(self):
        cfg = self.systemctl(fail_reboots=5)
        self.run_checks(cfg, self.DOWN, T0, 31)
        self.assertIn("network", self.st()["rebootFails"])
        recover.check_with(cfg, dict(self.DOWN, net_ok=True, inet_ok=True), T0 + timedelta(minutes=40), self.alert)
        self.assertNotIn("network", self.st().get("rebootFails", {}))
        st = {"rebootFails": {"gpu": {"n": 2, "at": "2026-12-04T07:00:00Z"}}}
        self.assertNotIn("rebootFails", recover.new_boot_state(st))


class ALongRefusal(AutoCase):
    """A refusal's stderr is kept up to 200 characters (_did), and the
    alerter takes one line of at most 200 (alert.Alerter._check raises
    ValueError past it): the failed-restart and failed-reboot lines keep
    their start and their end, and cut the stderr to fit."""

    def test_the_failure_lines_fit_the_alerter(self):
        from autolib import alert as al
        rs = self.tmp / "rs"
        rs.mkdir()
        p = self.tmp / "systemctl"
        p.write_text("#!/bin/sh\nprintf '%0250d' 0 | tr 0 x >&2; exit 1\n")
        p.chmod(0o755)
        self.write_cfg(bins={"systemctl": str(p)}, root_state=str(rs))
        sent = []

        def alert(key, line, priority="default", **kw):
            al.Alerter._check(line, priority)
            sent.append((key, line))
            return True
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            recover.act(recover.load_cfg(), ["restart:tailscaled", "reboot:network"], alert,
                        {"rebootedAt": {}, "netActs": ["reboot"]}, T0)
        lines = dict(sent)
        self.assertTrue(lines["restart-failed:tailscaled"].startswith("rig could not restart tailscaled: xxx"))
        self.assertTrue(lines["reboot-failed:network"].startswith("rig could not reboot itself: network: xxx"))
        self.assertTrue(lines["reboot-failed:network"].endswith("; one more try in 30 min"))
        for line in lines.values():
            self.assertLessEqual(len(line), 200)


class AfterARecoveryReboot(AutoCase):
    """The paused drill (4 Dec, cut 11:07:19, nine checks during the cut)
    did nothing: no restart, no held alert. recover.json still held the sixth
    drill's ladder (`netDown` 18:26:33Z, `netActs` NetworkManager, tailscaled,
    reboot) because the first check after that reboot (11:08:23) already saw
    the new cut: the old outage's steps counted as done. A boot starts every
    ladder again. And a network or GPU reboot that did not fix it is not
    made again within 6 hours (plan 3.9's boot-loop guard counts unplanned
    boots only, so nothing else stops a reboot every 35 minutes): one alert
    instead."""

    DOWN = {"net_ok": False, "inet_ok": False, "gpu_ok": True, "disk_pct": 50, "paused": False,
            "active_login": False, "foreign_gpu_job": False, "upgrade_running": False, "bootloop": False}

    def _ladder(self, st, start, minutes=40, o=None):
        acts = []
        for m in range(0, minutes, 5):
            acts += recover.decide(o or self.DOWN, st, start + timedelta(minutes=m))
        return acts

    def test_a_boot_starts_the_ladder_again(self):
        st = {}
        self.assertIn("reboot:network", self._ladder(st, T0))
        recover.new_boot_state(st)
        paused = dict(self.DOWN, paused=True)
        acts = self._ladder(st, T0 + timedelta(minutes=45), o=paused)
        self.assertIn("restart:NetworkManager", acts)
        self.assertIn("restart:tailscaled", acts)
        self.assertIn("alert:reboot-held:paused", acts)

    def test_no_second_network_reboot_within_6_hours(self):
        st = {}
        self._ladder(st, T0)
        recover.new_boot_state(st)
        acts = self._ladder(st, T0 + timedelta(minutes=45))
        self.assertNotIn("reboot:network", acts)
        self.assertEqual(acts.count("alert:reboot-again:network"), 1, acts)
        recover.new_boot_state(st)
        later = self._ladder(st, T0 + timedelta(hours=7))
        self.assertIn("reboot:network", later)

    def test_boot_clears_the_ladder_in_root_state(self):
        rs = self.tmp / "rs"
        rs.mkdir()
        (rs / "recover.json").write_text(json.dumps({"netDown": "2026-12-04T18:26:33Z", "netActs": [
            "NetworkManager", "tailscaled", "reboot"], "rebooted": "network", "held": "x"}))
        self.write_cfg(root_state=str(rs), pstore_dir=str(self.tmp / "ps"),
                       bins={"journalctl": self.absent})
        recover.boot(recover.load_cfg(), lambda *a, **k: True)
        st = json.loads((rs / "recover.json").read_text())
        self.assertNotIn("netDown", st)
        self.assertNotIn("netActs", st)
        self.assertNotIn("held", st)
