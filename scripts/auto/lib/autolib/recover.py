"""auto-recover (plan 3.9, layer 4; AC-15 (a)), run as root every 5 minutes,
and its boot record (`auto-recover --boot`, once per boot).

Mildest first: the network down 10 minutes restarts NetworkManager, then
tailscaled, and a reboot at 30; the GPU hung 10 minutes stops llama-swap,
then reboots; the disk over 95% prunes derm's own old runs, then alerts,
never reboots. Nothing runs during an upgrade. A reboot is held, and an alert
sent, while the rig is paused, while a terminal was used in the last 30
minutes or a desktop session is not idle, while a GPU process that is not
llama-swap's runs, or after the boot-loop guard tripped (more than 3
unplanned boots in an hour). Stale SSH logins and GDM's greeter do not hold a
reboot (note CI F33), nor a login that has ended but left a program running
(logind's State=closing), nor a locked desktop; an alert that could not
leave waits in root's outbox and goes out at the next check that can send it (S0-5, Tony's 22:59 question)."""

import contextlib
import http.client
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path

from .common import bin_path, iso, journal, load_cfg, now, parse_iso, read_json, run, write_json  # noqa: F401

ROOT_STATE = "/var/lib/derm-auto-root"
WAIT = timedelta(minutes=10)
NET_REBOOT = timedelta(minutes=30)
ACTIVE = timedelta(minutes=30)
LOOP_WINDOW = timedelta(hours=1)
LOOP_MAX = 3
# A network or GPU reboot that did not fix it is not made again for this
# long: the boot-loop guard counts unplanned boots only (plan 3.9), so
# nothing else stops a reboot every 35 minutes on a network that stays dead.
REBOOT_AGAIN = timedelta(hours=6)
LADDER = ("netDown", "netActs", "gpuBad", "gpuActs", "held", "heldBy", "againSaid", "rebootFails")
# Review round 22, RB-1: a reboot systemctl refused did not happen. One more
# try per outage, this long after the failure; then none until it clears or
# the rig boots.
REBOOT_TRIES = 2
RETRY = {"network": NET_REBOOT, "gpu": WAIT}
DONE = {"network": "netActs", "gpu": "gpuActs"}


def new_boot_state(st):
    """A boot starts every ladder again: the old outage's steps do not count
    as done for a new one (the paused drill, 4 Dec 11:07, did nothing because
    the sixth drill's `netActs` survived its reboot). When the last recovery
    reboot happened is kept (`rebootedAt`)."""
    for k in LADDER:
        st.pop(k, None)
    return st


def decide(o, st, t):
    """Actions for one check, from observations `o`; `st` is kept between
    checks."""
    if o["upgrade_running"]:
        return []
    acts = []
    wanted = []

    def reboot(reason):
        wanted.append(reason)
        fail = (st.get("rebootFails") or {}).get(reason)
        if fail and (fail["n"] >= REBOOT_TRIES or t - parse_iso(fail["at"]) < RETRY[reason]):
            return []
        for g in ("paused", "active_login", "foreign_gpu_job", "bootloop"):
            if o.get(g):
                key = "alert:reboot-held:" + g
                if st.get("held") != key:
                    st["held"] = key
                    if g == "foreign_gpu_job":
                        st["heldBy"] = o.get("gpu_holders") or []
                    return [key]
                return []
        last = (st.get("rebootedAt") or {}).get(reason)
        if last and t - parse_iso(last) < REBOOT_AGAIN:
            if st.get("againSaid") != reason:
                st["againSaid"] = reason
                return ["alert:reboot-again:" + reason]
            return []
        st["rebooted"] = reason
        st.setdefault("rebootedAt", {})[reason] = iso(t)
        return ["reboot:" + reason]

    # Network. Tailscale down while the internet answers is Tailscale's
    # outage, not the rig's: tailscaled is restarted once and Tony told, and
    # the rig never reboots for it (the review's finding 19).
    if o["net_ok"]:
        st.pop("netDown", None)
        st.pop("netActs", None)
        (st.get("rebootFails") or {}).pop("network", None)
    elif o.get("inet_ok"):
        since = parse_iso(st.setdefault("netDown", iso(t)))
        done = st.setdefault("netActs", [])
        if t - since >= WAIT and "tailscaled" not in done:
            done.append("tailscaled")
            acts.append("restart:tailscaled")
        if t - since >= NET_REBOOT and "alert" not in done:
            done.append("alert")
            acts.append("alert:tailscale-down")
    else:
        since = parse_iso(st.setdefault("netDown", iso(t)))
        done = st.setdefault("netActs", [])
        if t - since >= NET_REBOOT:
            if "reboot" not in done:
                r = reboot("network")
                if any(a.startswith("reboot") for a in r):
                    done.append("reboot")
                acts += r
        elif t - since >= WAIT:
            for svc in ("NetworkManager", "tailscaled"):
                if svc not in done:
                    done.append(svc)
                    acts.append("restart:" + svc)
                    break
    # GPU.
    if o["gpu_ok"]:
        st.pop("gpuBad", None)
        st.pop("gpuActs", None)
        (st.get("rebootFails") or {}).pop("gpu", None)
    else:
        since = parse_iso(st.setdefault("gpuBad", iso(t)))
        done = st.setdefault("gpuActs", [])
        if t - since >= WAIT:
            if "stop" not in done:
                done.append("stop")
                acts.append("stop:llama-swap")
            elif "reboot" not in done:
                r = reboot("gpu")
                if any(a.startswith("reboot") for a in r):
                    done.append("reboot")
                acts += r
    # Disk.
    if o["disk_pct"] > 95:
        if not st.get("pruned"):
            st["pruned"] = iso(t)
            acts.append("prune")
        elif not st.get("diskAlerted"):
            st["diskAlerted"] = iso(t)
            acts.append("alert:disk-full")
    else:
        st.pop("pruned", None)
        st.pop("diskAlerted", None)
    # No reboot wanted this check: the next one held is told again (after the
    # third network-cut drill the held key stayed with the network back).
    if not wanted:
        st.pop("held", None)
        st.pop("heldBy", None)
        st.pop("againSaid", None)
    return acts


def active_login(sessions, t):
    """A login holds a reboot if its terminal had input in the last 30
    minutes, or it is a desktop session that is neither idle nor locked, or
    it has no terminal at all (`ssh host cmd`, VS Code Remote: it exists only
    while something of Tony's runs; the review's finding 7). Greeters and
    managers do not count, nor a login that has ended (State=closing: its
    person is gone, what it left running is not someone at the rig; on 3 Dec
    Orca's remote daemon left one that held every reboot). GNOME marks a
    desktop idle after its idle-delay (600 s on the rig) and locks it; a
    locked screen is nobody using it, even when an app keeps it from idle."""
    for s in sessions:
        if s.get("class") not in ("user", None):
            continue
        if s.get("state") == "closing":
            continue
        if s.get("no_tty"):
            return True
        if s.get("type") in ("wayland", "x11", "mir"):
            if s.get("idle_hint") is False and not s.get("locked"):
                return True
            continue
        idle = s.get("idle_seconds")
        if idle is not None and idle < ACTIVE.total_seconds():
            return True
    return False


LLAMA = ("llama-server", "llama-swap", "llama-swap-linux-amd64", "llama-swap-linu")
# Programs that hold the GPU's device files on any desktop and are no job of
# Tony's: the display server, the shell and NVIDIA's own daemons (I: the set
# GNOME on Ubuntu 26.04 runs; a name not listed holds the reboot, which fails
# safe). The kernel keeps 15 characters of a program's name (comm).
NOT_A_JOB = LLAMA + ("Xorg", "Xwayland", "gnome-shell", "mutter", "gdm-wayland-ses", "gdm-x-session",
                     "nvidia-persiste", "nvidia-powerd", "gsd-xsettings", "gsd-color", "gsd-power",
                     # nvidia-smi opens /dev/nvidia-uvm for every query (V, strace
                     # on the rig, 4 Dec 08:30); Tony's vram-watchdog runs one
                     # every few seconds. A query, not a job.
                     "nvidia-smi",
                     # LACT's GPU control daemon (unit lactd) holds /dev/nvidia-uvm
                     # for as long as it runs (the fifth drill, 4 Dec 10:11).
                     "lact")


def gpu_users(proc="/proc"):
    """The programs (comm) that hold CUDA's device (/dev/nvidia-uvm) open,
    read from /proc, so a GPU whose driver no longer answers nvidia-smi still
    shows whose compute job runs (the review's finding 7). Graphics clients
    (a browser, a terminal) hold /dev/nvidia0 and /dev/nvidiactl but not
    nvidia-uvm (I: from NVIDIA's split of the UVM module for CUDA; the
    re-review's RR-8), so an open window holds no reboot. None when /proc
    cannot be read."""
    out = []
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return None
    for pid in pids:
        fd = os.path.join(proc, pid, "fd")
        try:
            links = [os.readlink(os.path.join(fd, f)) for f in os.listdir(fd)]
        except OSError:
            continue
        if "/dev/nvidia-uvm" in links:
            try:
                with open(os.path.join(proc, pid, "comm")) as f:
                    out.append(f.read().strip())
            except OSError:
                out.append("?")
    return out


UPGRADERS = ("apt", "apt-get", "dpkg", "aptitude")
DPKG_LOCK = "/var/lib/dpkg/lock-frontend"


def dpkg_lock_held(lock_file=DPKG_LOCK, locks="/proc/locks"):
    """True while some process holds dpkg's frontend lock: apt, PackageKit,
    and unattended-upgrades, which takes it at its start and keeps it to the
    end (Launchpad 1789637; research-notes/CJ_layer4_guards.md section 2).
    Read from /proc/locks, which takes no lock. Its sixth field is
    MAJOR:MINOR:INODE (proc_locks(5)); major and minor printed in hex (I: the
    man page's example `00:2f:32388`), the inode in decimal."""
    try:
        st = os.stat(lock_file)
        text = Path(locks).read_text()
    except OSError:
        return False
    want = (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
    for line in text.splitlines():
        for field in line.split():
            parts = field.split(":")
            if len(parts) != 3:
                continue
            try:
                got = (int(parts[0], 16), int(parts[1], 16), int(parts[2]))
            except ValueError:
                continue
            if got == want:
                return True
    return False


def upgrade_running(proc="/proc"):
    """apt, apt-get, dpkg or aptitude, or unattended-upgrades' upgrader
    itself (/usr/bin/unattended-upgrade). Not its shutdown helper
    (`unattended-upgrade-shutdown --wait-for-signal`), which Ubuntu runs all
    the time under the same 15-character name, `unattended-upgr`: matched by
    name it made every check read "an upgrade is running" (both network-cut
    drills, 4 Dec)."""
    try:
        pids = [x for x in os.listdir(proc) if x.isdigit()]
    except OSError:
        return False
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, "comm")) as f:
                comm = f.read().strip()
        except OSError:
            continue
        if comm in UPGRADERS:
            return True
        if comm == "unattended-upgr":
            try:
                with open(os.path.join(proc, pid, "cmdline"), "rb") as f:
                    argv = f.read().split(b"\0")
            except OSError:
                continue
            if any(a.endswith(b"/unattended-upgrade") or a == b"unattended-upgrade" for a in argv):
                return True
    return False


def steady_gpu_users(first, second):
    """The holders seen in both of two reads taken a moment apart: a job
    holds CUDA's device for its whole run, a query (nvidia-smi, a sensor
    tool) for under a second (the third network-cut drill, 4 Dec 08:16).
    None when either read failed (held, fail safe)."""
    if first is None or second is None:
        return None
    return [c for c in first if c in second]


def foreign_gpu_names(apps, users=(), not_a_job=()):
    """The programs that count as a GPU job of Tony's, for the held alert.
    `not_a_job`: more daemons named in config.json's `not_a_job`."""
    names = [os.path.basename(a.get("name", "")) for a in apps]
    names = [n for n in names if n not in LLAMA]
    names += [c for c in (users or ()) if c not in NOT_A_JOB and c not in not_a_job]
    return sorted(set(names))


def foreign_gpu_job(apps, queue_text="", users=(), not_a_job=()):
    """A GPU process that is not llama-swap's server (nvidia-smi's list, and
    /proc's holders of the device files), or a job gpu-queue.md marks running
    (no such file on the rig on 3 Dec; note CI F35). Users unknown (None):
    held, fail safe."""
    if users is None:
        return True
    for a in apps:
        name = os.path.basename(a.get("name", ""))
        if name not in LLAMA:
            return True
    for comm in users:
        if comm not in NOT_A_JOB and comm not in not_a_job:
            return True
    return bool(re.search(r"\brunning\b", queue_text, re.I))


def gpu_ok(rc, out):
    if rc == 124:
        return False
    if re.search(r"GPU is lost|fallen off the bus|Unable to determine the device handle", out):
        return False
    return rc == 0


class BootLog:
    """Unplanned boots in the last hour; more than 3 trips the guard, which
    stops derm's timers (their units carry ConditionPathExists=!bootloop)
    until `auto-resume rig` as root clears it."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.path = self.folder / "boots.json"
        self.flag = self.folder / "bootloop"

    def record(self, t, clean_shutdown, cause):
        boots = read_json(self.path, []) or []
        boots.append({"at": iso(t), "unplanned": not clean_shutdown, "cause": cause})
        boots = boots[-50:]
        write_json(self.path, boots)
        recent = [b for b in boots if b["unplanned"] and t - parse_iso(b["at"]) <= LOOP_WINDOW]
        if len(recent) > LOOP_MAX and not self.flag.exists():
            self.flag.write_text(iso(t) + "\n")
            return True
        return False

    def tripped(self):
        return self.flag.exists()

    def resume(self):
        if self.flag.exists():
            self.flag.unlink()


def boot_cause(prev_tail, bootstatus, new_crash_dirs):
    if re.search(r"System Reboot|System Power Off|System Halt|reboot\.target|poweroff\.target", prev_tail):
        return "clean"
    if bootstatus & 0x20:  # WDIOF_CARDRESET, set by sp5100_tco (sp5100_tco.c:302-308 at v7.0)
        return "hardware watchdog"
    if new_crash_dirs:
        return "kernel panic (kdump saved /var/crash/%s)" % new_crash_dirs[-1]
    if re.search(r"Kernel panic|BUG: soft lockup|blocked for more than|watchdog: ", prev_tail):
        return "kernel panic"
    return "unknown: power loss or hang"


PSTORE = "/var/lib/systemd/pstore"
PANIC_LINE = re.compile(r"(Kernel panic - not syncing:.*|BUG: .*|Oops: .*|general protection fault.*|watchdog: .*)")


def pstore_panic(folder, seen):
    """New records in systemd-pstore's archive (<id>/<count>/) and the first
    panic line among them, without its log-level and time prefix, scrubbed;
    (records, None) when no new record names one (Tony, 4 Dec 00:00: pstore
    in place of kdump). A record is its dmesg.txt where systemd wrote one
    (src/pstore/pstore.c), else its part files: on the rig (systemd 259,
    7.0's efi_pstore, 4 Dec 00:15) they came as dmesg-efi_pstore-<id><part>
    <count> with no dmesg.txt, part 01 the newest, the panic's among them."""
    from .scrub import scrub_text
    try:
        records = sorted(str(d) for d in Path(folder).glob("*/*") if d.is_dir())
    except OSError:
        return [], None
    new = [r for r in records if r not in seen]
    for r in new:
        d = Path(r)
        files = [d / "dmesg.txt"] if (d / "dmesg.txt").is_file() else sorted(d.glob("dmesg-*"))
        for f in files:
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                m = PANIC_LINE.search(line)
                if m:
                    return new, scrub_text(m.group(1).strip(), [])[0][:120]
    return new, None


# ---- the machine ----------------------------------------------------------

def _sessions(cfg, t):
    # --json=short: `-o json` formats journal lines for *-status only, and
    # list-sessions printed its table, so every check read "unreadable, hold"
    # (systemd 259 on the rig, 4 Dec 03:15).
    rc, out, _ = run([bin_path(cfg, "loginctl"), "list-sessions", "--json=short"], timeout=20)
    if rc != 0:
        return [{"class": "user", "idle_seconds": 0}]  # unreadable: hold, fail safe
    try:
        rows = json.loads(out)
    except ValueError:
        return [{"class": "user", "idle_seconds": 0}]
    sessions = []
    for r in rows:
        sid = str(r.get("session"))
        rc, o, _ = run([bin_path(cfg, "loginctl"), "show-session", sid, "-p", "Class", "-p", "Type",
                        "-p", "TTY", "-p", "IdleHint", "-p", "LockedHint", "-p", "State"], timeout=10)
        p = dict(line.split("=", 1) for line in o.splitlines() if "=" in line)
        s = {"class": p.get("Class"), "type": p.get("Type"), "idle_hint": p.get("IdleHint") == "yes",
             "locked": p.get("LockedHint") == "yes", "state": p.get("State")}
        tty = p.get("TTY") or r.get("tty") or ""
        if not tty and s["type"] not in ("wayland", "x11", "mir"):
            s["no_tty"] = True
        if tty and re.fullmatch(r"(pts/\d+|tty\d+)", tty):
            try:
                s["idle_seconds"] = time.time() - os.stat("/dev/" + tty).st_atime
            except OSError:
                pass
        sessions.append(s)
    return sessions


def observe(cfg):
    t = now()
    rc, out, _ = run([bin_path(cfg, "nmcli"), "-t", "-f", "STATE", "general"], timeout=20)
    nm = rc == 0 and out.strip() == "connected"
    rc, out, _ = run([bin_path(cfg, "tailscale"), "status", "--json"], timeout=20)
    try:
        ts = rc == 0 and bool(json.loads(out)["Self"]["Online"])
    except (ValueError, KeyError, TypeError):
        ts = False
    inet = internet_ok()
    rc, out, _ = run([bin_path(cfg, "nvidia-smi"), "-L"], timeout=20)
    gok = gpu_ok(rc, out)
    rc2, xid, _ = run([bin_path(cfg, "journalctl"), "-k", "--since", "-10min", "--no-pager", "-o", "cat",
                       "-g", r"NVRM: Xid.*: 79,|fallen off the bus"], timeout=20)
    if rc2 == 0 and xid.strip():
        gok = False
    rc_apps, apps_out, _ = run([bin_path(cfg, "nvidia-smi"), "--query-compute-apps=pid,process_name",
                                "--format=csv,noheader"], timeout=20)
    apps = []
    for line in apps_out.splitlines():
        if "," in line:
            pid, name = line.split(",", 1)
            apps.append({"pid": pid.strip(), "name": name.strip()})
    extra = tuple(cfg.get("not_a_job", ()))
    # NVIDIA's census of compute jobs is NVML's list (`--query-compute-apps`);
    # holding /dev/nvidia-uvm is not a job (nvidia-smi, nvidia-persistenced,
    # LACT hold it). /proc is read only when the GPU does not answer, the
    # case it was added for (RR-8; research-notes/CJ_layer4_guards.md 1).
    census = gok and rc_apps == 0
    users = [] if census else gpu_users(cfg.get("proc", "/proc"))
    if users and foreign_gpu_names([], users, extra):
        time.sleep(float(cfg.get("gpu_reread_s", 2)))
        users = steady_gpu_users(users, gpu_users(cfg.get("proc", "/proc")))
    queue = ""
    for q in cfg.get("gpu_queue", ["/home/opone/lab-notes/gpu-queue.md", "/home/opone/oss/rig/gpu-queue.md"]):
        try:
            queue += Path(q).read_text()
        except OSError:
            pass
    from . import pause
    du = shutil.disk_usage("/")
    # The internet answering is part of net_ok: on 4 Dec a link that carried
    # nothing for 40 minutes still read `connected` and Online (the drill).
    return {"net_ok": nm and ts and inet, "inet_ok": nm and inet, "gpu_ok": gok, "disk_pct": 100 * du.used / du.total,
            "paused": "rig" in pause.active(pause.folder(cfg), t),
            "active_login": active_login(_sessions(cfg, t), t),
            "foreign_gpu_job": foreign_gpu_job(apps, queue, users, extra),
            "gpu_holders": foreign_gpu_names(apps, users, extra),
            "upgrade_running": upgrade_running(cfg.get("proc", "/proc"))
            or dpkg_lock_held(cfg.get("dpkg_lock", DPKG_LOCK), cfg.get("proc_locks", "/proc/locks")),
            "bootloop": BootLog(cfg.get("root_state", ROOT_STATE)).tripped()}


def _prune(cfg):
    """Only derm's own run folders and traces, never anything of Tony's. Root
    runs this in a folder derm-auto owns, so nothing is reached through a
    link: each folder is opened with O_NOFOLLOW and removed by descriptor
    (shutil.rmtree's dir_fd form follows no link; the review's finding 4b)."""
    cutoff = time.time() - 7 * 86400
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        base = os.open(cfg["root"], flags)
    except OSError:
        return
    try:
        for sub in ("runs", "traces"):
            try:
                d = os.open(sub, flags, dir_fd=base)
            except OSError:
                continue
            try:
                for e in os.scandir(d):
                    if e.is_dir(follow_symlinks=False) and e.stat(follow_symlinks=False).st_mtime < cutoff:
                        shutil.rmtree(e.name, dir_fd=d, ignore_errors=True)
            finally:
                os.close(d)
    finally:
        os.close(base)


LINES = {"disk-full": "rig disk over 95% after pruning derm's old runs; nothing rebooted",
         "reboot-held:paused": "rig needs a reboot (network or GPU) but is paused; held",
         "reboot-held:active_login": "rig needs a reboot (network or GPU) but someone is using it; held",
         "reboot-held:foreign_gpu_job": "rig needs a reboot but a GPU job of yours runs; held",
         "reboot-held:bootloop": "rig needs a reboot but the boot-loop guard is set; held",
         "reboot-again:network": "rig: network still down after a reboot in the last 6 h; no further reboot until it is back",
         "reboot-again:gpu": "rig: GPU still failing after a reboot in the last 6 h; no further reboot until it clears",
         "tailscale-down": "rig: Tailscale down 30 min while the internet answers; no reboot",
         "vm-net-reloaded": "rig: the VM's network rules were gone (ruleset flushed?); loaded again"}
OUTBOX_KEEP = timedelta(hours=6)


def _send(cfg, alert, key, line, priority="default", t=None):
    """Sends an alert; one that cannot leave (the network down, or not up yet
    at boot) waits in root's outbox for the next check (S0-5, 3 Dec 23:49)."""
    ok = alert(key, line, priority=priority)
    if ok is False:
        rs = Path(cfg.get("root_state", ROOT_STATE))
        box = read_json(rs / "outbox.json", []) or []
        if not any(e.get("key") == key for e in box):
            box.append({"key": key, "line": line, "priority": priority, "at": iso(t or now())})
            write_json(rs / "outbox.json", box)
    return ok


def flush(cfg, alert, t):
    """Sends what waits in the outbox, oldest first; drops what is older than
    the alerter's own 6-hour window."""
    rs = Path(cfg.get("root_state", ROOT_STATE))
    box = read_json(rs / "outbox.json", []) or []
    if not box:
        return
    keep = []
    for e in box:
        if t - parse_iso(e["at"]) > OUTBOX_KEEP:
            continue
        if alert(e["key"], e["line"], priority=e.get("priority", "default")) is False:
            keep.append(e)
    write_json(rs / "outbox.json", keep)


def _did(name, argv, timeout):
    """Runs one action's program and journals its return code and stderr
    (review round 21, CR-2): (rc, stderr as one scrubbed line)."""
    from .scrub import scrub_text
    rc, _, err = run(argv, timeout=timeout)
    err = scrub_text(" ".join(err.split()), [])[0][:200]
    journal("auto-recover: %s: rc %d%s" % (name, rc, ": " + err if err else ""))
    return rc, err


def _failed_line(head, err, tail=""):
    """head + err + tail as one alert line of at most 200 characters (the
    alerter's limit, alert.Alerter._check): only err is cut."""
    room = 200 - len(head) - len(tail)
    return head + (err if len(err) <= room else err[: max(room - 3, 0)] + "...") + tail


def _restart(cfg, alert, unit, timeout=120):
    """systemctl restart; one that fails is said at once, high. True if it
    worked."""
    rc, err = _did("systemctl restart " + unit, [bin_path(cfg, "systemctl"), "restart", unit + ".service"], timeout)
    if rc:
        _send(cfg, alert, "restart-failed:" + unit,
              _failed_line("rig could not restart %s: " % unit, err or "exit %d" % rc), priority="high")
    return rc == 0


def act(cfg, acts, alert, st=None, t=None):
    """Carries out `acts`; an alert that cannot leave waits in the outbox."""
    rs = Path(cfg.get("root_state", ROOT_STATE))
    t = t or now()
    for a in acts:
        journal("auto-recover: " + a)
        kind, _, what = a.partition(":")
        if kind == "restart":
            _restart(cfg, alert, what)
        elif kind == "stop":
            # By exact program name, never by a pattern a command line of
            # Tony's could hold (the review's finding 19). pkill's 1 is
            # "no process matched": normal, journaled, never alerted.
            for prog in ("llama-swap", "llama-swap-linu", "llama-server"):
                _did("pkill " + prog, [bin_path(cfg, "pkill"), "-TERM", "-x", prog], 10)
        elif kind == "prune":
            _prune(cfg)
        elif kind == "alert":
            line = LINES.get(what, "rig: " + what)
            if what == "reboot-held:foreign_gpu_job" and (st or {}).get("heldBy"):
                line += " (%s)" % ", ".join(st["heldBy"])[:80]
            _send(cfg, alert, what, line)
        elif kind == "reboot":
            write_json(rs / "last-reboot.json", {"at": iso(now()), "reason": what})
            # Not kept in the outbox: with the network down it cannot leave,
            # and the watcher reports the boot after it (watch.py).
            alert("reboot-" + what, "rig rebooting itself: %s down past its wait" % what)
            # systemctl reboot returns once the job is queued, 0, or fails
            # without queuing it (systemctl(1), systemd 259): a non-zero
            # return is a reboot that will not come. Its record goes, so the
            # next boot is not taken for it and no 6-hour wait stands on it,
            # and Tony is told (review round 21, CR-2).
            rc, err = _did("systemctl reboot", [bin_path(cfg, "systemctl"), "reboot"], 60)
            if rc:
                with contextlib.suppress(FileNotFoundError):
                    (rs / "last-reboot.json").unlink()
                n = 1
                if st is not None:
                    # Not this outage's reboot (RB-1): out of its done list,
                    # and not the last reboot made; counted, for one retry.
                    (st.get("rebootedAt") or {}).pop(what, None)
                    if st.get("rebooted") == what:
                        st.pop("rebooted")
                    done = st.get(DONE.get(what, ""), [])
                    if "reboot" in done:
                        done.remove("reboot")
                    fails = st.setdefault("rebootFails", {})
                    n = (fails.get(what) or {}).get("n", 0) + 1
                    fails[what] = {"n": n, "at": iso(t)}
                    write_json(rs / "recover.json", st)
                more = ("one more try in %d min" % (RETRY[what].total_seconds() // 60)
                        if n < REBOOT_TRIES and what in RETRY else "no more tries until it clears or the rig boots")
                _send(cfg, alert, "reboot-failed:" + what + ("" if n == 1 else ":%d" % n),
                      _failed_line("rig could not reboot itself: %s: " % what, err or "exit %d" % rc, "; " + more),
                      priority="high")


def net_rules(cfg, alert=None):
    """derm's table for the VM's bridge must be loaded: a flush of the ruleset
    (Ubuntu's nftables.conf starts with `flush ruleset`) takes it away without
    a word. If it is gone, derm-auto-net is started again and Tony told (the
    review's finding 8)."""
    rc, _, _ = run([bin_path(cfg, "nft"), "list", "table", "inet", "derm_auto"], timeout=20)
    if rc == 0:
        return []
    # No VM starts while the rules are gone (the re-review's RR-7).
    try:
        Path(cfg.get("net_marker", "/run/derm-auto-net.ok")).unlink()
    except FileNotFoundError:
        pass
    # A restart that fails is said high, and not as loaded (review round 21,
    # CR-2); without an alert to say it by, it is journaled.
    if _restart(cfg, alert or (lambda *a, **k: True), "derm-auto-net", 60):
        return ["alert:vm-net-reloaded"]
    return []


def internet_ok(url="https://api.github.com/"):
    """The internet without Tailscale, in-process (no curl needed; the
    re-review's RR-11): any HTTP answer counts."""
    try:
        with urllib.request.urlopen(url, timeout=10):
            return True
    except urllib.error.HTTPError:
        return True
    except (OSError, ValueError, http.client.HTTPException):
        return False


def check(cfg, alert):
    act(cfg, net_rules(cfg, alert), alert)
    return check_with(cfg, observe(cfg), now(), alert)


def check_with(cfg, o, t, alert):
    """One check on observations `o`. The state is written before acting (a
    reboot may not come back to write it); the outbox goes first, so an
    alert held while the network was down leaves once it is back."""
    rs = Path(cfg.get("root_state", ROOT_STATE))
    flush(cfg, alert, t)
    st = read_json(rs / "recover.json", {}) or {}
    acts = decide(o, st, t)
    write_json(rs / "recover.json", st)
    act(cfg, acts, alert, st, t)
    return acts


def boot_alert(cfg, alert, tripped, t=None):
    """The boot-loop alert, sent from the boot record, which runs before the
    network is up: it waits in the outbox when it cannot leave."""
    if tripped:
        _send(cfg, alert, "bootloop", "rig: more than 3 unplanned boots in an hour; derm's timers stopped until "
              "'sudo auto-resume rig'", priority="high", t=t)


def boot(cfg, alert):
    rs = Path(cfg.get("root_state", ROOT_STATE))
    t = now()
    rc, tail, _ = run([bin_path(cfg, "journalctl"), "-b", "-1", "-n", "60", "--no-pager", "-o", "cat"], timeout=60)
    try:
        bootstatus = int(Path("/sys/class/watchdog/watchdog0/bootstatus").read_text().strip())
    except (OSError, ValueError):
        bootstatus = 0
    seen = read_json(rs / "crash-seen.json", []) or []
    try:
        crashes = sorted(p.name for p in Path("/var/crash").iterdir() if p.is_dir())
    except OSError:
        crashes = []
    new = [c for c in crashes if c not in seen]
    write_json(rs / "crash-seen.json", crashes)
    pseen = read_json(rs / "pstore-seen.json", []) or []
    pnew, panic = pstore_panic(cfg.get("pstore_dir", PSTORE), pseen)
    if pnew:
        write_json(rs / "pstore-seen.json", (pseen + pnew)[-200:])
    planned = read_json(rs / "last-reboot.json")
    if planned:
        (rs / "last-reboot.json").unlink()
        cause, clean = "auto-recover: " + planned.get("reason", "?"), True
    else:
        cause = boot_cause(tail if rc == 0 else "", bootstatus, new)
        if panic and cause in ("clean", "unknown: power loss or hang"):
            cause = "kernel panic"
        clean = cause == "clean"
    tripped = BootLog(rs).record(t, clean, cause)
    write_json(rs / "recover.json", new_boot_state(read_json(rs / "recover.json", {}) or {}))
    rid = ""
    try:
        rid = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        pass
    from .scrub import scrub_text
    last = [scrub_text(x, [])[0][:160] for x in tail.splitlines()[-8:]]
    report = {"bootId": rid, "at": iso(t), "unplanned": not clean, "cause": cause, "prevTail": last}
    if panic and not clean:
        report["panic"] = panic
    write_json(rs / "boot-report.json", report)
    os.chmod(rs / "boot-report.json", 0o644)
    boot_alert(cfg, alert, tripped, t)
    return report


def main(argv):
    from . import alert as al

    def send(key, line, priority="default", clear=False):
        return al.send(key, line, priority, clear)

    cfg = load_cfg()
    if argv == ["--boot"]:
        boot(cfg, send)
    else:
        check(cfg, send)
    return 0

