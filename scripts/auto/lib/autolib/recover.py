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
reboot (note CI F33)."""

import json
import os
import re
import shutil
import time
from datetime import timedelta
from pathlib import Path

from .common import bin_path, iso, journal, load_cfg, now, parse_iso, read_json, run, write_json  # noqa: F401

ROOT_STATE = "/var/lib/derm-auto-root"
WAIT = timedelta(minutes=10)
NET_REBOOT = timedelta(minutes=30)
ACTIVE = timedelta(minutes=30)
LOOP_WINDOW = timedelta(hours=1)
LOOP_MAX = 3


def decide(o, st, t):
    """Actions for one check, from observations `o`; `st` is kept between
    checks."""
    if o["upgrade_running"]:
        return []
    acts = []

    def reboot(reason):
        for g in ("paused", "active_login", "foreign_gpu_job", "bootloop"):
            if o.get(g):
                key = "alert:reboot-held:" + g
                if st.get("held") != key:
                    st["held"] = key
                    return [key]
                return []
        st["rebooted"] = reason
        return ["reboot:" + reason]

    # Network.
    if o["net_ok"]:
        st.pop("netDown", None)
        st.pop("netActs", None)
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
    return acts


def active_login(sessions, t):
    """A login holds a reboot if its terminal had input in the last 30
    minutes, or it is a desktop session that is not idle. Greeters and
    managers do not count."""
    for s in sessions:
        if s.get("class") not in ("user", None):
            continue
        if s.get("type") in ("wayland", "x11", "mir"):
            if s.get("idle_hint") is False:
                return True
            continue
        idle = s.get("idle_seconds")
        if idle is not None and idle < ACTIVE.total_seconds():
            return True
    return False


def foreign_gpu_job(apps, queue_text=""):
    """A GPU process that is not llama-swap's server, or a job gpu-queue.md
    marks running (no such file on the rig on 3 Dec; note CI F35)."""
    for a in apps:
        name = os.path.basename(a.get("name", ""))
        if name not in ("llama-server", "llama-swap", "llama-swap-linux-amd64"):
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


# ---- the machine ----------------------------------------------------------

def _sessions(cfg, t):
    rc, out, _ = run([bin_path(cfg, "loginctl"), "list-sessions", "--no-legend", "-o", "json"], timeout=20)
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
                        "-p", "TTY", "-p", "IdleHint"], timeout=10)
        p = dict(line.split("=", 1) for line in o.splitlines() if "=" in line)
        s = {"class": p.get("Class"), "type": p.get("Type"), "idle_hint": p.get("IdleHint") == "yes"}
        tty = p.get("TTY") or r.get("tty") or ""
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
    rc, out, _ = run([bin_path(cfg, "nvidia-smi"), "-L"], timeout=20)
    gok = gpu_ok(rc, out)
    rc2, xid, _ = run([bin_path(cfg, "journalctl"), "-k", "--since", "-10min", "--no-pager", "-o", "cat",
                       "-g", r"NVRM: Xid.*: 79,|fallen off the bus"], timeout=20)
    if rc2 == 0 and xid.strip():
        gok = False
    rc, apps_out, _ = run([bin_path(cfg, "nvidia-smi"), "--query-compute-apps=pid,process_name",
                           "--format=csv,noheader"], timeout=20)
    apps = []
    for line in apps_out.splitlines():
        if "," in line:
            pid, name = line.split(",", 1)
            apps.append({"pid": pid.strip(), "name": name.strip()})
    queue = ""
    for q in cfg.get("gpu_queue", ["/home/opone/lab-notes/gpu-queue.md", "/home/opone/oss/rig/gpu-queue.md"]):
        try:
            queue += Path(q).read_text()
        except OSError:
            pass
    rc, out, _ = run(["pgrep", "-x", "apt|apt-get|dpkg|unattended-upgr|aptitude"], timeout=10)
    from . import pause
    du = shutil.disk_usage("/")
    return {"net_ok": nm and ts, "gpu_ok": gok, "disk_pct": 100 * du.used / du.total,
            "paused": "rig" in pause.active(Path(cfg["root"]) / "pause", t),
            "active_login": active_login(_sessions(cfg, t), t),
            "foreign_gpu_job": foreign_gpu_job(apps, queue) if gok else False,
            "upgrade_running": rc == 0,
            "bootloop": BootLog(cfg.get("root_state", ROOT_STATE)).tripped()}


def _prune(cfg):
    """Only derm's own run folders and traces, never anything of Tony's."""
    cutoff = time.time() - 7 * 86400
    for sub in ("runs", "traces"):
        d = Path(cfg["root"]) / sub
        if not d.is_dir():
            continue
        for p in d.iterdir():
            if p.is_dir() and not p.is_symlink() and p.stat().st_mtime < cutoff:
                shutil.rmtree(p, ignore_errors=True)


def act(cfg, acts, alert):
    rs = Path(cfg.get("root_state", ROOT_STATE))
    for a in acts:
        journal("auto-recover: " + a)
        kind, _, what = a.partition(":")
        if kind == "restart":
            run([bin_path(cfg, "systemctl"), "restart", what + ".service"], timeout=120)
        elif kind == "stop":
            run(["pkill", "-TERM", "-f", "llama-swap"], timeout=10)
            run(["pkill", "-TERM", "-x", "llama-server"], timeout=10)
        elif kind == "prune":
            _prune(cfg)
        elif kind == "alert":
            lines = {"disk-full": "rig disk over 95% after pruning derm's old runs; nothing rebooted",
                     "reboot-held:paused": "rig needs a reboot (network or GPU) but is paused; held",
                     "reboot-held:active_login": "rig needs a reboot (network or GPU) but someone is using it; held",
                     "reboot-held:foreign_gpu_job": "rig needs a reboot but a GPU job of yours runs; held",
                     "reboot-held:bootloop": "rig needs a reboot but the boot-loop guard is set; held"}
            alert(what, lines.get(what, "rig: " + what))
        elif kind == "reboot":
            write_json(rs / "last-reboot.json", {"at": iso(now()), "reason": what})
            alert("reboot-" + what, "rig rebooting itself: %s down past its wait" % what)
            run([bin_path(cfg, "systemctl"), "reboot"], timeout=60)


def check(cfg, alert):
    rs = Path(cfg.get("root_state", ROOT_STATE))
    st = read_json(rs / "recover.json", {}) or {}
    acts = decide(observe(cfg), st, now())
    write_json(rs / "recover.json", st)
    act(cfg, acts, alert)
    return acts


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
    planned = read_json(rs / "last-reboot.json")
    if planned:
        (rs / "last-reboot.json").unlink()
        cause, clean = "auto-recover: " + planned.get("reason", "?"), True
    else:
        cause = boot_cause(tail if rc == 0 else "", bootstatus, new)
        clean = cause == "clean"
    tripped = BootLog(rs).record(t, clean, cause)
    rid = ""
    try:
        rid = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        pass
    from .scrub import scrub_text
    last = [scrub_text(x, [])[0][:160] for x in tail.splitlines()[-8:]]
    report = {"bootId": rid, "at": iso(t), "unplanned": not clean, "cause": cause, "prevTail": last}
    write_json(rs / "boot-report.json", report)
    os.chmod(rs / "boot-report.json", 0o644)
    if tripped:
        alert("bootloop", "rig: more than 3 unplanned boots in an hour; derm's timers stopped until "
              "'sudo auto-resume rig'", priority="high")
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

