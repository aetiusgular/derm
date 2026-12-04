"""auto-health (plan 3.7 row 9): exit codes, times and numbers, no model.
Each check is {name, ok, detail}; a check that cannot run is not ok and says
why, never an exception."""

import json
import os
import shutil
import urllib.request
from datetime import timedelta
from pathlib import Path

from .common import bin_path, load_cfg, now, parse_iso, read_json
from .common import run as sh


def gpu_watchdog(cfg):
    """(clear, detail) from the last line of Tony's GPU watchdog log: WARN,
    KILL or read-fail is not clear, nor a log that cannot be read (3.8 row
    10: derm's Qwen turns wait until it is clear)."""
    try:
        with open(cfg["vram_log"], "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 4096))
            last = f.read().decode("utf-8", "replace").strip().splitlines()[-1]
    except (OSError, IndexError, KeyError):
        return False, "log unreadable"
    return not any(w in last for w in ("KILL", "WARN", "read-fail")), last[:120]


def mac_online(cfg):
    rc, out, _ = sh([bin_path(cfg, "tailscale"), "status", "--json"], timeout=20)
    if rc != 0:
        return None
    try:
        d = json.loads(out)
    except ValueError:
        return None
    for p in (d.get("Peer") or {}).values():
        if p.get("HostName") == cfg["mac_host"]:
            return bool(p.get("Online"))
    return None


def host_kernel():
    return os.uname().release


def vm_kernel(cfg):
    """The kernel the VM was built on, as rig-setup recorded it, or None."""
    try:
        v = Path(cfg["vm_kernel_file"]).read_text().strip()
    except OSError:
        return None
    return v[:64] or None


def kernel_mismatch(cfg):
    """(rig, VM) when the VM's kernel is not the rig's running kernel, the VM's
    as "unknown" when nothing was recorded; None when they match. The VM is
    built on the rig's kernel (tests/vm/provision.sh) and keeps it through a
    kernel update until `rig-setup.sh --rebuild-vm`."""
    rig, vm = host_kernel(), vm_kernel(cfg)
    return None if vm == rig else (rig, vm or "unknown")


def kernel_check(cfg):
    mm = kernel_mismatch(cfg)
    if mm is None:
        return {"name": "vm-kernel", "ok": True, "detail": host_kernel()}
    return {"name": "vm-kernel", "ok": False, "detail": "rig %s, VM %s" % mm}


def _age(path, t):
    rec = read_json(path)
    if not rec or "updated" not in rec:
        return None
    try:
        return t - parse_iso(rec["updated"])
    except ValueError:
        return None


def run_checks(cfg):
    t = now()
    out = []

    def add(name, ok, detail=""):
        out.append({"name": name, "ok": bool(ok), "detail": detail})

    root = Path(cfg["root"])
    du = shutil.disk_usage(root if root.exists() else "/")
    pct = round(100 * du.used / du.total, 1)
    add("disk", pct < 90, "%s%% used" % pct)

    # Through the root helper (derm-auto is not in incus-admin).
    from .worker import HelperVm
    try:
        st = HelperVm(cfg).status()
        add("vm", st in ("Running", "Stopped"), st)
    except Exception as e:  # noqa: BLE001 - a check reports, it does not raise
        add("vm", False, str(e)[:120])

    try:
        with urllib.request.urlopen(cfg["llama_url"].rstrip("/") + "/running", timeout=5) as r:
            running = json.loads(r.read()).get("running", [])
        add("llama-swap", True, ",".join(m.get("model", "?") for m in running) or "idle")
    except Exception:
        add("llama-swap", False, "down")

    m = mac_online(cfg)
    add("mac", m is True, {True: "online", False: "offline", None: "unknown"}[m])

    age = _age(Path(cfg["results"]) / "heartbeat" / "driver.json", t)
    add("driver-heartbeat", age is not None and age <= timedelta(minutes=45),
        "none" if age is None else "%d min" % (age.total_seconds() // 60))

    ok, detail = gpu_watchdog(cfg)
    add("gpu-watchdog", ok, detail)

    lim = read_json(root / "limits.json", {}) or {}
    add("limits", not lim, ",".join(sorted(lim)) or "none")

    boot = read_json(Path(cfg.get("root_state", "/var/lib/derm-auto-root")) / "boot-report.json", {}) or {}
    add("last-boot", not boot.get("unplanned"), boot.get("cause", "unknown"))
    out.append(kernel_check(cfg))
    return out


def run(cfg=None):
    return run_checks(cfg or load_cfg())


def main(argv):
    checks = run_checks(load_cfg())
    for c in checks:
        print("%-17s %-4s %s" % (c["name"], "ok" if c["ok"] else "BAD", c["detail"]))
    return 0 if all(c["ok"] for c in checks) else 1
