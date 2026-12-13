"""auto-watch (plan 3.2): the rig's 5-minute check (15 until Tony, 4 Dec 18:35). It runs whatever the
state, a usage limit included; reads state.json, the VM results, the driver's
heartbeat, the pauses, health and open limits; fires the driver when, and only
when, a rule below holds; writes heartbeat/rig.json. No model is asked."""

import hashlib
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from . import limits, pause, state
from .budget import Budget
from .common import (LinkError, SecretError, commit_push, ensure_results, iso, journal, load_cfg, local_time, now,  # noqa: F401
                     parse_iso, read_json, read_secret, sync, write_json)

load_cfg = load_cfg
STALE_LEAD = timedelta(minutes=90)
NO_SESSION = timedelta(minutes=30)
PROBE_WAIT = timedelta(minutes=30)
FAIL_ALERT_AFTER = 3
FAIL_ALERT_TIME = timedelta(hours=2)


@dataclass
class Decision:
    fire: bool
    reason: str = ""
    key: str = ""
    text: str = ""


@dataclass
class FireResult:
    status: int
    session_url: str = ""
    limited: bool = False
    retry_after: int = 0
    error: str = ""


def _key(reason, st, extra=""):
    h = hashlib.sha256(json.dumps(st, sort_keys=True).encode() + extra.encode()).hexdigest()[:16]
    return reason + ":" + h


def decide(c):
    """The fire rules (3.2 step 2 and 3), on plain data."""
    t = parse_iso(c["now"])
    st = c["state"]
    waits = st.get("waitsFor", [])
    if "driver" in c["paused"] or not c["budget_ok"]:
        return Decision(False, "held")
    if "driver" in c["open_limits"]:
        return Decision(False, "limit:driver")
    if st.get("status") == "waiting" and any(w.startswith("tony:") for w in waits):
        return Decision(False, "tony")
    step, nxt = st.get("step", "?"), st.get("next") or "-"
    if "driver" in c["cleared_limits"]:
        d = Decision(True, "limit-cleared", _key("limit-cleared", st, c["now"]))
        d.text = "resume after a usage limit: %s (%s)" % (step, st.get("status"))
        return d
    d = Decision(False, "nothing")
    if st.get("status") == "done" and st.get("next"):
        d = Decision(True, "done", _key("done", st), "done: %s -> %s" % (step, nxt))
    elif st.get("status") == "waiting":
        ok = True
        for w in waits:
            kind, _, val = w.partition(":")
            if kind == "vm":
                r = c["vm_results"].get(val)
                ok = ok and bool(r and r.get("done") and r.get("triaged"))
            elif kind == "ci":
                ok = ok and c["ci"].get(val) == "completed"
            elif kind == "limit":
                ok = ok and val.partition(":")[0] not in c["open_limits"]
        if ok:
            d = Decision(True, "waits-met", _key("waits-met", st), "waits met: %s, next %s" % (step, nxt))
    elif st.get("status") == "running":
        hb = (c.get("driver_hb") or {}).get("updated")
        if not hb or t - parse_iso(hb) > STALE_LEAD:
            d = Decision(True, "stale-lead", _key("stale-lead", st, hb or ""),
                         "resume: the lead of %s has no heartbeat for 90 minutes" % step)
    if d.fire and d.key in c["fired"]:
        # A 200 whose session never wrote its heartbeat (it died before it
        # started its work) gets one more fire after 30 minutes (the review's
        # finding 16); the retry has its own key, so it is fired once.
        lf = c.get("last_fire") or {}
        hb = (c.get("driver_hb") or {}).get("updated")
        retry = d.key + "#retry"
        if (lf.get("key") == d.key and lf.get("at") and t - parse_iso(lf["at"]) >= NO_SESSION
                and (not hb or parse_iso(hb) < parse_iso(lf["at"])) and retry not in c["fired"]):
            return Decision(True, "no-session", retry, "again (the last fire started no session): " + d.text)
        return Decision(False, "fired")
    return d


def fire(cfg, text):
    token = read_secret(cfg, "fire-token")
    url = cfg["fire_url"].format(trigger=cfg["trigger_id"])
    body = json.dumps({"text": text[:4000]}).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": "Bearer " + token,
        "anthropic-version": "2023-06-01",
        "anthropic-beta": "experimental-cc-routine-2026-04-01",
        "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            out = json.loads(r.read())
            return FireResult(r.status, out.get("claude_code_session_url", ""))
    except urllib.error.HTTPError as e:
        ra = e.headers.get("Retry-After") if e.headers else None
        try:
            ra = int(ra) if ra else 0
        except ValueError:
            ra = 0
        return FireResult(e.code, limited=(e.code == 429), retry_after=ra, error="http %d" % e.code)
    except (urllib.error.URLError, OSError) as e:
        return FireResult(0, error="unreachable: %s" % getattr(e, "reason", e))


def _ci_status(cfg, sha):
    if not cfg.get("ci_api"):
        return "unknown"
    try:
        with urllib.request.urlopen(cfg["ci_api"].format(sha=sha), timeout=20) as r:
            runs = json.loads(r.read()).get("check_runs", [])
    except Exception:
        return "unknown"
    if runs and all(x.get("status") == "completed" for x in runs):
        return "completed"
    return "pending"


def _vm_results(repo, waits):
    out = {}
    for w in waits:
        if not w.startswith("vm:"):
            continue
        rid = w[3:]
        res = read_json(Path(repo) / "results" / rid / "result.json")
        if not res:
            continue
        failed = [s for s, v in res.get("steps", {}).items() if v.get("result") == "fail"]
        triaged = all((Path(repo) / "results" / rid / "triage" / (s + ".json")).exists() for s in failed)
        out[rid] = {"done": res.get("status") in ("done", "refused", "error"), "triaged": triaged}
    return out


def _default_alert(key, line, priority="default", clear=False):
    from . import alert
    return alert.send(key, line, priority, clear)


def _make_probe(cfg, store, hb_path, vm_probed=None):
    def probe(kind):
        t = now()
        if kind == "driver":
            rec = store.get("driver") or {}
            fired = rec.get("probeFired")
            hb = read_json(hb_path, {}) or {}
            if fired and hb.get("updated") and parse_iso(hb["updated"]) > parse_iso(fired):
                return True
            if fired and t - parse_iso(fired) < PROBE_WAIT:
                return False
            # A probe fire is a fire: counted, and held past the day's cap (the
            # review's finding 15).
            b = Budget(cfg)
            if not b.allow("fires"):
                return False
            r = fire(cfg, "resume after a usage limit (probe)")
            b.add("fires")
            if r.status == 200:
                store.set("driver", "probeFired", iso(t))
            return False
        if vm_probed is not None:
            # Probed by main, outside the results lock; None: not this check.
            return vm_probed.get(kind)
        from . import worker
        return worker.probe(cfg, kind)
    return probe


def run_check(cfg, health=None, alert=None, probe=None, vm_probed=None):
    t = now()
    root = Path(cfg["root"])
    repo = Path(cfg["results"])
    alert = alert or _default_alert
    local = read_json(root / "watch.json", {}) or {}
    try:
        ensure_results(cfg)
        sync(repo, cfg)
        github_ok = True
    except LinkError:
        # Review W-1: the wall said it, and alerted once; nothing else this
        # check touches the clone or fires on it.
        return None
    except Exception:
        github_ok = False
    # Review A-1: with no sync this check, the tree is the one the last run
    # left, unwalled: no state, no driver heartbeat, no limit release, no VM
    # results are read from it, and nothing fires; the rig's own checks and
    # alerts below still run.
    blocked = {"step": "?", "status": "blocked", "waitsFor": [], "next": None}
    if github_ok:
        try:
            st = state.read(repo)
        except (OSError, ValueError):
            st = None
        errs = state.validate(st) if isinstance(st, dict) else ["not JSON"]
        if errs:
            # A state no rule can read fires nothing, and the heartbeat, the limit
            # probes and the alert still run (the review's finding 12).
            alert("state-bad", "derm state.json cannot be read (%s); no fire until it is fixed" % ", ".join(errs)[:120])
            st = dict(blocked)
    else:
        st = dict(blocked)
    hb_path = repo / "heartbeat" / "driver.json"
    driver_hb = read_json(hb_path) if github_ok else None
    paused = pause.active(pause.folder(cfg), t)
    budget = Budget(cfg)
    checks = health(cfg) if health else []

    store = limits.Store(root / "limits.json")
    # Review W16-1: the store's half on every check, so main's VM probe is
    # recorded and the 12-hour alert goes; the driver probe (it reads the
    # clone's heartbeat and fires) and the release wait for GitHub.
    lim = limits.check_store(cfg, store, probe or _make_probe(cfg, store, hb_path, vm_probed), now=t, paused=paused,
                             alert=alert, driver=github_ok)
    if github_ok:
        limits.release_held(cfg, store)

    # The open limits in state.json's waits, so the driver sees them.
    want = store.wait_items()
    have = [w for w in st["waitsFor"] if w.startswith("limit:")]
    if github_ok and sorted(want) != sorted(have):
        try:
            state.update_waits(repo, add=[w for w in want if w not in have],
                               remove=[w for w in have if w not in want], message="limits")
            st = state.read(repo)
        except Exception as e:
            journal("could not update waits: %s" % e)

    ci = {w[3:]: _ci_status(cfg, w[3:]) for w in st["waitsFor"] if w.startswith("ci:")}
    ctx = {"now": iso(t), "state": st, "driver_hb": driver_hb,
           "vm_results": _vm_results(repo, st["waitsFor"]) if github_ok else {},
           "ci": ci, "open_limits": store.kinds(), "cleared_limits": lim["cleared"], "paused": paused,
           "budget_ok": budget.allow("fires"), "fired": local.get("fired", []),
           "last_fire": local.get("lastFire")}
    d = decide(ctx)
    last_fire = local.get("lastFire")
    if d.fire:
        try:
            r = fire(cfg, d.text)
        except SecretError as e:
            r = FireResult(0, error=str(e))
        budget.add("fires")
        if r.status == 200:
            local.setdefault("fired", []).append(d.key)
            local["fired"] = local["fired"][-200:]
            local["fails"] = {}
            last_fire = {"at": iso(t), "reason": d.reason, "session": r.session_url, "key": d.key}
            local["lastFire"] = last_fire
            journal("fired: %s (%s)" % (d.reason, r.session_url))
        elif r.limited:
            store.open("driver", t + timedelta(seconds=max(r.retry_after, 900)), t)
            journal("fire limited: retry after %ds" % r.retry_after)
        else:
            fails = local.get("fails") or {"count": 0, "since": iso(t)}
            fails["count"] += 1
            fails["last"] = r.error or str(r.status)
            local["fails"] = fails
            journal("fire failed: %s" % fails["last"])
            if fails["count"] >= FAIL_ALERT_AFTER or t - parse_iso(fails["since"]) >= FAIL_ALERT_TIME:
                code = "status %d" % r.status if r.status else (r.error or "no answer")
                alert("fire-failing", "derm driver will not start: %d failed fires, %s" % (fails["count"], code))
    else:
        journal("no fire: %s" % d.reason)
    unp = read_json(root / "unpushed.json")
    if unp and t - parse_iso(unp["since"]) > timedelta(hours=1):
        alert("unpushed", "derm results: commits on the rig not pushed since %s" % local_time(cfg, unp["since"]))
    stuck = read_json(root / "stuck.json")
    if stuck and stuck.get("ref") not in local.get("stuckSaid", []):
        alert("stuck", "derm results: a local commit conflicted and was set aside at %s" % stuck.get("ref"))
        local.setdefault("stuckSaid", []).append(stuck.get("ref"))
        local["stuckSaid"] = local["stuckSaid"][-20:]
    # The VM's kernel against the rig's: one alert per pair of versions (Tony,
    # 3 Dec 16:15); the worker holds kernel steps until they match.
    from .health import kernel_mismatch
    mm = kernel_mismatch(cfg)
    if mm:
        key = "kernel-%s-%s" % mm
        if key not in local.get("kernelSaid", []):
            line = ("derm VM kernel %s, rig %s: kernel steps held. Rebuild: sudo bash scripts/auto/rig-setup.sh "
                    "--rebuild-vm" % (mm[1][:40], mm[0][:40]))
            if alert(key, line, priority="high") is not False:
                local.setdefault("kernelSaid", []).append(key)
                local["kernelSaid"] = local["kernelSaid"][-20:]
    # 3.8 row 1: a `mac:` item waits and the Mac is offline on the tailnet:
    # Tony is told once per item, and once when the Mac is back.
    mac_ok = next((c["ok"] for c in checks if c.get("name") == "mac"), None)
    said = local.setdefault("macSaid", [])
    for m in [w[4:] for w in st.get("waitsFor", []) if w.startswith("mac:")]:
        if mac_ok is False and m not in said:
            if alert("mac-" + m, "derm: %s waits on the Mac, and the Mac is offline on the tailnet" % m[:60]) is not False:
                said.append(m)
    if mac_ok is True:
        for m in list(said):
            if alert("mac-" + m, "derm: the Mac is back online; %s can run" % m[:60], clear=True) is not False:
                said.remove(m)
    boot = read_json(Path(cfg.get("root_state", "/var/lib/derm-auto-root")) / "boot-report.json")
    # An unplanned boot, and auto-recover's own reboot (recorded as planned so
    # it counts toward no boot loop, and whose alert before the reboot cannot
    # leave while the network is down): each reported once, once sent.
    recovered = str(boot.get("cause", "")).startswith("auto-recover:") if boot else False
    if boot and (boot.get("unplanned") or recovered) and boot.get("bootId") not in local.get("reported", []):
        at = local_time(cfg, boot.get("at"))
        line = "rig rebooted by itself (%s); back %s" % (str(boot.get("cause"))[:80], at)
        if boot.get("panic"):  # the boot record's first panic line from pstore, scrubbed there
            line = (line + ": " + str(boot["panic"]))[:200]
        if alert("boot-" + str(boot.get("bootId")), line) is not False:
            local.setdefault("reported", []).append(boot.get("bootId"))
            local["reported"] = local["reported"][-20:]
    # 3.8 row 11: the `tony` steps that wait, in one line with the command
    # that starts them; the alerter sends it at most once per 6 hours.
    try:
        from . import tony
        if github_ok:
            tony.alert_waiting(cfg, repo, alert)
    except Exception as e:  # noqa: BLE001 - the check, heartbeat and fires still run
        journal("tony steps: %s" % e)
    write_json(root / "watch.json", local)

    hb = {"updated": iso(t), "health": {c["name"]: c["ok"] for c in checks},
          "healthDetail": {c["name"]: c["detail"] for c in checks},
          "limits": {k: store.get(k) for k in store.kinds()}, "paused": pause.records(pause.folder(cfg), t),
          "lastFire": last_fire, "decision": d.reason, "budget": budget.summary(),
          "boot": boot}
    if github_ok:
        write_json(repo / "heartbeat" / "rig.json", hb)
        try:
            commit_push(repo, cfg, "heartbeat: rig " + iso(t))
        except Exception as e:
            journal("heartbeat push failed: %s" % e)
    return d


def main(argv):
    from . import health
    from .common import results_lock
    cfg = load_cfg()
    vm_probed = probe_one_vm(cfg)
    with results_lock(cfg):
        run_check(cfg, health=health.run_checks, vm_probed=vm_probed)
    return 0


def probe_one_vm(cfg):
    """The one VM limit probe of this check, before the results lock: a probe
    restores and starts the VM, and the CLIs wait on that lock (the
    re-review's finding 2). {kind: passed}, or {} when none is due."""
    from . import worker
    try:
        store = limits.Store(Path(cfg["root"]) / "limits.json")
        due = [k for k in store.due(now()) if k != "driver"]
    except (OSError, ValueError) as e:
        journal("limit probe skipped: %s" % e)
        return {}
    if not due:
        return {}
    try:
        ok = worker.probe(cfg, due[0])
    except Exception as e:  # noqa: BLE001 - the check, heartbeat and fires still run
        journal("limit probe %s failed to run: %s" % (due[0], e))
        return {}
    # None: the worker was running, so not probed (the third review's finding 4).
    return {due[0]: None if ok is None else bool(ok)}
