"""Reads the probe's eslogger capture (probe-sudo-lineage.sh) and prints, per
case, the lineage from the parent shell: which pid execs sudo, which pid
forks the command, the times, and eslogger's delivery delay. Then each
case's events as pruned eslogger JSON (no argv, no environment), which the
collector's own parser takes (macos/activity-collector/src/event.rs), so the
capture can be replayed through its tracker.

usage: python3 -I probe-sudo-lineage.py <es.ts> <cases>
"""

import datetime
import json
import statistics
import sys

SUDO = "/usr/bin/sudo"
COMMAND = "/bin/sleep"


def epoch(s):
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1]
    frac = 0.0
    if "." in s:
        s, f = s.split(".", 1)
        digits = "".join(ch for ch in f if ch.isdigit())
        frac = float("0." + digits) if digits else 0.0
    dt = datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S")
    return dt.replace(tzinfo=datetime.timezone.utc).timestamp() + frac


def path_of(x):
    if not isinstance(x, dict):
        return None
    e = x.get("executable")
    if isinstance(e, dict):
        return e.get("path")
    return None


TOKEN_KEYS = ("pid", "euid", "ruid", "egid", "rgid", "auid", "pidversion")


def prune_proc(p):
    if not isinstance(p, dict):
        return {}
    tok = p.get("audit_token") or {}
    out = {"audit_token": {k: tok[k] for k in TOKEN_KEYS if k in tok}}
    for k in ("ppid", "original_ppid", "group_id", "session_id", "is_platform_binary"):
        if k in p:
            out[k] = p[k]
    path = path_of(p)
    if path is not None:
        out["executable"] = {"path": path}
    return out


def prune(o):
    out = {k: o[k] for k in ("version", "time", "mach_time", "event_type", "global_seq_num", "seq_num") if k in o}
    out["process"] = prune_proc(o.get("process"))
    ev = o.get("event") or {}
    if "fork" in ev:
        out["event"] = {"fork": {"child": prune_proc(ev["fork"].get("child"))}}
    elif "exec" in ev:
        out["event"] = {"exec": {"target": prune_proc(ev["exec"].get("target"))}}
    elif "exit" in ev:
        out["event"] = {"exit": {"stat": ev["exit"].get("stat")}}
    else:
        out["event"] = {}
    return out


def load(path):
    events = []
    with open(path, "r", errors="replace") as f:
        for n, line in enumerate(f):
            sp = line.find(" ")
            if sp < 0:
                continue
            try:
                recv = float(line[:sp])
                o = json.loads(line[sp + 1:])
            except ValueError:
                continue
            ev = o.get("event") or {}
            kind = next((k for k in ("fork", "exec", "exit") if k in ev), None)
            if kind is None:
                continue
            proc = o.get("process") or {}
            tok = proc.get("audit_token") or {}
            try:
                t = epoch(o["time"])
            except (KeyError, ValueError):
                continue
            e = {
                "n": n,
                "kind": kind,
                "pid": tok.get("pid"),
                "euid": tok.get("euid"),
                "ruid": tok.get("ruid"),
                "ppid": proc.get("ppid"),
                "oppid": proc.get("original_ppid"),
                "exe": path_of(proc),
                "t": t,
                "recv": recv,
                "seq": o.get("global_seq_num"),
                "raw": o,
            }
            if kind == "fork":
                child = ev["fork"].get("child") or {}
                e["child"] = (child.get("audit_token") or {}).get("pid")
            elif kind == "exec":
                target = ev["exec"].get("target") or {}
                ttok = target.get("audit_token") or {}
                e["target"] = path_of(target)
                e["teuid"] = ttok.get("euid")
                e["truid"] = ttok.get("ruid")
            events.append(e)
    return events


def ms(x):
    return "%.1f" % (x * 1000.0)


def main():
    events = load(sys.argv[1])
    print("events parsed (fork/exec/exit): %d" % len(events))
    if not events:
        return
    lat = [e["recv"] - e["t"] for e in events]
    lat_sorted = sorted(lat)
    p90 = lat_sorted[int(0.9 * (len(lat_sorted) - 1))]
    print("delivery delay (read time - event time), all events: median %s ms, p90 %s ms, max %s ms, min %s ms"
          % (ms(statistics.median(lat)), ms(p90), ms(max(lat)), ms(min(lat))))
    print("capture: event times %.3f .. %.3f, read times %.3f .. %.3f" % (
        events[0]["t"], events[-1]["t"], events[0]["recv"], events[-1]["recv"]))
    sudo_execs = [e for e in events if e["kind"] == "exec" and e.get("target") == SUDO]
    print("exec of %s seen: %d; pids: %s" % (SUDO, len(sudo_execs), " ".join(str(e["pid"]) for e in sudo_execs[:40])))
    seqs = [e["seq"] for e in events if isinstance(e["seq"], int)]
    gaps = sum(b - a - 1 for a, b in zip(seqs, seqs[1:]) if b > a + 1)
    print("global_seq_num: first %s last %s, missing between them (kernel drops or other event types): %d"
          % (seqs[0] if seqs else None, seqs[-1] if seqs else None, gaps))
    kinds = {}
    for e in events:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    print("by kind: %s" % kinds)
    if len(events) <= 2000:
        print("-- every event (paths only):")
        for e in events:
            print("   EV %s %.3f +%s seq %s %s pid %s ppid %s euid %s exe %s %s" % (
                e["n"], e["t"], ms(e["recv"] - e["t"]), e["seq"], e["kind"], e["pid"], e["ppid"], e["euid"],
                e["exe"], ("child %s" % e.get("child")) if e["kind"] == "fork"
                else ("-> %s" % e.get("target")) if e["kind"] == "exec" else ""))
    cases = []
    with open(sys.argv[2]) as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                start_t = float(parts[2]) if len(parts) >= 3 else None
                cases.append((parts[0], int(parts[1]), start_t))
    summary = []
    for name, parent, start_t in cases:
        start = next((i for i, e in enumerate(events) if e["pid"] == parent), None)
        print("\n-- case %s, parent shell pid %d" % (name, parent))
        anchor = parent
        if start is None:
            # The parent is not in the capture: start from the first exec
            # of sudo after the case started.
            start = next((i for i, e in enumerate(events) if start_t is not None and e["t"] >= start_t
                          and e["kind"] == "exec" and e.get("target") == SUDO), None)
            if start is None:
                print("   no event from the parent pid, and no exec of sudo after the case's start")
                continue
            anchor = events[start]["pid"]
            print("   no event from the parent pid; starting from sudo's exec (pid %s)" % anchor)
        live = {anchor}
        seen = []
        forked_by = {}
        for e in events[start:]:
            if e["pid"] not in live:
                continue
            seen.append(e)
            if e["kind"] == "fork" and e.get("child") is not None:
                live.add(e["child"])
                forked_by[e["child"]] = e
            elif e["kind"] == "exit":
                live.discard(e["pid"])
                if not live:
                    break
        t_first = seen[0]["t"]
        for e in seen:
            extra = ""
            if e["kind"] == "fork":
                extra = "child %s" % e.get("child")
            elif e["kind"] == "exec":
                extra = "-> %s (target euid %s ruid %s)" % (e.get("target"), e.get("teuid"), e.get("truid"))
            print("   +%8s ms  delay %6s ms  %-4s pid %-6s ppid %-6s oppid %-6s euid %-4s ruid %-4s exe %s %s"
                  % (ms(e["t"] - t_first), ms(e["recv"] - e["t"]), e["kind"], e["pid"], e["ppid"], e["oppid"],
                     e["euid"], e["ruid"], e["exe"], extra))
        sudo_exec = next((e for e in seen if e["kind"] == "exec" and e.get("target") == SUDO), None)
        cmd_exec = next((e for e in seen if e["kind"] == "exec" and e.get("target") == COMMAND), None)
        if sudo_exec is None:
            print("   RESULT: no exec of %s seen" % SUDO)
            continue
        s = sudo_exec["pid"]
        spawn = forked_by.get(s)
        sudo_forks = [e for e in seen if e["kind"] == "fork" and e["pid"] == s]
        first = sudo_forks[0] if sudo_forks else None
        line = "   RESULT: sudo pid %s" % s
        if spawn is not None:
            line += "; spawned by %s's fork at +%s ms" % (spawn["pid"], ms(spawn["t"] - t_first))
        if first is not None:
            line += ("; sudo's first fork (child %s) at %s ms after sudo's exec, read %s ms after the exec"
                     % (first.get("child"), ms(first["t"] - sudo_exec["t"]), ms(first["recv"] - sudo_exec["t"])))
            if spawn is not None:
                line += ", %s ms after the spawning fork" % ms(first["recv"] - spawn["t"])
        else:
            line += "; sudo forked nothing (exec in place?)"
        print(line)
        shape = "?"
        if cmd_exec is not None:
            c = cmd_exec["pid"]
            if c == s:
                shape = "in place (sudo's own pid execs the command)"
            else:
                f = forked_by.get(c)
                fp = f["pid"] if f else None
                if fp == s:
                    shape = "sudo forks the command (no pty)"
                elif fp is not None and forked_by.get(fp) is not None and forked_by[fp]["pid"] == s:
                    execd = any(e["kind"] == "exec" and e["pid"] == fp for e in seen)
                    shape = "a child of sudo (pid %s, %s) forks the command (pty monitor)" % (
                        fp, "exec'd" if execd else "never exec'd, still sudo's image")
                else:
                    shape = "command forked by %s" % fp
            print("   RESULT: command pid %s (euid %s ruid %s) exec'd at %s ms after sudo's exec: %s"
                  % (c, cmd_exec.get("teuid"), cmd_exec.get("truid"), ms(cmd_exec["t"] - sudo_exec["t"]), shape))
        summary.append((name, shape,
                        ms(first["t"] - sudo_exec["t"]) if first else "-",
                        ms(first["recv"] - spawn["t"]) if (first and spawn) else "-"))
        for e in seen:
            print("RAW %s %.6f %s" % (name, e["recv"], json.dumps(prune(e["raw"]), separators=(",", ":"))))
    print("\n== summary: case | shape | sudo exec -> sudo's first fork (event time) | spawn -> that fork read")
    for row in summary:
        print("   %s | %s | %s ms | %s ms" % row)


if __name__ == "__main__":
    main()
