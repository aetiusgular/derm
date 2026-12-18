#!/usr/bin/env python3
# Throwaway probe (G2b H2 settling run). Never merged.
# Per case and per feed, what the feed holds for the case's pid and for its
# detached control: events acting as the pid by kind, its forks, its
# children's execs by image, and the kernel's drops whose SPAN overlaps the
# case's window (never the stamp after a gap: round 3's R3-1). A case is
# "inside a drop" only if its whole window lies inside one gap's span.
#   h2_analyze.py raw  <eslogger.jsonl> <cases>       (gaps from <jsonl>.gaps)
#   h2_analyze.py coll <events.jsonl> <status.log> <cases>
# cases: name pid ctl t0 t1 (epoch seconds)
import json, sys, datetime, collections

def ts(s):
    if not s or s == "None": return None
    s = s.rstrip("Z"); base, _, frac = s.partition(".")
    return datetime.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() + float("0." + (frac or "0")[:6])

def load_cases(p):
    out = []
    for line in open(p):
        x = line.split()
        if len(x) >= 5: out.append((x[0], int(x[1]), int(x[2]), float(x[3]), float(x[4])))
    return out

def norm_raw(path):
    evs = []
    for l in open(path, errors="replace"):
        try: e = json.loads(l)
        except Exception: continue
        p = e.get("process", {}); x = e.get("event", {}); k = next(iter(x), "?")
        r = {"kind": k, "pid": p.get("audit_token", {}).get("pid"), "ppid": p.get("ppid"), "t": ts(e.get("time"))}
        if k == "fork": r["child"] = x["fork"].get("child", {}).get("audit_token", {}).get("pid")
        if k == "exec": r["image"] = x["exec"].get("target", {}).get("executable", {}).get("path")
        evs.append(r)
    gaps = []
    try:
        for l in open(path + ".gaps"):
            a, b, n = l.split()
            gaps.append((ts(a), ts(b), int(n)))
    except FileNotFoundError: pass
    return evs, gaps

def norm_coll(path, status_log):
    evs = []
    for l in open(path, errors="replace"):
        try: e = json.loads(l)
        except Exception: continue
        if "kind" not in e: continue
        d = e.get("detail") or {}
        argv = d.get("argv") or []
        r = {"kind": e["kind"], "pid": e.get("pid"), "ppid": d.get("ppid"), "t": e.get("at", 0) / 1000.0, "chat": e.get("chatId")}
        if e["kind"] == "fork": r["child"] = d.get("child")
        if e["kind"] == "exec": r["image"] = d.get("exe") or d.get("path") or (argv[0] if argv else None)
        evs.append(r)
    gaps = set(); last = None
    for l in open(status_log, errors="replace"):
        l = l.split(" ", 1)[-1]
        try: s = json.loads(l)
        except Exception: continue
        last = s
        for g in s.get("kernelDrops") or []:
            f, t = g.get("fromMs"), g.get("toMs")
            gaps.add((f / 1000.0 if f else None, t / 1000.0 if t else None, g.get("count", 0), g.get("merged", 1)))
    gl = sorted((f, t, n) for f, t, n, m in gaps if m == 1)
    merged = sorted((f, t, n, m) for f, t, n, m in gaps if m != 1)
    return evs, gl, last, merged

def about(evs, pid):
    acting = collections.Counter(); forks = 0; kids = collections.Counter()
    for e in evs:
        if e["pid"] == pid:
            acting[e["kind"]] += 1
            if e["kind"] == "fork": forks += 1
        if e["kind"] == "exec" and e["ppid"] == pid:
            kids[(e.get("image") or "?").rsplit("/", 1)[-1]] += 1
    return dict(acting), forks, dict(kids)

def drops(gaps, t0, t1):
    over = [(f, t, n) for f, t, n in gaps if f is not None and t is not None and f <= t1 and t >= t0]
    inside = [g for g in over if g[0] <= t0 and g[1] >= t1]
    return len(over), sum(n for _, _, n in over), len(inside)

def main():
    mode = sys.argv[1]
    if mode == "raw":
        evs, gaps = norm_raw(sys.argv[2]); cases = load_cases(sys.argv[3]); tag = "raw"
    else:
        evs, gaps, last, merged = norm_coll(sys.argv[2], sys.argv[3]); cases = load_cases(sys.argv[4]); tag = "coll"
        for f, t, n, m in merged:
            if f is None or t is None: continue
            hit = [c[0] for c in cases if f <= c[4] and t >= c[3]]
            if hit: print("H2 coll merged gap (of %d) %.3f..%.3f count %d overlaps %s" % (m, f, t, n, ",".join(hit)))
        if last is not None:
            print("H2 %s last status: eslogger=%s kernelDropped=%s dropped=%s tracked=%s gaps-kept=%d" % (tag, last.get("eslogger"), last.get("kernelDropped"), last.get("dropped"), last.get("tracked"), len(last.get("kernelDrops") or [])))
    print("H2 %s feed: %d events; %d drop gaps, %d dropped" % (tag, len(evs), len(gaps), sum(n for _, _, n in gaps)))
    print("H2 %s | case | pid | acting | forks | child execs | ctl pid | ctl acting | ctl forks | ctl child execs | gaps overlapping window (n, events) | window inside a gap |" % tag)
    for name, pid, ctl, t0, t1 in cases:
        a, f, k = about(evs, pid); ca, cf, ck = about(evs, ctl)
        n, s, inside = drops(gaps, t0, t1)
        print("H2 %s | %s | %d | %s | %d | %s | %d | %s | %d | %s | %d, %d | %s |" % (tag, name, pid, a, f, k, ctl, ca, cf, ck, n, s, "yes" if inside else "no"))
    for f, t, n in gaps:
        if f is None or t is None: continue
        hit = [c[0] for c in cases if f <= c[4] and t >= c[3]]
        if hit: print("H2 %s gap %.3f..%.3f (%.3f s) count %d overlaps %s" % (tag, f, t, t - f, n, ",".join(hit)))

main()
