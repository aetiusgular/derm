#!/usr/bin/env python3
# Throwaway probe (G2b H2 settling run). Never merged. Drains eslogger's
# stdout line by line and writes each line at once (round 4/5's fault was
# output lost in a buffer at the capture's stop). Places each kernel drop
# by its span, as the collector does (PROTOCOL.md "kernelDrops" fromMs/toMs;
# seq.rs): a gap in the top-level global_seq_num lies between the event
# time of the line before it and the line after it. Ends at eslogger's EOF.
import json, sys
out = open(sys.argv[1], "w", buffering=1)
gaps = open(sys.argv[1] + ".gaps", "w", buffering=1)
last = None; last_t = None; dropped = 0; lines = 0
for line in sys.stdin:
    lines += 1
    out.write(line)
    try:
        e = json.loads(line); g = e.get("global_seq_num"); t = e.get("time")
    except Exception:
        continue
    if isinstance(g, int):
        if last is not None and g > last + 1:
            dropped += g - last - 1
            gaps.write("%s %s %d\n" % (last_t, t, g - last - 1))
        last = g; last_t = t
out.close(); gaps.close()
with open(sys.argv[1] + ".summary", "w") as f:
    f.write("lines=%d kernelDropped=%d\n" % (lines, dropped))
