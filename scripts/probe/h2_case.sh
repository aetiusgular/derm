#!/bin/bash
# Throwaway probe (G2b H2 settling run). Never merged. One case: a
# detached control child (its own session, as Pi's bash tool's
# spawn(..., {detached: true}) makes one), then, once the root script has
# registered both pids with the collector and made "go", 10 spawns of
# /usr/bin/true 0.3 s apart from this process and 10 from the control.
d="$1"
perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' /bin/bash -c 'while [ ! -e "$1/go" ]; do sleep 0.1; done; for i in 1 2 3 4 5 6 7 8 9 10; do /usr/bin/true; sleep 0.3; done' _ "$d" &
echo "$!" >"$d/ctl"
echo "$$" >"$d/pid.new" && mv "$d/pid.new" "$d/pid"
while [ ! -e "$d/go" ]; do sleep 0.1; done
for i in 1 2 3 4 5 6 7 8 9 10; do /usr/bin/true; sleep 0.3; done
wait
