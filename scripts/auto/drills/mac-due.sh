#!/bin/bash
# Drill (plan 3.8 row 1): the Mac's milestone is due and the Mac is offline.
#   sudo bash scripts/auto/drills/mac-due.sh start   adds mac:drill-m1 to state.json's waits
#   (turn Tailscale off on the Mac: within 15 minutes one ntfy alert;
#    turn it on again: within 15 minutes the clearing alert)
#   sudo bash scripts/auto/drills/mac-due.sh stop    removes it
# The `tony:` item already in the waits keeps the watcher from firing.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
. "$(dirname "$0")/lib.sh"
as_auto git -C "$RESULTS" pull -q
waits="$(python3 -I -c 'import json,sys; print(",".join(json.load(open(sys.argv[1])).get("waitsFor", [])))' "$RESULTS/state.json")"
case "${1:-}" in
start) case ",$waits," in *,mac:drill-m1,*) echo "already on" ;; *) as_auto /usr/local/bin/auto-state --repo "$RESULTS" set "waitsFor=${waits:+$waits,}mac:drill-m1" --message "drill: a Mac milestone due (3.8 row 1)" ;; esac ;;
stop) new="$(printf '%s' "$waits" | tr ',' '\n' | grep -vx 'mac:drill-m1' | paste -sd, -)"
	as_auto /usr/local/bin/auto-state --repo "$RESULTS" set "waitsFor=$new" --message "drill: the Mac milestone done" ;;
*) echo "usage: mac-due.sh start|stop" >&2; exit 2 ;;
esac
