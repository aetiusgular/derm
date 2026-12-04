#!/bin/bash
# Drill (plan 4.2 S0-6): one real fire on a test transition, and a second
# check that does not fire again. Run with sudo:
#   sudo bash scripts/auto/drills/fire-test.sh
# Sets state.json to a test transition (step s0-6-test done, next
# s0-6-check), runs the watcher twice, and puts state.json back as it was on
# any exit. The fire starts one session of the driver task (T6, T7). About
# 2 minutes.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
. "$(dirname "$0")/lib.sh"
as_auto git -C "$RESULTS" pull -q
SAVED=/etc/derm-auto/undo/state-before-drill.json
install -m 0644 "$RESULTS/state.json" "$SAVED"
restore_state() {
	mapfile -t pairs < <(python3 -I -c 'import json,sys
s = json.load(open(sys.argv[1]))
for k in ("step", "status", "note"):
    print("%s=%s" % (k, s.get(k) or ""))
print("next=%s" % (s.get("next") or "null"))
print("waitsFor=%s" % ",".join(s.get("waitsFor", [])))' "$SAVED")
	as_auto /usr/local/bin/auto-state --repo "$RESULTS" set "${pairs[@]}" --message "drill: state as before"
}
back() { restore_state && echo "state.json put back"; }
trap back EXIT
watch_once() {
	local since
	since="$(date '+%Y-%m-%d %H:%M:%S')"
	systemctl start derm-auto-watch.service
	journalctl -u derm-auto-watch.service --since "$since" --no-pager -o cat | grep -E "fired|no fire|fire failed" || true
}
as_auto /usr/local/bin/auto-state --repo "$RESULTS" set step=s0-6-test status=done next=s0-6-check waitsFor= \
	"note=drill: S0-6 test transition" --message "drill: S0-6 test transition"
echo "first check (expect: fired: done (https://claude.ai/code/session_...)):"
watch_once
echo "second check (expect: no fire: fired):"
watch_once
