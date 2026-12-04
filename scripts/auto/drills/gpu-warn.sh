#!/bin/bash
# Drill (plan 3.8 row 10): Tony's GPU watchdog warns. Run with sudo:
#   sudo bash scripts/auto/drills/gpu-warn.sh start    the warning on, a Qwen run queued
#   sudo bash scripts/auto/drills/gpu-warn.sh stop     the warning off
# start points derm's config at a drill copy of the watchdog log whose last
# line says WARN (Tony's own watchdog and its log are not touched) and queues
# r05q, a Pi-on-Qwen step: the worker holds it ("GPU watchdog") and the next
# heartbeat shows gpu-watchdog false. stop puts the config back; the held
# run goes back to the queue once llama-swap also answers. No derm alert:
# the watchdog's own alert is Tony's (row 10).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
. "$(dirname "$0")/lib.sh"
KEEP=/etc/derm-auto/undo/vram_log
DRILL=/run/derm-drill-vram.log
setlog() {
	python3 -I -c 'import json,sys; p=sys.argv[1]; c=json.load(open(p)); c["vram_log"]=sys.argv[2]; json.dump(c, open(p, "w"), indent=1)' "$CFG" "$1"
}
case "${1:-}" in
start)
	[ -e "$KEEP" ] && { echo "a drill is already on; stop it first" >&2; exit 1; }
	python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("vram_log", "/var/log/vram-watchdog.log"))' "$CFG" >"$KEEP"
	printf '%s vram=96 WARN core,power=80,280.0 (derm drill)\n' "$(date -Iseconds)" >"$DRILL"
	chmod 0644 "$DRILL"
	setlog "$DRILL"
	queue "r-$(date -u +%Y%m%d)-$(date -u +%H%M)" r05q
	echo "warning on; within 15 minutes: the run held, gpu-watchdog false in heartbeat/rig.json"
	;;
stop)
	[ -e "$KEEP" ] || { echo "no drill is on" >&2; exit 1; }
	setlog "$(cat "$KEEP")"
	rm -f "$KEEP" "$DRILL"
	echo "warning off; the held run returns once llama-swap answers too"
	;;
*) echo "usage: gpu-warn.sh start|stop" >&2; exit 2 ;;
esac
sync
