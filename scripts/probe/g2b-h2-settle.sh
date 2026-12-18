#!/bin/bash
# Throwaway probe: G2b stage 3, P-E item 1, H2's settling run (PiD 6.4,
# R3-2's four conditions). Never merged; never run it on a person's Mac.
#   sudo DERM_H2_COLLECTOR=.. DERM_H2_DAEMON=.. DERM_H2_NODE=.. scripts/probe/g2b-h2-settle.sh
# Three feeds over the same case windows:
#   coll: derm's own collector, installed by `derm-daemon collector-plan`'s
#         terminal route (launchctl bootstrap system from the plist), read
#         through its status (kernelDrops spans) and events;
#   A:    eslogger started by this script with no new process group (as
#         rounds 2 to 7 started theirs);
#   B:    eslogger started in its own session (setsid).
# eslogger(1): "eslogger automatically suppresses events for all processes
# that are part of its process group". A and B split that rule from drops.
# Written for /bin/bash 3.2.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || { echo "run as root on macOS" >&2; exit 2; }
P="${SUDO_USER:-}"; { [ -n "$P" ] && [ "$P" != root ]; } || { echo "no person" >&2; exit 2; }
for v in DERM_H2_COLLECTOR DERM_H2_DAEMON DERM_H2_NODE; do eval "f=\${$v:-}"; [ -x "$f" ] || { echo "$v" >&2; exit 2; }; done
HERE="$(cd "$(dirname "$0")" && pwd)"
S=/private/tmp/derm-h2 LABEL=io.github.aetiusgular.derm.activity-collector
[ -e "$S" ] && { echo "$S exists" >&2; exit 2; }
[ -e "/Library/LaunchDaemons/$LABEL.plist" ] && { echo "a collector plist is already installed" >&2; exit 2; }
install -d -o root -g wheel -m 0755 "$S" "$S/peer" "$S/cases"
PEER="$S/peer/derm-daemon"
POLL=""
cleanup() {
	set +e
	[ -n "$POLL" ] && kill "$POLL" 2>/dev/null
	pkill -INT -x eslogger 2>/dev/null
	launchctl bootout "system/$LABEL" 2>/dev/null
	rm -f "/Library/LaunchDaemons/$LABEL.plist" "/Library/PrivilegedHelperTools/$LABEL"
}
trap cleanup EXIT
alive() { local s; s="$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' ')"; [ -n "$s" ] && [ "${s#Z}" = "$s" ]; }
tnow() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
echo "H2 image: $(sw_vers -productVersion) ($(sw_vers -buildVersion)) $(uname -m); node $("$DERM_H2_NODE" --version); SIP: $(csrutil status 2>&1 | head -1)"
echo "== eslogger(1) at this version, on process groups and Full Disk Access"
man eslogger 2>/dev/null | col -b | tr -s ' \n' ' ' | grep -o -i -E '[^.]*process group[^.]*\.|[^.]*launch daemon[^.]*\.' | sed 's/^/H2 man: /'

echo "== the collector, by derm-daemon collector-plan's terminal route"
cc -O0 -o "$S/h2_peer" "$HERE/h2_peer.c" || exit 1
# Round 1 (run 50394874248, xcode-27): the image has no
# /Library/PrivilegedHelperTools, so the plan's first install failed. A Mac
# has it; the probe makes it as a Mac has it (root:wheel 0755) and says so.
for f in /Library/PrivilegedHelperTools /Library/LaunchDaemons; do
	if [ -d "$f" ]; then echo "H2 $f: $(stat -f '%Su:%Sg %Lp' "$f")"; else install -d -o root -g wheel -m 0755 "$f" && echo "H2 $f: absent on this image; made root:wheel 0755"; fi
done
install -o root -g wheel -m 0755 "$DERM_H2_DAEMON" "$PEER"
install -o root -g wheel -m 0755 "$DERM_H2_COLLECTOR" "$S/collector"
( cd "$S" && HOME=/var/root "$PEER" collector-plan --binary "$S/collector" ) >"$S/plan.json" 2>"$S/plan.err" || { echo "H2 collector-plan failed: $(cat "$S/plan.err")"; exit 1; }
/usr/bin/python3 -I -c 'import json,sys; p=json.load(open(sys.argv[1])); print("H2 plan route=%s daemon=%s" % (p.get("route"), p.get("daemonPath", p.get("daemon_path")))); [print("H2 plan plist: "+l) for l in p["plist"].splitlines() if "string" in l]' "$S/plan.json"
/usr/bin/python3 -I -c 'import json,sys; [print(c) for c in json.load(open(sys.argv[1]))["commands"]]' "$S/plan.json" >"$S/plan.cmds"
n=0; while IFS= read -r c; do n=$((n+1)); o="$(/bin/sh -c "$c" 2>&1)"; echo "H2 plan command $n exit $? ${o:+out: $(echo "$o" | head -3 | tr '\n' ' ')}"; done <"$S/plan.cmds"
# The plist's --dev-peer-path is the plan's peer (this derm-daemon copy).
# The probe's own client takes that path, so the collector accepts it.
install -o root -g wheel -m 0755 "$S/h2_peer" "$PEER"
grep -c -- "--dev-peer-path" "/Library/LaunchDaemons/$LABEL.plist" | sed 's/^/H2 plist dev-peer-path lines: /'
launchctl print "system/$LABEL" 2>&1 | grep -E '^[[:space:]]*(state|pid|last exit code|program|runs) =' | sed 's/^ */H2 launchd: /'
sleep 6
"$PEER" status >"$S/status0" 2>&1; echo "H2 collector status at start: $(cut -c1-700 "$S/status0")"
COLL_OK=0; grep -q '"eslogger":"running"' "$S/status0" && COLL_OK=1
ps -axo pid,ppid,pgid,user,comm | awk -v l="$LABEL" '$5 ~ /eslogger|activity-collector/' | sed 's/^/H2 ps: /'
echo "H2 collector eslogger running: $COLL_OK"
if [ "$COLL_OK" = 0 ]; then
	sleep 10; "$PEER" status >"$S/status1" 2>&1; echo "H2 collector status after 16 s: $(cut -c1-700 "$S/status1")"
	log show --last 2m --style compact --predicate 'process == "eslogger" OR eventMessage CONTAINS "eslogger" OR eventMessage CONTAINS "activity-collector"' 2>/dev/null | grep -v -i 'mdworker' | tail -15 | cut -c1-300 | sed 's/^/H2 log: /'
fi
( while :; do printf '%s ' "$(tnow)"; "$PEER" status 2>&1 | tr -d '\n'; echo; sleep 0.5; done ) >"$S/status.log" 2>&1 &
POLL=$!

echo "== feeds A (this script's process group) and B (its own session)"
( perl -e '$SIG{INT}="DEFAULT"; exec @ARGV' eslogger exec fork exit 2>"$S/esA.err" | /usr/bin/python3 -I "$HERE/h2_reader.py" "$S/esA.jsonl" ) &
perl -MPOSIX -e 'POSIX::setsid(); $SIG{INT}="DEFAULT"; exec @ARGV' /bin/sh -c 'exec 2>"$1/esB.err"; /usr/bin/eslogger exec fork exit | /usr/bin/python3 -I "$2/h2_reader.py" "$1/esB.jsonl"' _ "$S" "$HERE" &
sleep 5
echo "H2 script pid=$$ pgid=$(ps -o pgid= -p $$ | tr -d ' ')"
ps -axo pid,ppid,pgid,user,comm | awk '$5 ~ /eslogger/' | sed 's/^/H2 ps eslogger: /'

: >"$S/cases.txt"
run_case() { # name, then the command that takes the case folder last
	local name="$1"; shift
	local d="$S/cases/$name" i pid ctl t0 t1
	install -d -m 0777 "$d"
	"$@" "$d" >"$d/out" 2>&1 &
	for i in $(seq 1 100); do [ -s "$d/pid" ] && [ -s "$d/ctl" ] && break; sleep 0.1; done
	pid="$(tr -d ' \n' <"$d/pid" 2>/dev/null)"; ctl="$(tr -d ' \n' <"$d/ctl" 2>/dev/null)"
	[ -n "$pid" ] && [ -n "$ctl" ] || { echo "H2 case $name did not start: $(head -c 300 "$d/out")"; return; }
	ps -o pid=,ppid=,pgid=,user=,comm= -p "$pid,$ctl" | sed "s/^/H2 case $name proc: /"
	if [ "$COLL_OK" = 1 ]; then
		echo "H2 case $name register: $("$PEER" register "$pid" "case-$name" 2>&1 | tr -d '\n') $("$PEER" register "$ctl" "ctl-$name" 2>&1 | tr -d '\n')"
	fi
	sleep 1
	t0=$(tnow); touch "$d/go"
	for i in $(seq 1 300); do alive "$pid" || alive "$ctl" || break; sleep 0.1; done
	t1=$(tnow)
	echo "$name $pid $ctl $t0 $t1" >>"$S/cases.txt"
	echo "H2 case $name pid=$pid ctl=$ctl window $t0..$t1"
	sleep 10
}
sleep 5
run_case bash-runner sudo -n -u "$P" /bin/bash "$HERE/h2_case.sh"
run_case node-runner sudo -n -u "$P" "$DERM_H2_NODE" "$HERE/h2_case.cjs"
run_case node-runner-plain-sandbox sudo -n -u "$P" /usr/bin/sandbox-exec -p '(version 1)(allow default)' "$DERM_H2_NODE" "$HERE/h2_case.cjs"
run_case bash-root /bin/bash "$HERE/h2_case.sh"
run_case bash-root-own-session perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' /bin/bash "$HERE/h2_case.sh"

sleep 3
pkill -INT -x eslogger
for i in $(seq 1 30); do pgrep -f h2_reader.py >/dev/null || break; sleep 1; done
pgrep -f h2_reader.py >/dev/null && { echo "H2 a reader did not end; SIGTERM"; pkill -TERM -f h2_reader.py; }
echo "H2 feed A: $(cat "$S/esA.jsonl.summary" 2>&1) err: $(head -c 200 "$S/esA.err" | tr '\n' ' ')"
echo "H2 feed B: $(cat "$S/esB.jsonl.summary" 2>&1) err: $(head -c 200 "$S/esB.err" | tr '\n' ' ')"
# Round 2 (run 50396276630, xcode-27): the collector's log held the first
# cases whole and the last ones not yet (tracked 6 at the end): its ingest
# ran behind eslogger. Wait until every registered root's exit is logged
# (tracked 0), at most 300 s, and say how long that took.
t9=$(tnow)
if [ "$COLL_OK" = 1 ]; then
	for i in $(seq 1 150); do tr="$("$PEER" status 2>/dev/null | sed -n 's/.*"tracked":\([0-9]*\).*/\1/p')"; [ "$tr" = 0 ] && break; sleep 2; done
	echo "H2 collector tracked=${tr:-?} after waiting $(perl -e "printf '%.1f', $(tnow) - $t9") s from the last case's end"
fi
sleep 4
"$PEER" status >"$S/status9" 2>&1; echo "H2 collector status at end: $(cut -c1-1500 "$S/status9")"
kill "$POLL" 2>/dev/null; POLL=""
since=$(awk 'NR==1{printf "%d", ($4-60)*1000}' "$S/cases.txt"); until=$(( $(date +%s) * 1000 + 60000 ))
[ -n "$since" ] && "$PEER" events "$since" "$until" >"$S/coll.jsonl" 2>&1
echo "H2 collector events: $(grep -c '"kind"' "$S/coll.jsonl" 2>/dev/null) lines; end: $(grep '"end"' "$S/coll.jsonl" | head -1)"
echo "H2 cases: $(tr '\n' ';' <"$S/cases.txt")"
echo "== feed A: eslogger in this script's process group"
/usr/bin/python3 -I "$HERE/h2_analyze.py" raw "$S/esA.jsonl" "$S/cases.txt" | sed 's/^H2 raw/H2 A/' | head -60
echo "== feed B: eslogger in its own session"
/usr/bin/python3 -I "$HERE/h2_analyze.py" raw "$S/esB.jsonl" "$S/cases.txt" | sed 's/^H2 raw/H2 B/' | head -60
echo "== the collector (launchd)"
/usr/bin/python3 -I "$HERE/h2_analyze.py" coll "$S/coll.jsonl" "$S/status.log" "$S/cases.txt" | head -80
echo "== done"
exit 0
