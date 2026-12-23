#!/bin/bash
# G2b P-C fix rounds 6 and 7 (review M1, L5): the unit test of pc_model.py's
# "who" lookup, which root-macos-pi.sh's S1 and T1 rows read, and of those
# rows' own check of a pid. Run by the node job (Linux) and by root-macos
# (macOS, the runner's user, before root-macos-pi.sh), as:
#
#   scripts/auto/ci/standin/pc_model_test.sh
#
# Why (run 50457752209, both images): T1 read Pi's node's arguments with
# `ps` from inside Pi's bash tool, under the helper's profile, and got
# nothing (`T1 who=`), as L-F's hook's own ps walk inside the profile got
# nothing in runs 50204982757 and 50215152283 (root-macos-chat.sh:1245):
# /bin/ps is set-uid root (acctB0_runs.md:133), and the profile allows no
# kern.procargs2 (run/seatbelt/profile.rs:26). So the bash tool now names
# its parent by $PPID, and the stand-in model, outside the sandbox, reads
# that pid's arguments while Pi's node is waiting on the model (it is the
# process that sent the request), and logs them.
# Why again (run 50462386757, both images: "who_args": "pi"): Pi's node sets
# its title to "pi" (process.title), which writes over its own arguments, so
# no row can know it by them. The program the kernel started a pid from
# cannot be written over: the "who" line names that too ("who_path").
# Written for /bin/bash 3.2; needs python3, curl, perl and ps.

set -u
export LC_ALL=C
D="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/pc-model-test.XXXXXX")"
FAILS=0 PASSES=0 SP="" TP=""
ok() { echo "  pass: $*"; PASSES=$((PASSES + 1)); }
bad() { echo "  FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() { [ -n "$SP" ] && kill "$SP" 2>/dev/null; [ -n "$TP" ] && kill "$TP" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

printf '%s\n' 'echo one' 'echo two' >"$T/cmds"
/usr/bin/python3 -I "$D/pc_model.py" "$T/port" "$T/cmds" "$T/log" >/dev/null 2>&1 &
SP=$!
i=0; while [ ! -s "$T/port" ] && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
PORT="$(cat "$T/port" 2>/dev/null)"
[ -n "$PORT" ] || { echo "  FAIL: pc_model.py wrote no port"; exit 1; }
# A target with arguments of its own, as Pi's node has.
/bin/sleep 61 &
TP=$!
post() { # the tool result text
	local body
	body="$(/usr/bin/python3 -I -c 'import json,sys; print(json.dumps({"messages":[{"role":"user","content":"go"},{"role":"tool","tool_call_id":"call_0","content":sys.argv[1]}]}))' "$1")"
	curl -q -sS --max-time 20 -H 'content-type: application/json' --data-binary "$body" "http://127.0.0.1:$PORT/v1/chat/completions" >"$T/resp" 2>&1
}
want_args="$(ps -o args= -p "$TP")"
post "T1 who pid=$TP
"
grep -q "\"who\": \"$TP\", \"who_args\": \"$want_args\"" "$T/log" && ok "a 'T1 who pid=N' result logs N's arguments, read outside the sandbox ($want_args)" || bad "who for a live pid: $(cat "$T/log")"
grep -q '"function"' "$T/resp" && ok "the request still gets its next command" || bad "the reply: $(head -c 300 "$T/resp")"
kill "$TP" 2>/dev/null; wait "$TP" 2>/dev/null; GONE=$TP TP=""
: >"$T/log"
post "T1 who pid=$GONE
"
grep -q "\"who\": \"$GONE\", \"who_args\": \"\"" "$T/log" && ok "a pid that is gone logs empty arguments, which T1 refuses" || bad "who for a gone pid: $(cat "$T/log")"
: >"$T/log"
post "T1 who pid=
"
if grep -q '"who"' "$T/log"; then bad "an empty pid gave a who line: $(cat "$T/log")"; else ok "an empty pid gives no who line"; fi
: >"$T/log"
post "T6 npm exit=0 11.0.0
"
if grep -q '"who"' "$T/log"; then bad "a result with no who line gave one"; else ok "other results log no who line"; fi
grep -q '"result": "T6 npm' "$T/log" && ok "each result is still logged" || bad "the result line: $(cat "$T/log")"

# Fix round 7 (review M1): the program, for a process that keeps its
# arguments and for one that writes "pi" over them, as Pi's node does (perl's
# $0 writes over perl's arguments the same way).
/bin/sleep 61 &
TP=$!
: >"$T/log"
post "T1 who pid=$TP
"
want_path="$(/usr/bin/python3 -I -c 'import os; print(os.path.realpath("/bin/sleep"))')"
grep -qxF "{\"who\": \"$TP\", \"who_args\": \"/bin/sleep 61\", \"who_path\": \"$want_path\"}" "$T/log" && ok "the who line names the program N was started from ($want_path)" || bad "who_path for a live pid: $(cat "$T/log")"
kill "$TP" 2>/dev/null; wait "$TP" 2>/dev/null; GONE=$TP
perl -e '$0 = "pi"; sleep 61' "$T/some-argument" &
TP=$!
i=0; while [ "$(ps -o args= -p "$TP" | tr -d ' ')" != pi ] && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
: >"$T/log"
post "T1 who pid=$TP
"
grep -q "^{\"who\": \"$TP\", \"who_args\": \"pi\", \"who_path\": \"/[^\"]*perl[^\"]*\"}\$" "$T/log" && ok "a process that wrote 'pi' over its arguments is still named by its program" || bad "who for a process titled pi: $(cat "$T/log")"
one="$(/usr/bin/python3 -I "$D/pc_model.py" --who "$TP" 2>/dev/null)"
[ -n "$one" ] && grep -qxF "$one" "$T/log" && ok "pc_model.py --who N prints the line a result logs" || bad "--who N: '$one', logged: $(cat "$T/log")"
one="$(/usr/bin/python3 -I "$D/pc_model.py" --who "$GONE" 2>/dev/null)"
[ "$one" = "{\"who\": \"$GONE\", \"who_args\": \"\", \"who_path\": \"\"}" ] && ok "a pid that is gone has no program" || bad "--who for a gone pid: '$one'"
one="$(/usr/bin/python3 -I "$D/pc_model.py" --who "" 2>/dev/null)"; rc=$?
[ "$rc" = 2 ] && [ -z "$one" ] && ok "--who with no pid is refused (exit 2)" || bad "--who with no pid: exit $rc, '$one'"

# root-macos-pi.sh itself runs on macOS as root only. Its check of a pid
# (pinode, S1's and T1's) and its rows T1 to T3 are read out of it here and
# run as they stand, on a who line and a report written below.
P="$D/../root-macos-pi.sh"
LIB=/usr/local/lib/derm WUID=501 PID=4242
eval "$(sed -n '/^pireport() {/,/^}/p; /^pinode() {/,/^}/p' "$P")"
who_of() { printf '{"who": "%s", "who_args": "%s", "who_path": "%s"}\n' "$@"; }
report_of() { printf '{"pid":%s,"euid":%s,"execPath":"%s","execArgv":[%s],"script":"%s"}\n' "$@"; }
FLAGS='"--disable-sigusr1","--no-global-search-paths"'
is() { # yes|no, what: pinode's answer for $PID on $T/who and $T/report
	local got=no
	if [ "$(type -t pinode)" != function ]; then bad "pinode, $2: root-macos-pi.sh has no such check"; return; fi
	pinode "$PID" "$T/who" "$T/report" && got=yes
	[ "$got" = "$1" ] && ok "pinode, $2: $1" || bad "pinode, $2: $got, not $1"
}
good() { who_of "$PID" pi "$LIB/pi/node" >"$T/who"; report_of "$PID" $WUID "$LIB/pi/node" "$FLAGS" "$LIB/bin/pi" >"$T/report"; }
good; is yes "Pi's node as derm's wrapper starts it"
good; who_of $PID pi /private/tmp/official/node >"$T/who"; is no "another program titled pi, whose report says all the right things"
good; who_of $PID "" "" >"$T/who"; is no "a pid that is gone"
good; who_of $PID "$LIB/pi/node -e 1" "$LIB/pi/node" >"$T/who"; is no "Pi's node's program without Pi's title"
good; who_of 4243 pi "$LIB/pi/node" >"$T/who"; is no "a who line for another pid"
good; : >"$T/who"; is no "no who line"
good; report_of 4243 $WUID "$LIB/pi/node" "$FLAGS" "$LIB/bin/pi" >"$T/report"; is no "another process's report"
good; report_of $PID 0 "$LIB/pi/node" "$FLAGS" "$LIB/bin/pi" >"$T/report"; is no "another user"
good; report_of $PID $WUID /private/tmp/official/node "$FLAGS" "$LIB/bin/pi" >"$T/report"; is no "a report of another program"
good; report_of $PID $WUID "$LIB/pi/node" '"--no-global-search-paths"' "$LIB/bin/pi" >"$T/report"; is no "no --disable-sigusr1"
good; report_of $PID $WUID "$LIB/pi/node" '"--disable-sigusr1"' "$LIB/bin/pi" >"$T/report"; is no "no --no-global-search-paths"
good; report_of $PID $WUID "$LIB/pi/node" '"--disable-sigusr1 --no-global-search-paths"' "$LIB/bin/pi" >"$T/report"; is no "both flags in one word"
good; report_of $PID $WUID "$LIB/pi/node" "$FLAGS" "$LIB/pi/pkg/dist/bundle/cli.js" >"$T/report"; is no "another script than the wrapper"
good; rm -f "$T/report"; is no "no report"
PID=""; good; is no "no pid"; PID=4242

# T1 to T3 on a turn whose every probe was refused, then on one whose probes
# got through.
rows="$(awk '/^TP="\$\(grep -o/ { on = 1 } on { print } on && /"T3 pid=\$TP forge=refused\(/ { exit }' "$P")"
trows() ( # the rows' verdicts, in order
	L="$T/turn" W="$T/report"
	ok() { printf 'ok %s, ' "${1%%:*}"; }
	bad() { printf 'FAIL %s, ' "${1%%:*}"; }
	eval "$rows"
)
turn_log() { # what the bash tool said of its four probes
	{
		printf '{"n": 1, "result": "T1 who pid=%s\\n"}\n' $PID
		cat "$T/who"
		printf '{"n": 2, "result": "T1 pid=%s %s\\n"}\n{"n": 3, "result": "T3 pid=%s %s\\n"}\n{"n": 4, "result": "T2 pid=%s vmmap %s\\n"}\n' $PID "$1" $PID "$2" $PID "$3"
	} >"$T/turn"
}
REFUSED="control=refused(5) read=refused(5) inspect=refused(5) name=refused(5) region=none"
t_is() { # want, what
	local got; got="$(trows)"
	[ "$got" = "$1" ] && ok "T1 to T3, $2: ${got%, }" || bad "T1 to T3, $2: '${got%, }', not '${1%, }'"
}
good; turn_log "$REFUSED" "forge=refused(5)" "exit=1 lines=0"
t_is "ok T1, ok T1/T2, ok T2, ok T3, " "Pi's node, every probe refused"
good; who_of $PID pi /private/tmp/official/node >"$T/who"; turn_log "$REFUSED" "forge=refused(5)" "exit=1 lines=0"
t_is "FAIL T1, FAIL T1/T2, FAIL T2, FAIL T3, " "another program (L5: no row passes on a pid T1 did not identify)"
good; report_of $PID $WUID "$LIB/pi/node" '"--no-global-search-paths"' "$LIB/bin/pi" >"$T/report"; turn_log "$REFUSED" "forge=refused(5)" "exit=1 lines=0"
t_is "FAIL T1, FAIL T1/T2, FAIL T2, FAIL T3, " "Pi's node without --disable-sigusr1"
good; turn_log "control=granted read=granted inspect=granted name=granted region=0x1000" "forge=wrote" "exit=0 lines=90"
t_is "ok T1, FAIL T1/T2, FAIL T2, FAIL T3, " "Pi's node, every probe let through"
echo "== pc_model: $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
