#!/bin/bash
# G2b P-C fix round 6 (review M1): the unit test of pc_model.py's "who"
# lookup, which root-macos-pi.sh's T1 row reads. Run by the node job
# (Linux) and by root-macos (macOS, the runner's user, before
# root-macos-pi.sh), as:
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
# Written for /bin/bash 3.2; needs python3, curl and ps.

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
echo "== pc_model: $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
