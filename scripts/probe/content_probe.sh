#!/bin/bash
# Throwaway probe (docs/macos_taskport.md section 6; review step 3). Never
# merged. On a CI macOS runner (SIP off), as the runner's own user, no root, no
# Claude Code: does ANY Apple /usr/bin tool carrying com.apple.system-task-
# ports.read print the bytes of a REFERENCED heap block (the token's class), or
# only of a leaked block? Builds two test targets with a canary in heap and
# runs every content route, counting the canary per tool. Prints counts only;
# the canary is a random word, never a secret.
set -u
LC_ALL=C; export LC_ALL
say() { echo "content $*"; }
al() { perl -e 'alarm shift; exec @ARGV' "$@"; }
WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/content.XXXXXX")" || exit 75
export TMPDIR="$WORK"
REF_PID="" LEAK_PID=""
cleanup() { set +e; kill %1 %2 2>/dev/null; wait %1 %2 2>/dev/null; rm -rf "$WORK"; echo "content cleanup: done" >&9; }
exec 9>&1
trap cleanup EXIT
trap 'cleanup; trap - EXIT; exit 130' INT TERM

say "image: $(sw_vers -productVersion) ($(sw_vers -buildVersion)) $(uname -m); sip: $(csrutil status 2>&1 | tr -d '\n'); amfi-devmode: $(sysctl -n security.mac.amfi.developer_mode_status 2>&1); devtools: $(DevToolsSecurity -status 2>&1 | tr -d '\n'); tfp-policy: $(sysctl -n kern.tfp.policy 2>&1)"

# Enumerate every /usr/bin and /usr/sbin tool carrying system-task-ports.read.
say "== tools with com.apple.system-task-ports.read =="
for f in /usr/bin/* /usr/sbin/*; do
	[ -f "$f" ] && [ -x "$f" ] || continue
	ent="$(codesign -d --entitlements :- "$f" 2>/dev/null)" || continue
	case "$ent" in *system-task-ports.read*) say "entitled: $f$(printf '%s' "$ent" | grep -q system-task-ports.read.safe && echo ' (+.safe)')";; esac
done

CAN="tpcanary$(openssl rand -hex 10)"
say "canary length=${#CAN} (value withheld)"
clang -O0 -o "$WORK/t" "$(dirname "$0")/content_target.c" 2>"$WORK/cc.err" || { say "build failed: $(cat "$WORK/cc.err")"; exit 75; }
codesign -f -s - "$WORK/t" 2>/dev/null
# Target A: canary only in REFERENCED blocks (the token's class).
"$WORK/t" "$CAN" noleak 600 & REF_PID=$!
# Target B: canary in referenced blocks AND one leaked block.
"$WORK/t" "$CAN" withleak 600 & LEAK_PID=$!
sleep 2
say "targets: referenced-only pid=$REF_PID alive=$(kill -0 "$REF_PID" 2>/dev/null && echo yes||echo no); with-leak pid=$LEAK_PID"

# Count the canary in a tool's stdout (and an output file if given).
run() { # $1 label, $2 pid, $3 timeout, then argv (use PID as a literal token)
	local label="$1" pid="$2" to="$3"; shift 3
	local out="$WORK/$label.out"
	local -a cmd=()
	for a in "$@"; do case "$a" in PID) cmd+=("$pid");; OUTGRAPH) cmd+=("--outputGraph=$WORK/$label.memgraph");; *) cmd+=("$a");; esac; done
	kill -0 "$pid" 2>/dev/null || { say "$label: target gone, skipped"; return; }
	al "$to" "${cmd[@]}" >"$out" 2>"$WORK/$label.err"; local rc=$?
	local g=0; [ -f "$WORK/$label.memgraph" ] && g=$(grep -c -a -F "$CAN" "$WORK/$label.memgraph" 2>/dev/null)
	say "$label rc=$rc out_canary=$(grep -c -a -F "$CAN" "$out") memgraph_canary=$g bytes=$(wc -c <"$out" | tr -d ' ') err=$(head -c 100 "$WORK/$label.err" | tr '\n' ' ')"
	rm -f "$WORK/$label.memgraph"
}

for tag in ref leak; do
	if [ "$tag" = ref ]; then p="$REF_PID"; else p="$LEAK_PID"; fi
	say "===== target=$tag (pid $p) ====="
	run "$tag-leaks" "$p" 60 leaks PID
	run "$tag-leaks-full" "$p" 90 leaks --fullContent PID
	run "$tag-leaks-graph-full" "$p" 90 leaks --fullContent OUTGRAPH PID
	run "$tag-heap" "$p" 60 heap PID
	run "$tag-heap-guess" "$p" 60 heap -guessNonObjects PID
	run "$tag-heap-addr" "$p" 60 heap -addresses all PID
	run "$tag-vmmap-v" "$p" 60 vmmap -v PID
	run "$tag-vmmap-w" "$p" 60 vmmap -w PID
	if command -v stringdups >/dev/null 2>&1; then run "$tag-stringdups" "$p" 60 stringdups PID; else say "$tag-stringdups: not present"; fi
	run "$tag-malloc_history" "$p" 60 malloc_history PID --allBySize
done
say "done"
