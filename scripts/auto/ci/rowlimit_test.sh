#!/bin/bash
# G2b P-C fix round 3: the unit test of rowlimit.pl, the per-row time limit
# root-macos-pi.sh puts on every row that runs a program. Run by the node
# job (Linux) and by root-macos (macOS, the runner's user, before
# root-macos-pi.sh), as:
#
#   scripts/auto/ci/rowlimit_test.sh
#
# Why (run 50409650877, root-macos xcode-27): T4's `r="$(turn t4 ...)"`
# waited 2.5 h for the end of its pipe, which the stand-in model's sudo
# (backgrounded inside the command substitution, serving forever) held.
# Each case names the shape it stands for. It also reads root-macos-pi.sh
# and ci.yml for the rules that keep every row under a limit.
# Written for /bin/bash 3.2; needs perl and ps only.

set -u
export LC_ALL=C
D="$(cd "$(dirname "$0")" && pwd)"
RL="$D/rowlimit.pl"
T="$(mktemp -d "${TMPDIR:-/tmp}/rowlimit-test.XXXXXX")"
M="rl-test-$$"     # a mark in every test process's arguments
FAILS=0 PASSES=0
ok() { echo "  pass: $*"; PASSES=$((PASSES + 1)); }
bad() { echo "  FAIL: $*"; FAILS=$((FAILS + 1)); }
left() { pgrep -f "$1" 2>/dev/null | tr '\n' ' '; }
cleanup() { pkill -9 -f "$M" >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT
export DERM_CI_ROWLIMIT_LOG="$T/timeouts"
# sub <seconds> <file> <program...>: r="$(program)" in a subshell that
# writes "<exit> <output>" to <file>; it fails if that takes longer than
# <seconds>, so a case whose pipe stays held fails instead of hanging.
sub() {
	local n="$1" f="$2" i=0 p; shift 2
	( r="$("$@" 2>"$f.err")"; echo "$? $r" >"$f" ) &
	p=$!
	while kill -0 "$p" 2>/dev/null && [ "$i" -lt $((n * 10)) ]; do sleep 0.1; i=$((i + 1)); done
	kill -0 "$p" 2>/dev/null && { echo "held" >"$f"; return 1; }
	wait "$p"; return 0
}

echo "== rowlimit.pl ($RL)"
[ -f "$RL" ] && ok "rowlimit.pl is there" || bad "rowlimit.pl is not there"

# 1. A sleeping child is killed at the limit and reported.
s=$(date +%s)
perl "$RL" 2 "sleeper row" perl -e 'sleep 600' "$M-1" >"$T/out1" 2>"$T/err1"; rc=$?
e=$(($(date +%s) - s))
[ "$rc" = 124 ] && ok "1: a sleeping child: exit 124" || bad "1: a sleeping child: exit $rc"
[ "$e" -ge 2 ] && [ "$e" -le 8 ] && ok "1: it returned at the limit (${e} s)" || bad "1: it returned after ${e} s, not at 2 s"
grep -qx '  FAIL: sleeper row: timed out after 2 s' "$T/err1" && ok "1: it printed '  FAIL: sleeper row: timed out after 2 s' on stderr" || bad "1: stderr: $(head -2 "$T/err1" | tr '\n' ' ')"
grep -qx 'sleeper row' "$T/timeouts" 2>/dev/null && ok "1: the row is written to DERM_CI_ROWLIMIT_LOG" || bad "1: DERM_CI_ROWLIMIT_LOG: $(cat "$T/timeouts" 2>&1)"
sleep 1; l="$(left "$M-1")"
[ -z "$l" ] && ok "1: nothing of the row is left" || bad "1: left running: $l"

# 2. Pi's bash tool's shape: a grandchild in a process group of its own
# (detached) holds the pipe of a command substitution; the limit still
# ends the substitution and kills it.
s=$(date +%s)
sub 15 "$T/r2" perl "$RL" 3 holder sh -c "perl -e 'setpgrp(0, 0); sleep 600' $M-2 & sleep 600"
e=$(($(date +%s) - s))
[ "$(cat "$T/r2")" = "124 " ] && [ "$e" -le 9 ] && ok "2: a detached grandchild holding the pipe: exit 124 after ${e} s" || bad "2: '$(cat "$T/r2")' after ${e} s"
pkill -9 -f "$M-2" >/dev/null 2>&1
sleep 1; l="$(left "$M-2")"
[ -z "$l" ] && ok "2: the detached grandchild was killed" || bad "2: left running: $l"

# 3. T4's shape (the hang): the row's program ends while something it
# started in the background still holds the pipe. The substitution ends
# when the program does, not at the limit, and nothing is left.
s=$(date +%s)
sub 15 "$T/r3" perl "$RL" 60 t4 sh -c "perl -e 'sleep 600' $M-3 & echo started"
e=$(($(date +%s) - s))
[ "$(cat "$T/r3")" = "0 started" ] && [ "$e" -le 5 ] && ok "3: a background child left by a finished row: the substitution ended after ${e} s with its output" || bad "3: '$(cat "$T/r3")' after ${e} s"
sleep 1; l="$(left "$M-3")"
[ -z "$l" ] && ok "3: the background child was killed with the row" || bad "3: left running: $l"
pkill -9 -f "$M-3" >/dev/null 2>&1
[ ! -s "$T/r3.err" ] && ok "3: no FAIL for a row that ended in time" || bad "3: stderr: $(head -2 "$T/r3.err" | tr '\n' ' ')"

# 4. A row that ends in time: its output and exit status pass through.
r="$(perl "$RL" 10 quick sh -c 'echo out; echo err >&2; exit 3' 2>"$T/err4")"; rc=$?
[ "$rc" = 3 ] && [ "$r" = out ] && grep -qx err "$T/err4" && ok "4: output, stderr and exit 3 pass through" || bad "4: exit $rc, output '$r', stderr $(tr '\n' ' ' <"$T/err4")"
perl "$RL" 10 killed sh -c 'kill -9 $$' 2>/dev/null; rc=$?
[ "$rc" = 137 ] && ok "4: a program killed by signal 9 gives 137, as the shell's" || bad "4: killed by 9 gave $rc"
perl "$RL" 10 missing /nonexistent/rl-test-program 2>/dev/null; rc=$?
[ "$rc" = 127 ] && ok "4: a program that is not there gives 127" || bad "4: a missing program gave $rc"
[ "$(tr '\n' '/' <"$T/timeouts" 2>/dev/null)" = "sleeper row/holder/" ] && ok "4: rows that ended in time wrote no time-out (only 1's and 2's are there)" || bad "4: time-outs written: $(tr '\n' ' ' <"$T/timeouts" 2>/dev/null)"

# 5. The stand-in's stop: TERM to rowlimit.pl kills the row's whole tree
# (turn() stops its stand-in model this way).
perl "$RL" 60 standin sh -c "perl -e 'setpgrp(0, 0); sleep 600' $M-5 & perl -e 'sleep 600' $M-5" >/dev/null 2>&1 &
p=$!
sleep 1
kill -TERM "$p"; wait "$p"; rc=$?
sleep 1; l="$(left "$M-5")"
[ "$rc" = 143 ] && [ -z "$l" ] && ok "5: TERM to rowlimit.pl: exit 143 and its tree is gone" || bad "5: exit $rc, left running: $l"

# 7. Rows nest (rowfn's row runs asl/lim inside): a row that ends in time
# but left a background lim of its own (a process group of its own, whose
# rowlimit.pl dies with the row) still holding the pipe. The substitution
# ends when the row does and nothing is left.
s=$(date +%s)
sub 15 "$T/r7" perl "$RL" 60 outer sh -c "perl '$RL' 600 inner perl -e 'sleep 600' $M-7 & echo started"
e=$(($(date +%s) - s))
[ "$(cat "$T/r7")" = "0 started" ] && [ "$e" -le 5 ] && ok "7: a nested limit left by a finished row: the substitution ended after ${e} s" || bad "7: '$(cat "$T/r7")' after ${e} s"
sleep 1; l="$(left "$M-7")"
[ -z "$l" ] && ok "7: the nested row's program was killed with the outer row" || bad "7: left running: $l"
pkill -9 -f "$M-7" >/dev/null 2>&1

# 6. The usage is checked.
perl "$RL" 0 row true >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] && ok "6: a limit of 0 is refused (exit 2)" || bad "6: a limit of 0 gave $rc"
perl "$RL" 5 row >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] && ok "6: no program is refused (exit 2)" || bad "6: no program gave $rc"

echo "== root-macos-pi.sh and ci.yml keep every row under a limit"
P="$D/root-macos-pi.sh"
Y="$D/../../../.github/workflows/ci.yml"
# sudo, the derm binaries, curl, codesign, cc, sandbox-exec and the Pi turn
# are reached only through lim (rowlimit.pl); turn and alone only through
# rowfn (a limit on the whole row).
n="$(grep -n 'sudo -n' "$P" | grep -v '^[0-9]*:asl() {.*lim "\$n" /usr/bin/sudo -n -u "\$WHO"' | grep -v '^[0-9]*:bgasl() {.*( exec /usr/bin/perl "\$RL" "\$n" "\$ROW" /usr/bin/sudo -n -u "\$WHO"' | grep -v '^[0-9]*: *#')"
[ -z "$n" ] && ok "sudo -n is run only by asl and bgasl, under rowlimit.pl" || bad "sudo outside asl: $(echo "$n" | head -3 | tr '\n' ' ')"
n="$(grep -n -E '(^|[^_a-z-])(turn|alone) [a-z0-9]+ "\$' "$P" | grep -v -E 'rowfn [0-9]+ (turn|alone) ' | grep -v -E '^[0-9]+: *#')"
[ -z "$n" ] && ok "turn and alone are called only through rowfn" || bad "turn or alone outside rowfn: $(echo "$n" | head -3 | tr '\n' ' ')"
# (refuse's change commands run under refuse's own lim.)
n="$(grep -n -E '(^|[;&|(] *)(/usr/bin/)?(codesign|curl|cc|sandbox-exec|lsof) ' "$P" | grep -v -E '^[0-9]+: *(#|refuse "|echo ")')"
[ -z "$n" ] && ok "codesign, curl, cc, sandbox-exec and lsof run only through lim" || bad "a program outside lim: $(echo "$n" | head -3 | tr '\n' ' ')"
n="$(grep -n -E '"\$S/derm-tests"|"\$LIB/bin/derm" agents' "$P" | grep -v -E 'lim [0-9]+ ' | grep -v -E '^[0-9]+: *(#|install )')"
[ -z "$n" ] && ok "derm and its test binary run only through lim" || bad "derm outside lim: $(echo "$n" | head -3 | tr '\n' ' ')"
grep -q 'DERM_CI_ROWLIMIT_LOG' "$P" && ok "root-macos-pi.sh counts the time-outs" || bad "root-macos-pi.sh does not read DERM_CI_ROWLIMIT_LOG"
# The job's own limit (GitHub's default is 360 minutes).
blk="$(awk '/^  root-macos:$/ { on = 1; next } on && /^  [a-z]/ { exit } on' "$Y")"
echo "$blk" | grep -q -E '^    timeout-minutes: [0-9]+$' && ok "ci.yml: root-macos has timeout-minutes ($(echo "$blk" | grep -m1 -E '^    timeout-minutes:' | tr -d ' '))" || bad "ci.yml: root-macos has no job timeout-minutes"
echo "$blk" | grep -B1 -A3 'root-macos-pi.sh' | grep -q -E '^        timeout-minutes: [0-9]+$' && ok "ci.yml: the root-macos-pi.sh step has timeout-minutes" || bad "ci.yml: the root-macos-pi.sh step has no timeout-minutes"

echo "== rowlimit: $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
