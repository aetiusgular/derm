# tag: auto
# harness: claude-code,codex
# signin: yes
# qwen: no
# timeout: 1200
# source: acctP2_fix.md, box step R4 (P2B-5, review F1, F5): Ctrl-Z and fg through the whole chain
. "$(dirname "$0")/../lib.sh"
# The STAT of each of the account's processes whose program (argv[0]'s last
# part) is the harness's: "claude" (/usr/local/bin/claude) or "codex" (the
# vendor binary .../bin/codex), as r-20261205-0258's ps showed them. The
# STAT column only: a match anywhere on the line read " T" in the helper's
# " TMPDIR=" argument (A0's F-A0-3).
harness_stats() {
	ps -o stat=,args= -u "$ACCOUNT_USER" | awk -v b="$1" '{n = split($2, p, "/"); if (p[n] == b) print $1}'
}
for h in claude-code codex; do
	case "$h" in claude-code) bin=claude ;; codex) bin=codex ;; esac
	s="r04-$h"
	as_person tmux new-session -d -s "$s" -x 200 -y 50 "bash --norc --noprofile"
	as_person tmux send-keys -t "$s" "cd $PA && $DERM run $h --boundary none --account $ACCOUNT" Enter
	echo "TURNS 1"
	sleep 25
	as_person tmux send-keys -t "$s" C-z
	sleep 3
	ps -o pid,stat,args --forest -u "$ACCOUNT_USER" -u "$PERSON" | tee "$OUT/r04-$h-stopped.ps"
	pane="$(as_person tmux capture-pane -p -t "$s")" && grep -qi "stopped" <<<"$pane" || fail "$h: the shell got no Stopped line"
	st="$(harness_stats "$bin")"
	log "$h stopped: ${st//$'\n'/ }"
	[ -n "$st" ] || fail "$h: no $bin process to read"
	grep -qv '^T' <<<"$st" && fail "$h: the harness is not stopped"
	as_person tmux send-keys -t "$s" "fg" Enter
	sleep 5
	ps -o pid,stat,args --forest -u "$ACCOUNT_USER" | tee "$OUT/r04-$h-fg.ps"
	st="$(harness_stats "$bin")"
	log "$h after fg: ${st//$'\n'/ }"
	[ -n "$st" ] || fail "$h: no $bin process to read after fg"
	grep -q '^T' <<<"$st" && fail "$h: still stopped after fg"
	# F5: an end while suspended ends the chat, not a second suspend.
	as_person tmux send-keys -t "$s" C-z
	sleep 3
	pid="$(pgrep -u "$PERSON" -f "derm run $h")"; pid="${pid%%$'\n'*}"
	kill -TERM "$pid"
	as_person tmux send-keys -t "$s" "fg" Enter
	sleep 8
	pgrep -u "$PERSON" -f "derm run $h" >/dev/null && fail "$h: derm run still there after TERM and fg"
	as_person tmux kill-session -t "$s" 2>/dev/null || true
done
pass "Ctrl-Z, fg and TERM while stopped, Claude Code and Codex"
