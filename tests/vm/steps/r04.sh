# tag: auto
# harness: claude-code,codex
# qwen: no
# timeout: 1200
# source: acctP2_fix.md, box step R4 (P2B-5, review F1, F5): Ctrl-Z and fg through the whole chain
. "$(dirname "$0")/../lib.sh"
for h in claude-code codex; do
	s="r04-$h"
	as_person tmux new-session -d -s "$s" -x 200 -y 50 "bash --norc --noprofile"
	as_person tmux send-keys -t "$s" "cd $PA && $DERM run $h --boundary none --account $ACCOUNT" Enter
	echo "TURNS 1"
	sleep 25
	as_person tmux send-keys -t "$s" C-z
	sleep 3
	ps -o pid,stat,args --forest -u "$ACCOUNT_USER" -u "$PERSON" | tee "$OUT/r04-$h-stopped.ps"
	as_person tmux capture-pane -p -t "$s" | grep -qi "stopped" || fail "$h: the shell got no Stopped line"
	grep -E " (claude|codex)" "$OUT/r04-$h-stopped.ps" | grep -qv " T" && fail "$h: the harness is not stopped"
	as_person tmux send-keys -t "$s" "fg" Enter
	sleep 5
	ps -o pid,stat,args --forest -u "$ACCOUNT_USER" | tee "$OUT/r04-$h-fg.ps"
	grep -E " (claude|codex)" "$OUT/r04-$h-fg.ps" | grep -q " T" && fail "$h: still stopped after fg"
	# F5: an end while suspended ends the chat, not a second suspend.
	as_person tmux send-keys -t "$s" C-z
	sleep 3
	pid="$(pgrep -u "$PERSON" -f "derm run $h" | head -1)"
	kill -TERM "$pid"
	as_person tmux send-keys -t "$s" "fg" Enter
	sleep 8
	pgrep -u "$PERSON" -f "derm run $h" >/dev/null && fail "$h: derm run still there after TERM and fg"
	as_person tmux kill-session -t "$s" 2>/dev/null || true
done
pass "Ctrl-Z, fg and TERM while stopped, Claude Code and Codex"
