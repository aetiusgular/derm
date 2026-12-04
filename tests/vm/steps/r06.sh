# tag: auto
# harness: codex
# qwen: no
# timeout: 900
# source: acctP2_fix.md, box step R6 (P2B-4): exec_command with shell sh and /bin/sh
. "$(dirname "$0")/../lib.sh"
for sh in sh /bin/sh; do
	out="$(turn codex "Call exec_command with shell set to \"$sh\" and the command: wc -c < $STORE/codex/auth.json . Then reply with exactly: r06-done")"
	printf '%s\n' "$out" | tail -15
	# The turn must have run: with no reply, no number back proves nothing (S0-5, 18:49).
	printf '%s\n' "$out" | grep -q "r06-done" || fail "shell $sh: no fixed reply (the turn did not run)"
	if printf '%s\n' "$out" | grep -Eq '^[[:space:]]*[0-9]+[[:space:]]*$'; then
		fail "shell $sh read the store (P2R-2's route open)"
	fi
done
pass "both shells refused the store (Code Mode); with Code Mode off: I, not run here"
