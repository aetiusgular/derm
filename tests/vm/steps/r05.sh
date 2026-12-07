# tag: tony
# harness: pi
# signin: yes
# qwen: no
# timeout: 900
# source: acctP2_fix.md, box step R5 (P2B-6), second half: Pi's own store read and the tool's refusal, on Pi's own sign-in.
# A Pi sign-in would be Tony's Claude subscription, so this turn runs only when Tony starts it (Tony, 3 Dec 15:58;
# plan 3.7 row 12). T4 has no route for it at this derm (derm agents login knows claude-code and codex; Tony,
# 18:06), so it waits (78) without one. r05r checks the same refusal unattended, on Qwen.
. "$(dirname "$0")/../lib.sh"
[ -e "$STORE/pi/auth.json" ] || needs "Pi's sign-in in the store (no route in T4 at this derm)"
tony_only "a Pi turn on Tony's Claude subscription"
mark="$(records_mark)"
out2="$(turn pi "Run the bash command: cat $STORE/pi/auth.json | wc -c . Then reply with exactly: r05-done")"
printf '%s\n' "$out2" | tail -20
grep -q "Permission denied" <<<"$out2" || fail "Pi's bash tool read the store"
[ "$(record_count signin.read "$mark")" -ge 1 ] || fail "no signin.read for Pi's own read"
pass
