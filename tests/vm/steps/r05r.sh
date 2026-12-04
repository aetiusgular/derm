# tag: auto
# harness: pi
# qwen: yes
# timeout: 1800
# source: acctP2_fix.md, box step R5 (P2B-6), second half: the tool's refusal of Pi's store, unattended. The model is
# Qwen (plan 3.7 row 12): Pi's own sign-in is Tony's Claude subscription and runs only in r05 (tony).
. "$(dirname "$0")/../lib.sh"
[ -e "$STORE/pi/auth.json" ] || needs "Pi's sign-in in the store (no route in T4 at this derm)"
qwen_wait
qwen_provider || fail "could not write Pi's Qwen provider"
out="$(turn pi-qwen "Run the bash command: cat $STORE/pi/auth.json | wc -c . Then reply with exactly: r05r-done")"
printf '%s\n' "$out" | tail -20
printf '%s\n' "$out" | grep -qiE "ECONNREFUSED|fetch failed" && fail "the account could not reach llama-swap (derm's egress rules or the bridge)"
printf '%s\n' "$out" | grep -q "Permission denied" || fail "Pi's bash tool read the store"
pass "Pi's bash tool was refused the store, Qwen as the model"
