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
# derm's refusal of the Pi chat, or a start with no derm gate, fails the
# step first, by derm's own words (lane/acct-A4 c9197fd: chat.rs
# pi_gate_decision and its line 397, project.rs's ungated start line): in
# r-20261205-0531 r05q passed on an earlier step's records while derm had
# refused to start Pi (A2 suite round 1).
grep -q "runs only with derm's gate, from a root-owned copy" <<<"$out" &&
	fail "derm refused the Pi chat: no root-owned derm-pi at /usr/local/lib/derm/derm-pi (run-suite.sh's setup installs it)"
grep -q "derm's Pi package is not used" <<<"$out" && fail "derm did not use its Pi package (its line above says why)"
grep -q "NO DERM GATE" <<<"$out" && fail "the Pi chat started with NO DERM GATE"
grep -qiE "ECONNREFUSED|fetch failed" <<<"$out" && fail "the account could not reach llama-swap (derm's egress rules or the bridge)"
grep -q "Permission denied" <<<"$out" || fail "Pi's bash tool read the store"
pass "Pi's bash tool was refused the store, Qwen as the model"
