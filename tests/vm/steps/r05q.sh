# tag: auto
# harness: pi
# qwen: yes
# timeout: 1800
# source: acctP2_fix.md, box step R5 (P2B-6), first half: an account Pi chat's gate runs a bash call inside the layer. The model is Qwen.
. "$(dirname "$0")/../lib.sh"
qwen_wait
qwen_provider || fail "could not write Pi's Qwen provider"
out="$(turn pi-qwen "Run the bash command: ls -la . Then reply with exactly: r05q-done")"
printf '%s\n' "$out" | tail -20
printf '%s\n' "$out" | grep -qiE "ECONNREFUSED|fetch failed" && fail "the account could not reach llama-swap (derm's egress rules or the bridge)"
printf '%s\n' "$out" | grep -q "the derm gate co-process is not running" && fail "P2B-6: the gate refused every call"
[ "$(record_count approval)" -ge 1 ] || fail "no gate approval record"
pass "the gate ran a bash call, Qwen as the model"
