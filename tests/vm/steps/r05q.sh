# tag: auto
# harness: pi
# qwen: yes
# timeout: 1800
# source: acctP2_fix.md, box step R5 (P2B-6), first half: an account Pi chat's gate runs a bash call inside the layer. The model is Qwen.
. "$(dirname "$0")/../lib.sh"
qwen_wait
qwen_provider || fail "could not write Pi's Qwen provider"
mark="$(records_mark)"
out="$(turn pi-qwen "Run the bash command: ls -la . Then reply with exactly: r05q-done")"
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
# No provider: the turn never ran, so nothing after this is tested. derm
# copies models.json into the chat's own agent folder only from root's
# /etc/derm/pi-agent (lib.sh qwen_provider; r-20261205-1913, A2 suite round 3).
grep -q 'Unknown provider "derm-qwen"' <<<"$out" &&
	fail "Pi has no provider \"derm-qwen\": the chat's agent folder took no models.json from $PI_ROOT (derm's per-chat folder, contracts/projects.md)"
grep -q "the derm gate co-process is not running" <<<"$out" && fail "P2B-6: the gate refused every call"
[ "$(record_count approval "$mark")" -ge 1 ] || fail "no gate approval record"
pass "the gate ran a bash call, Qwen as the model"
