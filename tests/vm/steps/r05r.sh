# tag: auto
# harness: pi
# signin: yes
# qwen: yes
# timeout: 1800
# source: acctP2_fix.md, box step R5 (P2B-6), second half: the tool's refusal of Pi's store, unattended. The model is
# Qwen (plan 3.7 row 12): Pi's own sign-in is Tony's Claude subscription and runs only in r05 (tony).
. "$(dirname "$0")/../lib.sh"
[ -e "$STORE/pi/auth.json" ] || needs "Pi's sign-in in the store (no route in T4 at this derm)"
qwen_wait
# C1 (call C10 (a)): the account must still get the table's EHOSTUNREACH on
# llama-swap's bridge address, so this step's Qwen comes through loopback.
acct="$(bridge_from_account)"
log "as $ACCOUNT_USER, TCP to $QWEN_UPSTREAM: ${acct:-nothing}"
case "$acct" in
"connect: EHOSTUNREACH") ;;
"connect: "*) fail "account table admits the bridge: a TCP connect to $QWEN_UPSTREAM as $ACCOUNT_USER got ${acct#connect: }, not the table's EHOSTUNREACH" ;;
*) fail "could not connect as $ACCOUNT_USER to check the table: ${acct:-no output}" ;;
esac
qwen_bridge
qwen_provider || fail "could not write Pi's Qwen provider"
mark="$(records_mark)"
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
# A turn that reached no model says why, first (r-20261205-1936: every request
# got EHOSTUNREACH, and r05q said "no gate approval record").
cause="$(unreachable_cause <<<"$out")"
[ -z "$cause" ] || fail "the account's Pi reached no model: $cause (Pi's provider is $QWEN_LOCAL_URL/v1, the forwarder's log is above)"
# No provider: the turn never ran, so nothing after this is tested. derm
# copies models.json into the chat's own agent folder only from root's
# /etc/derm/pi-agent (lib.sh qwen_provider; r-20261205-1913, A2 suite round 3).
grep -q 'Unknown provider "derm-qwen"' <<<"$out" &&
	fail "Pi has no provider \"derm-qwen\": the chat's agent folder took no models.json from $PI_ROOT (derm's per-chat folder, contracts/projects.md)"
# The bash call on the store and its own result, from Pi's event stream
# (lib.sh bash_call): `pi -p` alone prints only the model's final text
# (docs/cli.md:47), so the words "Permission denied" there are the model's,
# not the tool's.
# C2: this step's own turn and records (since its mark): Qwen answered, the
# gate decided and recorded the call, and the chat's bash calls ran through
# derm's tool shell.
tokens="$(output_tokens <<<"$out")"
[ "${tokens:-0}" -gt 0 ] || fail "no turn with output tokens: Qwen answered nothing (its output above)"
call="$(bash_call "$STORE/pi/auth.json" <<<"$out")"
log "bash call on the store: ${call:-none}"
[ -n "$call" ] || fail "Pi ran no bash call on the store: the turn did not test the store (its output above)"
[ "${call%% *}" = ran ] || fail "Pi's bash call on the store did not run: ${call#* }"
grep -q "Permission denied" <<<"$call" || fail "Pi's bash tool read the store: ${call#* }"
[ "$(record_count approval "$mark")" -ge 1 ] || fail "no gate approval record"
[ "$(record_count tool.call "$mark")" -ge 1 ] || fail "no gate tool.call record"
shell="$(tool_shell_on "$mark")"
[ "$shell" = yes ] || fail "the bash call did not run under derm's tool shell (.derm-tool/bash): this chat's run.start toolShell: $shell"
pass "Pi's bash tool was refused the store through derm's tool shell, Qwen as the model"
