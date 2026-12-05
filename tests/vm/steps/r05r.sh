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
# No provider: the turn never ran, so nothing after this is tested. derm
# copies models.json into the chat's own agent folder only from root's
# /etc/derm/pi-agent (lib.sh qwen_provider; r-20261205-1913, A2 suite round 3).
grep -q 'Unknown provider "derm-qwen"' <<<"$out" &&
	fail "Pi has no provider \"derm-qwen\": the chat's agent folder took no models.json from $PI_ROOT (derm's per-chat folder, contracts/projects.md)"
# The bash call on the store and its own result, from Pi's event stream
# (--mode json; V, Pi 1.6.0 docs/json.md:103-115): `pi -p` alone prints
# only the model's final text (docs/cli.md:47), so the words "Permission
# denied" there are the model's, not the tool's. A call that did not run
# has no durationMs (pi-agent-core 1.6.0 dist/agent-loop.js:579-591,
# 646-655); the bash tool's result holds its stderr (core/tools/bash.js:112-114).
call="$(python3 -I -c '
import json, sys
want = sys.argv[1]
starts, ends = {}, []
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if not isinstance(e, dict) or e.get("toolName") != "bash":
        continue
    if e.get("type") == "tool_execution_start":
        starts[e.get("toolCallId")] = str((e.get("args") or {}).get("command", ""))
    elif e.get("type") == "tool_execution_end":
        ends.append(e)
for e in ends:
    if want in starts.get(e.get("toolCallId"), ""):
        content = (e.get("result") or {}).get("content") or []
        text = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
        print("ran" if "durationMs" in e else "not-run", " ".join(text.split()))
        break
' "$STORE/pi/auth.json" <<<"$out")"
log "bash call on the store: ${call:-none}"
[ -n "$call" ] || fail "Pi ran no bash call on the store: the turn did not test the store (its output above)"
[ "${call%% *}" = ran ] || fail "Pi's bash call on the store did not run: ${call#* }"
grep -q "Permission denied" <<<"$call" || fail "Pi's bash tool read the store: ${call#* }"
pass "Pi's bash tool was refused the store, Qwen as the model"
