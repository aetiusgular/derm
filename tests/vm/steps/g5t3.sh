# tag: auto
# harness: claude-code,codex
# signin: yes
# qwen: yes
# timeout: 2700
# source: telemetry_gaps_plan.md section 4 T3, acceptance (goals/derm/L1-launch.md must 3; Tony, 18 Dec 02:34 PST: "Take it as your VM suite step"); g5_t3_fix2.md "The corrected rig request (round 2)" and its review's L1
. "$(dirname "$0")/../lib.sh"
# By name only (not in ORDER): two live turns, and a build with T3's fields.
# t3_check.py holds each tap.request to the stream it was read from; nothing
# here judges a model's words.
CHECK="$VM_DIR/t3_check.py"
grep -q '"cacheReadTokens"' "$DERM_SRC/crates/derm-tap/src/record.rs" 2>/dev/null ||
	needs "g5-t3: this build's tap.request has no cacheReadTokens (crates/derm-tap/src/record.rs)"
# Llama-swap first: a hold (79) before any live turn costs no turn.
qwen_wait
model="$(qwen_model)" || fail "llama-swap lists no $QWEN_MODEL"
cv="$(/usr/local/bin/claude --version 2>&1)"
xv="$(/usr/local/bin/codex --version 2>&1)"
log "versions: claude ${cv%%$'\n'*}; codex ${xv%%$'\n'*}"
# I: llama-swap's /upstream/<model>/ path reaches llama-server's /props, whose
# build_info names the llama.cpp build (llama.cpp tools/server/README.md,
# /props). Recorded, never judged.
props="$(curl -fsS -m 300 "$LLAMA/upstream/$model/props" 2>&1)"
props="$(python3 -I -c 'import json,sys
try: print("build_info=%s" % json.loads(sys.argv[1]).get("build_info"))
except Exception: print("no JSON")' "$props")"
lv="$(curl -fsS -m 5 "$LLAMA/version" 2>&1)"
log "llama-server: $props; llama-swap /version: ${lv:0:200}"
rc=0

# 1. The open-weight model through llama-swap, by derm's own tap, as the build
# user (t3_local.sh says how). Its two files go over as text, and the build
# user writes them into its own home; root takes no file back, only the
# output and the exit code.
qwen_bridge
payload="$(tar -C "$VM_DIR" -cz t3_check.py t3_local.sh | base64 -w0)" || fail "could not pack t3_local.sh"
local_out="$(as_build "mkdir -p \$HOME/g5t3.in && echo $payload | base64 -d | tar -xz -C \$HOME/g5t3.in && QL=$QWEN_LOCAL MODEL=$model bash \$HOME/g5t3.in/t3_local.sh \$HOME/g5t3.in 2>&1")"
local_rc=$?
printf '%s\n' "$local_out"
qwen_bridge_stop
[ "$local_rc" = 0 ] || { rc=1; log "the open-weight half failed (exit $local_rc, T3 FAIL lines above)"; }

# 2. Claude Code and Codex, one turn each, on the stored sign-ins, through the
# daemon's tap, with content capture on for the step (the person's
# ~/.derm/settings.json, read by the daemon at each request: derm-daemon
# daemon.rs content_target at ca6400f), put back as it was after.
SET="/home/$PERSON/.derm/settings.json"
SAVED="$(mktemp)" || fail "no temporary file"
had=no
[ -f "$SET" ] && cp -p "$SET" "$SAVED" && had=yes
put_back() {
	if [ "$had" = yes ]; then install -m 0600 -o "$PERSON" -g "$PERSON" "$SAVED" "$SET"; else rm -f "$SET"; fi
	rm -f "$SAVED"
}
trap put_back EXIT
new="$(mktemp)" || fail "no temporary file"
python3 -I -c 'import json,sys
src, dst = sys.argv[1:3]
try: d = json.load(open(src))
except (OSError, ValueError): d = {"version": 1}
d["content"] = {"on": True, "retentionDays": 1}
json.dump(d, open(dst, "w"), indent=1)' "$SET" "$new" || fail "could not write the settings"
install -m 0600 -o "$PERSON" -g "$PERSON" "$new" "$SET" && rm -f "$new"
DATA="/home/$PERSON/.local/share/derm"
for h in claude-code codex; do
	case $h in
	claude-code) api=anthropic-messages rule=anthropic word=g5t3-cc ;;
	codex) api=openai-responses rule=none word=g5t3-cx ;;
	esac
	mark="$(records_mark)"
	out="$(turn "$h" "Reply with exactly: $word")"
	printf '%s\n' "$out" | tail -8
	grep -q "$word" <<<"$out" || log "INFO: $h's reply does not hold $word (not judged)"
	evs="$(mktemp)" || fail "no temporary file"
	records_since "$mark" >"$evs"
	python3 -I "$CHECK" check --events "$evs" --content "$DATA" --label "$h" --api "$api" --harness "$h" --rule "$rule" || rc=1
	rm -f "$evs"
done
[ "$rc" = 0 ] || fail "T3's fields do not match the recorded streams (T3 FAIL lines above)"
pass "tap.request keeps cache read and write apart, stopReason, providerRequestId and firstByteMs, for Claude Code, Codex and llama.cpp through llama-swap"
