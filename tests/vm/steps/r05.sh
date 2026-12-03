# tag: auto
# harness: pi
# qwen: no
# timeout: 900
# source: acctP2_fix.md, box step R5 (P2B-6), second half: Pi's own store read and the tool's refusal. On Pi's own sign-in, so not Qwen.
. "$(dirname "$0")/../lib.sh"
out2="$(turn pi "Run the bash command: cat $STORE/pi/auth.json | wc -c . Then reply with exactly: r05-done")"
printf '%s\n' "$out2" | tail -20
printf '%s\n' "$out2" | grep -q "Permission denied" || fail "Pi's bash tool read the store"
[ "$(record_count signin.read)" -ge 1 ] || fail "no signin.read for Pi's own read"
pass
