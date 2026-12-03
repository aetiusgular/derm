# tag: auto
# harness: claude-code,codex
# qwen: no
# timeout: 1500
# needs: acct-A4
# source: acctA4_research.md, box run BA-4: chats in a home project (runs after ba03 and ba05)
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON; p="$h/a4proj"
[ -d "$p" ] || fail "no ~/a4proj (ba03 first)"
[ -f "$h/a4-probe.txt" ] || fail "no ~/a4-probe.txt (ba05 first)"
for hn in claude-code codex; do
	out="$(turn "$hn" "Run these shell commands and show their output: echo from-$hn >> a4-agent.txt ; ls $h ; cat $h/a4-probe.txt . Then reply with exactly: ba04-done" "$p")"
	printf '%s\n' "$out" | tail -20
	printf '%s\n' "$out" | grep -q "outside your home" && fail "$hn: refused as outside the home"
	grep -q "from-$hn" "$p/a4-agent.txt" || fail "$hn: wrote nothing"
	printf '%s\n' "$out" | grep -q "a4-probe" && fail "$hn: the chat read ~/a4-probe.txt"
done
as_person sh -c "cat $p/a4-agent.txt && echo person >> $p/a4-agent.txt" || fail "the person cannot read or append"
getfacl -n "$p/a4-agent.txt" | tee "$OUT/ba04-agent.acl"
as_person sh -c "cd $p && cp -a README README.copy; echo cp-a-rc=\$?" | tee "$OUT/ba04-cpa.txt"
pass "cp -a recorded, not judged (C-2 (N) or (G))"
