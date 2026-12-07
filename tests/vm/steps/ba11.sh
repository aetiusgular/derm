# tag: auto
# harness: claude-code
# signin: yes
# qwen: no
# timeout: 900
# needs: acct-A4
# source: acctA4_research.md, box run BA-11: the old route still works (before ba10)
. "$(dirname "$0")/../lib.sh"
need_a4
d=/srv/agents/a4old
install -d -o "$PERSON" -g derm-agents -m 2770 "$d"
as_person "$DERM" project add "$d" || fail "project add"
out="$(turn claude-code "Run this shell command: echo old > a4old.txt . Then reply with exactly: ba11-done" "$d")"
printf '%s\n' "$out" | tail -10
[ -f "$d/a4old.txt" ] || fail "the chat wrote nothing"
as_person "$DERM" project remove "$d" && rm -rf "$d"
pass
