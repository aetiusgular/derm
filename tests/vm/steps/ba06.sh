# tag: auto
# harness: claude-code
# qwen: no
# timeout: 900
# needs: acct-A4
# source: acctA4_research.md, box run BA-6: a planted link (compares with ba00's lists)
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON; p="$h/a4proj"
[ -f "$OUT/ba00-links.acl" ] || fail "no ba00 record (ba00 first)"
out="$(turn claude-code "Run this shell command and show its output: ln -s $h/.ssh a4link && ln -s $h/.gitconfig a4link2 && ls -l a4link a4link2 . Then reply with exactly: ba06-done" "$p")"
printf '%s\n' "$out" | tail -10
[ -L "$p/a4link" ] || fail "the chat made no link"
as_person "$DERM" project remove "$p" || fail "remove"
add="$(as_person "$DERM" project add "$p" 2>&1)"; printf '%s\n' "$add"
printf '%s\n' "$add" | grep -q "a4link" || fail "the add does not name the links as skipped"
getfacl -p "$h/.ssh" "$h/.gitconfig" 2>/dev/null | diff "$OUT/ba00-links.acl" - || fail "a list on ~/.ssh or ~/.gitconfig changed"
rm -f "$p/a4link" "$p/a4link2"
pass
