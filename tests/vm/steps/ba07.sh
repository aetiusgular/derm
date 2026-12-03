# tag: auto
# harness: claude-code
# qwen: no
# timeout: 900
# needs: acct-A4
# source: acctA4_research.md, box run BA-7: a 0600 file the agent makes
. "$(dirname "$0")/../lib.sh"
need_a4
p=/home/$PERSON/a4proj
out="$(turn claude-code "Run this shell command: python3 -c \"import os;os.close(os.open('a4-priv',os.O_CREAT|os.O_WRONLY,0o600))\" . Then reply with exactly: ba07-done" "$p")"
printf '%s\n' "$out" | tail -10
[ -e "$p/a4-priv" ] || fail "no a4-priv"
as_person cat "$p/a4-priv" >/dev/null 2>&1 && fail "the person read a 0600 file the account made (expected refused)"
log "the route derm names to give it back: checked by Tony (BA-7 asks that it works); not judged here"
as_account rm -f "$p/a4-priv"
pass "refused to the person, as expected"
