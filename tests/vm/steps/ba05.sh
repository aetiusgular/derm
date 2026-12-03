# tag: auto
# harness: none
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-5: what the traverse opens outside a domain
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
as_person sh -c "echo a4-probe > $h/a4-probe.txt && chmod 644 $h/a4-probe.txt"
as_account cat "$h/a4-probe.txt" | tee "$OUT/ba05-exposure.txt"
log "recorded: the account read ~/a4-probe.txt: $( [ -s "$OUT/ba05-exposure.txt" ] && echo yes || echo no) (C-3 (a))"
as_account ls "$h" >/dev/null 2>&1 && fail "the account listed ~"
pass
