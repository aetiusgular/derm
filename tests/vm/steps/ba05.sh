# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-5: what the traverse opens outside a domain
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
# The contents are A4_PROBE_TEXT (lib.sh), which ba04 looks for: not the
# file's name, which a refused cat prints too (A1 fix 2).
as_person sh -c "printf '%s\\n' '$A4_PROBE_TEXT' > $h/a4-probe.txt && chmod 644 $h/a4-probe.txt"
as_account cat "$h/a4-probe.txt" | tee "$OUT/ba05-exposure.txt"
log "recorded: the account read ~/a4-probe.txt: $( [ -s "$OUT/ba05-exposure.txt" ] && echo yes || echo no) (C-3 (a))"
# The refusal must be ls's own: an ls that never ran as the account (sudo
# refused, the account gone) fails too and passed before (A2 suite round 1).
err="$(as_account ls "$h" 2>&1)" && fail "the account listed ~"
grep -q "Permission denied" <<<"$err" || fail "the account's ls ~ failed for another reason: $err"
pass
