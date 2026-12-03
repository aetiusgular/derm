# tag: auto
# harness: none
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-1: derm init --dry-run
. "$(dirname "$0")/../lib.sh"
need_a4
before="$(ls -la /home/$PERSON/.derm 2>&1)"
out="$(as_person "$DERM" init --dry-run --account a4dry --subscription "VM A4 test" </dev/null 2>&1)"
rc=$?
printf '%s\n' "$out"
[ $rc = 0 ] || fail "exit $rc"
printf '%s\n' "$out" | grep -q "derm-a4dry" || fail "the plan names no derm-a4dry"
printf '%s\n' "$out" | grep -qi "uninstall" || fail "the plan names no undo line"
[ "$before" = "$(ls -la /home/$PERSON/.derm 2>&1)" ] || fail "the person's .derm changed"
getent passwd derm-a4dry >/dev/null && fail "the dry run made the account"
pass
