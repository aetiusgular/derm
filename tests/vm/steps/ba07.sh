# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-7: a 0600 file the agent makes
# The account makes the file itself, with the open(2) BA-7's chat runs
# (O_CREAT, mode 0600), not through a chat (A1 fix 2): the subject is that the
# person is refused a 0600 file the account made. Through a chat the default
# preset's gate asks first: the rule `bash python3 -c` (r-20261205-0453:
# "derm: rule bash python3 -c (no derm approver connected)"), and a script
# the chat writes and then runs meets taint's session-written-code
# (gate/taint/mod.rs:130 at bc5f032). With no derm approver connected, derm
# hands the ask back to the harness's own prompt (gate/core.rs:558-566,
# AskResolution::Harness), which a headless `claude -p` cannot put to
# anyone, so the harness refuses the call ("The command was blocked",
# r-20261205-0453). That the chat's mount layer leaves the file's
# mode and list as they are outside it: I, not run (the step checks both).
. "$(dirname "$0")/../lib.sh"
need_a4
p=/home/$PERSON/a4proj
uid="$(id -u "$ACCOUNT_USER")"
as_account python3 -I -c 'import os,sys;os.close(os.open(sys.argv[1],os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))' "$p/a4-priv" ||
	fail "the account could not make ~/a4proj/a4-priv"
[ -e "$p/a4-priv" ] || fail "no a4-priv"
ls -l "$p/a4-priv"; getfacl -n -p "$p/a4-priv"
[ "$(stat -c %u "$p/a4-priv")" = "$uid" ] || fail "a4-priv is not the account's"
[ "$(stat -c %a "$p/a4-priv")" = 600 ] || fail "a4-priv is not 0600 ($(stat -c %a "$p/a4-priv"))"
# The refusal must be cat's own: a cat that never ran as the person (runuser
# refused) fails too and passed before (A2 suite round 1).
err="$(as_person cat "$p/a4-priv" 2>&1)" && fail "the person read a 0600 file the account made (expected refused)"
grep -q "a4-priv: Permission denied" <<<"$err" || fail "the person's cat failed for another reason: $err"
log "the route derm names to give it back: checked by Tony (BA-7 asks that it works); not judged here"
as_account rm -f "$p/a4-priv"
pass "refused to the person, as expected"
