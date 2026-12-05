# tag: auto
# harness: none
# qwen: no
# timeout: 600
# needs: acct-A4
# source: acctA4_research.md, box run BA-10: the uninstaller with a project registered; Tony's call C-1 (a) (parallel_build_accounts.md 8.11): the grant is taken back "on derm project remove and by the uninstaller" (uninstall-account.sh step 2b, lane acct-A4 at bc5f032; acctA4_review2.md Look out 13)
. "$(dirname "$0")/../lib.sh"
need_a4
install_account || fail "could not install the account $ACCOUNT again"
h=/home/$PERSON
uid="$(id -u "$ACCOUNT_USER")"; gid="$(getent group derm-agents | cut -d: -f3)"
[ -n "$uid" ] && [ -n "$gid" ] || fail "no account or group"
# The uninstaller finds the person's registry through the tmpfiles file
# install.sh --account wrote for the person (uninstall-account.sh, REGS);
# without it there is nothing to take back from, and the step tests nothing.
[ -f "/etc/tmpfiles.d/derm-accounts-$PERSON.conf" ] || fail "no /etc/tmpfiles.d/derm-accounts-$PERSON.conf: the uninstaller would see no registry"
as_person mkdir -p "$h/a4proj"
as_person "$DERM" project add "$h/a4proj" || fail "project add"
getfacl -n -p "$h/a4proj" | grep -qE "^user:$uid:" || fail "project add gave $h/a4proj no entry for uid $uid"
# The stores are bind mounts of /srv/signin: an uninstall that removes the
# home with one still mounted would delete Tony's stored sign-in (the review's
# finding 18).
for hn in claude-code codex pi; do
	mountpoint -q "$STORE/$hn" && umount "$STORE/$hn"
	mountpoint -q "$STORE/$hn" && fail "$STORE/$hn is still mounted: no uninstall"
done
out="$(/usr/local/libexec/derm/agent-user/uninstall.sh --account "$ACCOUNT" --yes 2>&1)"
printf '%s\n' "$out" | tail -40
# Under C-1 (a) the uninstaller takes the uid's entries back itself (step
# 2b): this replaces the superseded contract's checks (the group kept for
# the lists, setfacl -x lines the person ran), and the step runs no setfacl.
# 1. The take-back ran and named the project.
printf '%s\n' "$out" | grep -q "^== 2b\. " || fail "no step 2b (the take-back)"
printf '%s\n' "$out" | grep -qF "$h/a4proj: uid $uid taken off" || fail "step 2b did not name $h/a4proj"
printf '%s\n' "$out" | grep -q "not every list was changed" && fail "step 2b could not take every entry back"
printf '%s\n' "$out" | grep -q "still name uid" && fail "lists still name uid $uid after the uninstall"
# 2. No entry for the uid is left, read from the lists themselves: the
# registered projects, and the home itself (its traverse entry, C-3 (a)).
left="$({ getfacl -R -n -p "$h/a4proj" "$PA" "$PB"; getfacl -n -p "$h"; } 2>/dev/null | grep -E "^(default:)?user:$uid:" || true)"
[ -z "$left" ] || fail "entries for uid $uid left: $left"
# 3. The uid file, kept only until the take-back is done, is gone.
[ ! -e "/etc/derm/uninstall-$ACCOUNT.uid" ] || fail "/etc/derm/uninstall-$ACCOUNT.uid is still there"
# 4. The group follows step 6's rule: with no account left and no "kept:"
# line it is deleted; otherwise it stays and step 6 names why.
if printf '%s\n' "$out" | grep -qx "   accounts left: 0" && ! printf '%s\n' "$out" | grep -q "^   kept:"; then
	printf '%s\n' "$out" | grep -qxF '   $ groupdel derm-agents' || fail "step 6 did not run groupdel"
	getent group derm-agents >/dev/null && fail "derm-agents is still there after step 6's groupdel"
else
	kept="$(printf '%s\n' "$out" | grep "^   kept:" | head -1)"
	[ -n "$kept" ] || fail "the group is kept with no reason named in step 6"
	getent group derm-agents >/dev/null || fail "derm-agents removed while step 6 says: $kept"
	log "group kept: $kept"
fi
pass "step 2b took uid $uid back; the group $(getent group derm-agents >/dev/null && echo kept || echo removed)"
