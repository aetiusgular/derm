# tag: auto
# harness: none
# qwen: no
# timeout: 600
# needs: acct-A4
# source: acctA4_research.md, box run BA-10: the uninstaller with a list left (the last step; it removes the account)
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
uid="$(id -u "$ACCOUNT_USER")"; gid="$(getent group derm-agents | cut -d: -f3)"
[ -n "$uid" ] && [ -n "$gid" ] || fail "no account or group (run before r10, which removes them)"
as_person mkdir -p "$h/a4proj"
as_person "$DERM" project add "$h/a4proj" || fail "project add"
# The stores are bind mounts of /srv/signin: an uninstall that removes the
# home with one still mounted would delete Tony's stored sign-in (the review's
# finding 18).
for hn in claude-code codex pi; do
	mountpoint -q "$STORE/$hn" && umount "$STORE/$hn"
	mountpoint -q "$STORE/$hn" && fail "$STORE/$hn is still mounted: no uninstall"
done
out="$(/usr/local/libexec/derm/agent-user/uninstall.sh --account "$ACCOUNT" --yes 2>&1)"
printf '%s\n' "$out" | tail -40
getent group derm-agents >/dev/null || fail "derm-agents removed while lists name it"
printf '%s\n' "$out" | grep -qF "$h/a4proj" || fail "the home project a4proj not named"
printf '%s\n' "$out" | grep -q "setfacl -x" || fail "no setfacl -x lines"
setfacl -R -x "u:$uid,d:u:$uid" "$h/a4proj"; setfacl -x "u:$uid" "$h"; setfacl -R -x "g:$gid,d:g:$gid" "$h/a4proj"
groupdel derm-agents
[ "$(getfacl -R -n -p "$h/a4proj" "$h" 2>/dev/null | grep -cE ":($uid|$gid):" || true)" = 0 ] || fail "entries left after the printed undo"
rm -rf "$h/a4proj"
pass
