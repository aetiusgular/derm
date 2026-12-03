# tag: auto
# harness: none
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-8: the undo
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
uid="$(id -u "$ACCOUNT_USER")"
out="$(as_person "$DERM" project remove "$h/a4proj" 2>&1)"; printf '%s\n' "$out"
n="$(getfacl -R -n -p "$h/a4proj" "$h" 2>/dev/null | grep -cE "user:$uid:" || true)"
log "entries for $uid left: $n"
if [ "$n" != 0 ]; then
	getfacl -R -n -p "$h/a4proj" 2>/dev/null | grep -B3 -E "user:$uid:" | grep '^# file:' | sed 's/^# file: //' | while read -r f; do
		[ "$(stat -c %u "$f")" = "$uid" ] || fail "an entry on $f, which the account does not own"
		printf '%s\n' "$out" | grep -qF "$f" || fail "an entry on $f the remove did not name"
	done || exit 1
fi
# ~ shows no + after, if it showed none before (ba00 kept its list).
if [ "$(grep -cE '^(user|group):[^:]+:' "$OUT/ba00-home.acl" 2>/dev/null || true)" = 0 ]; then
	[ "$(getfacl -n -p --skip-base "$h" 2>/dev/null | grep -c .)" = 0 ] || fail "the home still has a list and had none before"
fi
pass
