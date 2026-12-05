# tag: auto
# harness: none
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-8: the undo
# Each file's entries are counted once and named by the "# file:" line above
# them (A1 fix 2). Before, `getfacl -R` over ~/a4proj and ~ listed each file
# under ~/a4proj twice, and `grep -B3` looked three lines above an entry, where
# getfacl prints "# owner:", "# group:" and "user::" (getfacl 2.3.2), so no
# file was found and the step exited 1 with no FAIL line (r-20261205-0453).
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
uid="$(id -u "$ACCOUNT_USER")"
out="$(as_person "$DERM" project remove "$h/a4proj" 2>&1)"; printf '%s\n' "$out"
# The account's entries, one line per file and entry: "<file>\t<entry>".
# getfacl's status is not read: a file that goes while it walks ~ makes it 1.
# Its listing must hold ~/a4proj and ~ themselves, so a walk that failed
# cannot pass as "no entries".
acl="$(getfacl -R -n -p "$h/a4proj" "$h" 2>/dev/null)"
for d in "$h/a4proj" "$h"; do
	printf '%s\n' "$acl" | grep -qxF "# file: $d" || fail "getfacl listed no $d"
done
ents="$(printf '%s\n' "$acl" | awk -v uid="$uid" '
	/^# file: / { f = substr($0, 9); next }
	$0 ~ "^(default:)?user:" uid ":" { print f "\t" $1 }' | sort -u)"
n="$(printf '%s' "$ents" | grep -c . || true)"
log "entries for $uid left: $n"
if [ "$n" != 0 ]; then
	printf '%s\n' "$ents"
	files="$(printf '%s\n' "$ents" | cut -f1 | sort -u)"
	while IFS= read -r f; do
		[ -n "$f" ] || fail "an entry for $uid under no \"# file:\" line"
		[ "$(stat -c %u "$f" 2>/dev/null)" = "$uid" ] || fail "an entry on $f, which the account does not own"
		printf '%s\n' "$out" | grep -qF "$f" || fail "an entry on $f the remove did not name"
	done <<<"$files"
fi
# ~ shows no + after, if it showed none before (ba00 kept its list).
if [ "$(grep -cE '^(user|group):[^:]+:' "$OUT/ba00-home.acl" 2>/dev/null || true)" = 0 ]; then
	[ "$(getfacl -n -p --skip-base "$h" 2>/dev/null | grep -c .)" = 0 ] || fail "the home still has a list and had none before"
fi
pass
