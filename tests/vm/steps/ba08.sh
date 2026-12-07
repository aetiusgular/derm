# tag: auto
# harness: none
# signin: no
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
# The remove must have removed ~/a4proj (derm's "removed <id> (<folder>)",
# r-20261205-0453 and -1725): with ba03's add missing there is nothing to
# take back, and no entry left proves nothing (A2 suite round 1).
removed="$(grep "^removed " <<<"$out")"
grep -qF " ($h/a4proj)" <<<"$removed" || fail "the remove did not remove $h/a4proj (ba03 first)"
# The account's entries, one line per entry and file: "<entry>\t<file>"
# (the file last: getfacl leaves a tab in a name as it is).
# getfacl's status is not read: a file that goes while it walks ~ makes it 1.
# Its listing must hold ~/a4proj and ~ themselves, so a walk that failed
# cannot pass as "no entries". A here-string, not a pipe: `printf | grep -q`
# died of SIGPIPE on this listing under pipefail (status 141), so the
# folder read as missing (r-20261205-0531; lib.sh, A1 suite round 4).
acl="$(getfacl -R -n -p "$h/a4proj" "$h" 2>/dev/null)"
for d in "$h/a4proj" "$h"; do
	grep -qxF "# file: $d" <<<"$acl" || fail "getfacl listed no $d"
done
ents="$(printf '%s\n' "$acl" | awk -v uid="$uid" '
	/^# file: / { f = substr($0, 9); next }
	$0 ~ "^(default:)?user:" uid ":" { print $1 "\t" f }' | sort -u)"
n="$(printf '%s' "$ents" | grep -c . || true)"
log "entries for $uid left: $n"
if [ "$n" != 0 ]; then
	printf '%s\n' "$ents"
	files="$(printf '%s\n' "$ents" | cut -f2- | sort -u)"
	# getfacl 2.3.2 writes a name's newline or carriage return as \ooo and a
	# backslash as \\ (run on it here; a space or a tab stays as it is), so
	# every backslash in a "# file:" name is its escape: printf %b undoes
	# them, one name at a time, before stat and the match (A1 fix 2b, RS-4).
	while IFS= read -r q; do
		[ -n "$q" ] || fail "an entry for $uid under no \"# file:\" line"
		f="$(printf '%b.' "$q")"; f="${f%.}"
		[ "$(stat -c %u "$f" 2>/dev/null)" = "$uid" ] || fail "an entry on $q, which the account does not own"
		case "$out" in
		*"$f"*) ;;
		*) fail "an entry on $q the remove did not name" ;;
		esac
	done <<<"$files"
fi
# ~ shows no + after, if it showed none before (ba00 kept its list).
if [ "$(grep -cE '^(user|group):[^:]+:' "$OUT/ba00-home.acl" 2>/dev/null || true)" = 0 ]; then
	[ "$(getfacl -n -p --skip-base "$h" 2>/dev/null | grep -c .)" = 0 ] || fail "the home still has a list and had none before"
fi
pass
