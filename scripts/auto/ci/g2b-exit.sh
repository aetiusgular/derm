#!/bin/bash
# G2b stage 1, B2: the one way out of the Mac run (plan
# g2b_stage1_eval_plan.md 2.5, finding R2-1). g2b-mac.sh installs derm and two
# agent accounts and never takes them back out; only this program does, after a
# normal end, a failure, a time limit, a signal, a KILL or a restart alike. It
# works from the state file g2b-mac.sh wrote before its first install, and
# from nothing else.
#
#   sudo SUDO_USER=<the person> .../g2b-exit.sh
#
# When the state file says a sign-in was started, or an account's sign-in store
# holds a file whatever the state file says, it removes NOTHING and says
# STOPPED: an uninstall deletes the sign-in's file and does not end the sign-in
# at Anthropic. The logout that comes first then belongs to the sign-in part
# (B3), which is not built; until it is, this program cannot get past there.
# Ends 0 only when all this run installed is gone and the lists of users,
# groups, sudoers, sshd and LaunchDaemon files, pf's own state and the two deny
# files of cron and at are the ones from before (same_lists: what macOS itself
# changes in a deny file is a note); the state file goes last. derm's data in
# the person's home (projects, records) stays, and is named as LEFT. The
# runner's undo must refuse while the state file is there (B5).
# Written for /bin/bash 3.2. bridge-mac.sh gives it root_alone and notes_of, and
# the Mac runner's library deny_files and same_lists.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
# shellcheck source=scripts/auto/ci/bridge-mac.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/bridge-mac.sh"
# shellcheck source=scripts/auto/mac/lib/inventory.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../mac/lib/inventory.sh"
# Beside the runner's lock (steps/g2a-bridge's LOCK).
STATE=/private/var/db/derm-g2b-stage1.state
LOCK=/private/var/db/derm-g2b-stage1.lock
LIB=/usr/local/lib/derm
DERM_PLACES="$LIB /private/etc/derm /private/var/lib/derm /private/var/db/derm /private/etc/ssh/sshd_config.d/100-derm.conf /Library/LaunchDaemons/io.github.aetiusgular.derm.agents-pf.plist"
DENY="/usr/lib/cron/cron.deny /usr/lib/cron/at.deny"
# What g2b-mac.sh puts outside derm's own places: its work folder, the managed
# plist at an account's own path, and CI's sudoers line for M1 step 4.
WORK=/private/tmp/derm-m15
MANAGED="/Library/Managed Preferences"
CI_SUDOERS=/private/etc/sudoers.d/ci-derm-m1

there() { [ -e "$1" ] || [ -L "$1" ]; }
sha_of() { shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1; }
audit_uid() { id -A 2>/dev/null | sed -n 's/^auid=\([0-9][0-9]*\)$/\1/p' | head -n 1; }
sip_line() { csrutil status 2>/dev/null | head -n 1; }
# Who the person may be: the Mac runner's own user, and nobody else (plan 2.1:
# Tony's own sudo sets SUDO_USER to Tony). CI's runner has another name; it is
# taken only where SIP is off, which GitHub's images are and the Mac run never
# is (its step starts only with SIP on). The audit session must be that user's
# too, as derm's root copy asks. Prints why not.
person_ok() { # $1 the name, $2 its uid, $3 the audit user id, $4 csrutil's line
	case "$1" in
	derm-runner) ;;
	runner)
		case "$4" in
		"System Integrity Protection status: disabled"*) ;;
		*) echo "the person is runner, CI's own user, and SIP is not off here (${4:-unread})"; return 1 ;;
		esac
		;;
	*) echo "the person is '${1:-nobody}', not the runner's own user derm-runner"; return 1 ;;
	esac
	case "$2" in "" | 0 | *[!0-9]*) echo "$1 is no user here, or root (uid ${2:-none})"; return 1 ;; esac
	[ "$2" = "$3" ] || { echo "the audit session is uid ${3:-unread}'s, not $1's ($2)"; return 1; }
}

# The state file: one "<key> <value>" a line, "end" last. Every write is a
# whole new file and one rename, so a stop leaves the old one or the new one.
state_put() { # stdin: the lines; $1: "first" fails when a state file is there
	local new="$STATE.new"
	(umask 077 && rm -f "$new" && cat >"$new") || return 1
	[ "$(tail -n 1 "$new")" = end ] || { rm -f "$new"; return 1; }
	if [ "${1:-}" = first ]; then
		# link(2) fails when the name is taken, by a link too.
		/usr/bin/perl -e 'exit(link($ARGV[0], $ARGV[1]) ? 0 : 1)' "$new" "$STATE" || { rm -f "$new"; return 1; }
		rm -f "$new"
	else
		mv -f "$new" "$STATE"
	fi
}
places() { # the lists an install and its undo must leave as they were
	dscl . -list /Users | sort | sed 's/^/was user /'
	dscl . -list /Groups | sort | sed 's/^/was group /'
	local d
	for d in /private/etc/sudoers.d /private/etc/ssh/sshd_config.d /Library/LaunchDaemons; do
		ls -1A "$d" 2>/dev/null | sort | sed "s|^|was $d |"
	done
	pfctl -s info 2>/dev/null | sed -n 's/^\(Status: [A-Za-z]*\).*/was pf \1/p'
	pfctl -s rules 2>/dev/null | sed 's/^/was pf rule /'
	pfctl -s Anchors 2>/dev/null | sed 's/^ */was pf anchor /'
	pfctl -a com.apple/derm-agents -s rules 2>/dev/null | sed "s/^/was derm's pf rule /"
	# shellcheck disable=SC2086 # two files, one word each
	deny_files $DENY | sed 's/^/was /'
}
# One of the two programs at a time. A lock whose process is gone (by its pid
# and start time) is cleared. One with no pid yet may be a program between its
# mkdir and its pid line, so it is cleared only once it is over a minute old.
LOCKED=""
lock_take() {
	local pid was
	if ! mkdir -m 0700 "$LOCK" 2>/dev/null; then
		root_alone "$LOCK" >/dev/null && [ -d "$LOCK" ] || return 1
		pid="$(cat "$LOCK/pid" 2>/dev/null)" was="$(cat "$LOCK/start" 2>/dev/null)"
		case "$pid" in
		"" | *[!0-9]*) /usr/bin/perl -e 'my @s = lstat $ARGV[0]; exit(@s && time - $s[9] > 60 ? 0 : 1)' "$LOCK" || return 1 ;;
		*) [ "$(ps -o lstart= -p "$pid" 2>/dev/null)" = "$was" ] && return 1 ;;
		esac
		rm -f "$LOCK/pid" "$LOCK/start"
		rmdir "$LOCK" && mkdir -m 0700 "$LOCK" || return 1
	fi
	LOCKED=1
	ps -o lstart= -p $$ >"$LOCK/start" && echo $$ >"$LOCK/pid"
}
lock_drop() {
	[ -n "$LOCKED" ] || return 0
	rm -f "$LOCK/pid" "$LOCK/start"
	rmdir "$LOCK"
	LOCKED=""
}
state_begin() { # $1 the person, $2 the sha256 derm's root copy will have
	{
		echo "version 1"
		echo "run $(date -u '+%Y%m%dT%H%M%SZ')-$$"
		echo "person $1"
		echo "derm $2"
		echo "part B2"
		echo "signin no"
		# What this run may make outside derm's places, known before it does:
		# g2b-mac.sh refuses to start where the person has a policy file.
		[ -d "$MANAGED" ] && echo "managed there" || echo "managed absent"
		places
		echo end
	} | state_put first
}
state_add() { # $1 key, $2 value: before what it names is done
	{ sed '$d' "$STATE" && printf '%s %s\nend\n' "$1" "$2"; } | state_put
}
state_get() { sed -n "s/^$1 //p" "$STATE"; }
# Prints why the state file cannot be worked from.
state_bad() {
	local why k n
	why="$(root_alone "$(dirname "$STATE")" "$STATE")" || { echo "$why"; return 0; }
	[ -f "$STATE" ] || { echo "$STATE is not a file"; return 0; }
	[ "$(sed -n '1p' "$STATE")" = "version 1" ] && [ "$(tail -n 1 "$STATE")" = end ] || { echo "$STATE does not begin or end as g2b-mac.sh writes it"; return 0; }
	for k in run person derm part signin managed; do
		n="$(grep -c "^$k ." "$STATE")"
		[ "$n" = 1 ] || { echo "$STATE names $k $n times"; return 0; }
	done
	state_get derm | grep -qxE '[0-9a-f]{64}' || { echo "$STATE: derm's sha256 is not its shape"; return 0; }
	state_get tried | grep -vxE '[a-z0-9-]{1,15}' >/dev/null && { echo "$STATE: an account's name is not its shape"; return 0; }
	grep -q '^was user .' "$STATE" || { echo "$STATE holds no list from before"; return 0; }
	return 1
}

home_of() { dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | sed 's/^NFSHomeDirectory: //'; }
# Every program of this run that $1 the person runs (derm's daemon, derm run,
# the stand-in model, a listener) has the work folder's path in its arguments.
# Prints what would not end.
stop_person() {
	local n
	pkill -TERM -u "$1" -f "$WORK/" 2>/dev/null
	for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
		pgrep -u "$1" -f "$WORK/" >/dev/null 2>&1 || return 0
		[ "$n" = 10 ] && pkill -KILL -u "$1" -f "$WORK/" 2>/dev/null
		sleep 1
	done
	pgrep -u "$1" -f "$WORK/" | tr '\n' ' '
	return 1
}
# What g2b-mac.sh planted outside derm's places, by the state file and $1 the
# person: its own trap calls this, and this program again, for a run that was
# killed. In the person's home it is the person's own hand that removes, so a
# link there reaches nothing the person could not; a link is left and named.
# Prints what it could not remove.
unplant() {
	local ph slug said=""
	ph="$(home_of "$1")"
	if [ -z "$ph" ]; then said="no home of $1's was found"; else
		# shellcheck disable=SC2016 # the person's shell reads these
		said="$(cd / && sudo -n -H -u "$1" /bin/sh -c '
			d="$1/.derm" f="$1/.derm/policy.json"
			if [ -L "$d" ] || [ -L "$f" ]; then echo "$f is by a link: not touched"; exit; fi
			[ -e "$f" ] || exit 0
			/bin/rm -f "$f"
			[ ! -e "$f" ] || echo "$f"' _ "$ph" 2>&1)"
	fi
	for slug in $(state_get tried 2>/dev/null); do
		rm -f "$MANAGED/derm-$slug/com.anthropic.claudecode.plist"
		rmdir "$MANAGED/derm-$slug" 2>/dev/null
		there "$MANAGED/derm-$slug" && said="$said $MANAGED/derm-$slug"
	done
	[ "$(state_get managed 2>/dev/null)" = absent ] && rmdir "$MANAGED" 2>/dev/null
	rm -f "$CI_SUDOERS"
	[ -z "$said" ] || { echo "$said"; return 1; }
}
# A sign-in's file in an account's store, by crates/derm-cli's agents/signin.rs
# STORES. A link on the way counts: what is behind it is not looked at. An
# empty file (the sweep's own check makes one) holds no sign-in.
STORE_FILES="claude-code/.credentials.json codex/auth.json pi/auth.json"
signin_file() { # prints the first one found
	local slug s f
	for slug in $(state_get tried); do
		s="/private/var/lib/derm/agents/$slug/signin"
		[ -L "$s" ] && { echo "$s (a link)"; return 0; }
		for f in $STORE_FILES; do
			[ -L "$s/${f%/*}" ] && { echo "$s/${f%/*} (a link)"; return 0; }
			{ [ -L "$s/$f" ] || [ -s "$s/$f" ]; } && { echo "$s/$f"; return 0; }
		done
	done
	return 1
}

EXIT_FAILED=0
right() { echo "  pass: $*"; }
wrong() { echo "  FAIL: $*"; EXIT_FAILED=$((EXIT_FAILED + 1)); }
stopped() { echo "g2b-exit: STOPPED: $*"; }
known() { # $1 slug: derm's registry names it, or the user is there
	id "derm-$1" >/dev/null 2>&1 || grep -q "\"derm-$1\"" /private/etc/derm/agents.json 2>/dev/null
}
# The way out. 0: all gone. 1: an undo or the compare failed, the state file
# stays. 3: no state file. 4: stopped, nothing removed.
way_out() {
	local why person slug d left uid tried
	if ! there "$STATE"; then
		echo "g2b-exit: no state file at $STATE: no run was started, or its end was reached; nothing changed"
		for d in $DERM_PLACES "$WORK" "$CI_SUDOERS"; do there "$d" && echo "  LEFT: $d is there, and no state file says whose it is: look at it by hand"; done
		return 3
	fi
	if why="$(state_bad)"; then
		stopped "$why; nothing was removed. By hand: keep a copy of that file; sign the accounts derm-cim15 and derm-cim15b out if either was signed in, then run $LIB/agent-user/uninstall.sh --account cim15b, then --account cim15, look at $WORK and the person's ~/.derm/policy.json, and remove the state file last"
		return 4
	fi
	person="$(state_get person)"
	echo "g2b-exit: run $(state_get run), part $(state_get part), accounts $(state_get tried | tr '\n' ' ')"
	if [ "$(state_get signin)" != no ]; then
		stopped "a sign-in may be live; nothing was removed. The state file says a sign-in was started, and an uninstall does not end one at Anthropic; its logout comes first (B3)"
		return 4
	fi
	if why="$(signin_file)"; then
		stopped "a sign-in may be live; nothing was removed. The state file says none was started, but there is $why. Sign that account out first (derm agents logout), then start this again"
		return 4
	fi
	if ! why="$(person_ok "$person" "$(id -u "$person" 2>/dev/null)" "$(audit_uid)" "$(sip_line)")"; then
		stopped "$why; nothing was removed"
		return 4
	fi
	tried="$(state_get tried)"
	if there "$LIB/bin/derm" || there "$LIB/agent-user/uninstall.sh"; then
		if ! why="$(root_alone /usr/local /usr/local/lib "$LIB" "$LIB/bin" "$LIB/bin/derm" "$LIB/agent-user" "$LIB/agent-user/uninstall.sh")"; then
			stopped "derm's root copy is not root's alone ($why); nothing was removed"
			return 4
		fi
		if [ "$(sha_of "$LIB/bin/derm")" != "$(state_get derm)" ]; then
			stopped "$LIB/bin/derm is not the copy this run installed; nothing was removed. By hand: look at who changed it, put the bundle's bin/derm back there (root:wheel, 0755), and start this again"
			return 4
		fi
	else
		left=""
		for slug in $tried; do known "$slug" && left="$left derm-$slug"; done
		if [ -n "$left" ]; then
			stopped "derm's root copy is gone and these accounts are there:$left; nothing was removed. By hand: put the bundle's bin/derm at $LIB/bin/derm (root:wheel, 0755) with install.sh, or remove each with sysadminctl -deleteUser, then start this again"
			return 4
		fi
	fi
	why="$(stop_person "$person")" && right "no program of this run is running as $person" || wrong "still running as $person: pids $why"
	why="$(unplant "$person")" && right "what the run put outside derm's places is gone" || wrong "left: $why"
	# A killed run's chats: this run's own accounts, by name.
	for slug in $tried; do id "derm-$slug" >/dev/null 2>&1 && pkill -KILL -u "derm-$slug" 2>/dev/null; done
	export SUDO_USER="$person"
	S="$(/usr/bin/mktemp -d /private/var/root/derm-g2b-exit.XXXXXX)" || { stopped "no work folder"; return 4; }
	# The last account's undo takes derm's root copy with it, so the second
	# account goes first.
	for slug in $(printf '%s\n' "$tried" | sed -n '1!G;h;$p'); do
		if ! known "$slug"; then
			echo "  note: derm-$slug: its install was tried and left no account and no registry entry"
		elif "$LIB/agent-user/uninstall.sh" --account "$slug" --yes </dev/null >"$S/undo.out" 2>&1; then
			right "derm's undo took derm-$slug back out"
		else
			wrong "derm's undo of derm-$slug did not finish"
			notes_of "derm-$slug's undo" "$S/undo.out"
		fi
	done
	# Its fixed name. Root's alone, or it is not the run's and is named below.
	if there "$WORK" && root_alone "$WORK" >/dev/null && [ -d "$WORK" ]; then rm -rf "$WORK"; fi
	left=""
	for d in $DERM_PLACES "$WORK" "$CI_SUDOERS"; do there "$d" && left="$left $d"; done
	[ -z "$left" ] && right "nothing of derm's is left in its places" || wrong "left:$left"
	left=""
	# shellcheck disable=SC2086 # two files, one word each. By cat: grep exits 2
	# when one of them is missing, whatever it found in the other.
	for slug in $tried; do cat $DENY 2>/dev/null | grep -xF "derm-$slug" >/dev/null && left="$left derm-$slug"; done
	[ -z "$left" ] && right "no cron or at deny line of an account is left" || wrong "a deny line is left of$left"
	left=""
	for uid in $(state_get uid); do
		# launchd may take a moment to end the last of them.
		for _ in 1 2 3 4 5 6 7 8 9 10; do ps -axo uid= | tr -d ' ' | grep -qx "$uid" || continue 2; sleep 1; done
		left="$left $uid"
	done
	[ -z "$left" ] && right "no process of an account's uid is running" || wrong "processes run as uid$left"
	if sed -n 's/^was //p' "$STATE" >"$S/before" && places | sed 's/^was //' >"$S/after" && same_lists "$S/before" "$S/after" >"$S/changed"; then
		right "users, groups, sudoers.d, sshd_config.d, LaunchDaemons, pf and the deny files are as before"
	else
		wrong "changed since before (< gone, > new): $(sed -e '/^note: /d' -e 's/^diff \([<>]\) /\1 was /' "$S/changed" | tr '\n' ';' | cut -c1-600)"
	fi
	sed -n 's/^note: /  note: /p' "$S/changed"
	rm -rf "$S"
	S=""
	if [ "$EXIT_FAILED" != 0 ]; then
		echo "g2b-exit: FAIL: $EXIT_FAILED wrong; the state file stays, so start this again once it is mended"
		return 1
	fi
	d="$(home_of "$person")"
	for left in "$d/.derm" "$d/Library/Application Support/derm"; do there "$left" && echo "  LEFT: $left (derm's data in $person's home: projects, sign-in modes, records; not touched)"; done
	rm -f "$STATE"
	echo "g2b-exit: PASS: everything this run installed is gone"
}
# Sourced (g2b-mac.sh, test_g2b_mac.py), it stops here.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0
# Out of the folder it was started in (why: ../mac/steps/g2a-bridge).
cd / || exit 2
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || { echo "run as root on macOS" >&2; exit 2; }
lock_take || { stopped "g2b-mac.sh or another g2b-exit.sh is running, or was stopped as it began, less than a minute ago ($LOCK); nothing was removed"; exit 4; }
trap lock_drop EXIT
way_out
