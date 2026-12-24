#!/bin/bash
# The Mac runner's work as a person starts it by hand, whole, on a throwaway
# macOS runner (goal G2a line 6; goal G2b stage 1).
#
# At the Mac it is started with sudo from a terminal, and its work runs as
# derm-runner, in an audit session that the step opens, with no terminal. CI ran
# the bundle as its own user, and the step by hand only as far as its fetch. So
# the first whole run by hand stopped at a line that no CI run had met there:
# "nohup: can't detach from console: No such process". nohup fails so for a user
# whose session launchd does not know: for derm-runner in the step's session and
# in the job's own (macOS 26.7.3, which gives another reason after the last colon,
# and 27.0.1; run 51261296503), and not for CI's user.
#
#   sudo DERM_ROOT_MACOS_TEST=1 scripts/auto/ci/by-hand.sh bridge <bridge-mac.tar>
#   sudo DERM_ROOT_MACOS_TEST=1 scripts/auto/ci/by-hand.sh g2b <bridge-mac.tar>
#
# Both begin with the root block itself (root-block.sh), so derm-runner, its
# sudo rule and the installed step are the Mac's. And both are started in a folder
# that only the person who starts them may enter, as a home is. That stays so: the
# scripts once ran derm-runner's and the accounts' programs in the folder they were
# started in, and nine checks failed here that passed in the job's own session (job
# 158420536004, macOS 27.0.1).
#
# - bridge: the installed step g2a-bridge, from its first check to its last line,
#   started with a person's own sudo. Two lines of it are changed, and shown: SIP
#   reads as on, and curl is answered with the bundle that this run built, which
#   root's pin names. All that comes after the fetch is the step's own: its audit
#   session, its time limits, the tests, the undo, the inventories and its result
#   file.
# - g2b: the parts of stage 1 in the same bundle: g2b-mac.sh, the rehearsal of
#   its turns, and its one way out. Their step is not in this repository yet, so
#   they are started as g2a-bridge starts its tests: by the installed step's
#   open_session, read out of it and never written here again, each part with
#   that environment, a time limit, no terminal and nothing on its stdin.
#
# What still differs from the Mac, so that no pass here shows it:
# - SIP is off and TCC with it: macOS refuses root nothing, with or without Full
#   Disk Access, and the step's own check of SIP is overridden;
# - the fetch: the job bridge-artifact makes the real one, the step's way;
# - the start: no terminal at this end either, a folder that is like a home and is
#   none, a sudo that asks for no password, this job's own launchd session, and no
#   app that macOS keeps track of, so its attribute com.apple.provenance is on
#   nothing;
# - derm-runner: made minutes before, with a made-up key and address, and floor 0;
# - the machine: its macOS version, developer tools whose licence is accepted, no
#   traces of earlier runs, no rules of other software in pf and no VPN;
# - stage 1's own step, which is not here: what it does around these parts.
#
# Never run it on a person's Mac: it makes the user derm-runner and leaves it,
# and it stops where SIP is on. Written for /bin/bash 3.2 and BSD tools. Exit 0
# when every check passed.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAC="$HERE/../mac"
LIB=/usr/local/lib/derm-auto ETC=/usr/local/etc/derm-auto DB=/private/var/db
STEP=$LIB/steps/g2a-bridge RECORD=$DB/derm-g2a-bridge.txt
PASSED=0 FAILED=0
# The runner's own readers (dscl_read, nested_groups, deny_files) and its time
# limit (lim).
# shellcheck source=scripts/auto/mac/lib/inventory.sh
. "$MAC/lib/inventory.sh"

ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
note() { echo "  note: $*"; }
say() { echo "== $(date -u +%H:%M:%S) $*"; }
there() { [ -e "$1" ] || [ -L "$1" ]; }

# --- What of the step CI must change, and what it reads out of it.

# The step $1 with SIP read as on, and $2 first on its PATH.
for_ci() { sed -e 's|^sip_on() {$|sip_on() { return 0|' -e "s|^PATH=/usr/bin:|PATH=$2:/usr/bin:|" "$1"; }

# A curl for the step's fetch and for nothing else: install.sh and the chats run
# theirs by its path or on a PATH of their own. Like GitHub it says 401 to a
# fetch with no token (CI run 50319835872). What was asked is kept beside it.
stand_in_curl() { # $1 the folder it goes in, $2 the zip it serves
	mkdir -p "$1" && cat >"$1/curl" <<-EOF && chmod 0755 "$1/curl"
		#!/bin/sh
		# by-hand.sh's, in curl's place for the step's fetch alone.
		[ "\$1" = --version ] && exec /usr/bin/curl --version
		echo "\$*" >>"$1/asked"
		out="" head=""
		while [ \$# -gt 0 ]; do
			case \$1 in
			--output) out=\$2 && shift ;;
			--header) head=\${2#@} && shift ;;
			esac
			shift
		done
		if [ -n "\$head" ] && grep -q '^Authorization: Bearer [A-Za-z0-9_]' "\$head"; then
			cp "$2" "\$out" && printf 200
		else
			printf 401
		fi
	EOF
}

# Root's pin of the zip $1, whose tar is $2: the five lines the driver writes
# from what CI built (the commit is the one the tar's own MANIFEST names).
pin_of() {
	printf 'repo aetiusgular/derm\ncommit %s\nartifact 1\nbytes %s\nsha256 %s\n' \
		"$(tar -xOf "$2" ./MANIFEST | sed -n 's/^commit \([0-9a-f]\{40\}\)$/\1/p')" "$(wc -c <"$1" | tr -d ' ')" "$(shasum -a 256 "$1" | cut -d' ' -f1)"
}

# A script that runs its words in a session of the step $1's own making.
session_of() {
	sed -n -e '/^AUDIT_PERL=/p' -e '/^open_session() {$/,/^}$/p' "$1"
	echo 'open_session "$@"'
}

# --- G2b stage 1's parts, inside that session. Whatever one did, the next runs:
# the way out most of all.
parts() { # $1 the unpacked bundle, $2 the file for each part's exit
	local b="$1" ci="$1/scripts/auto/ci" exits="$2"
	part() { # $1 its name, $2 seconds, $3 seconds more after TERM; the rest: variables, and the program
		local name="$1" secs="$2" grace="$3"
		shift 3
		echo
		say "by hand: $name"
		/usr/bin/perl "$ci/g2b/limited.pl" "$secs" "$grace" /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C SUDO_USER=derm-runner DERM_ROOT_MACOS_TEST=1 \
			DERM_CI_DERM="$b/bin/derm" DERM_CI_DAEMON="$b/bin/derm-daemon" "$@" </dev/null
		echo "$name $?" >>"$exits"
	}
	part g2b-mac.sh 2400 120 /bin/bash "$ci/g2b-mac.sh"
	part turns.sh 1200 60 DERM_G2B_EVIDENCE="$b/evidence" /bin/bash "$ci/g2b/turns.sh" rehearse
	part g2b-exit.sh 600 60 /bin/bash "$ci/g2b-exit.sh"
}

# --- The runs.

# The root block, with a key made here, a made-up rig address and floor 0, as
# mac-runner.sh runs it. That script tests the block; this one needs its runner.
the_runner() {
	[ -x "$STEP" ] && id derm-runner >/dev/null 2>&1 && return 0
	say "the runner's root block"
	dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1 || lim 60 dseditgroup -o create com.apple.access_ssh </dev/null
	# The images nest groups in it, on which the block rightly stops.
	[ -z "$(nested_groups)" ] || dscl . -delete /Groups/com.apple.access_ssh NestedGroups
	lim 60 ssh-keygen -q -t ed25519 -N '' -C derm-runner-ci -f "$S/key" </dev/null || return 1
	# Its body stands between the paste's first two lines and its last three.
	sed -e '1,2d' "$MAC/root-block.sh" | sed -e '$d' | sed -e '$d' | sed -e '$d' |
		sed -e "s|^RIG_KEY=.*|RIG_KEY='$(cat "$S/key.pub")'|" -e "s|^RIG_ADDR=.*|RIG_ADDR='100.64.0.1'|" -e "s|^FLOOR_GB=.*|FLOOR_GB='0'|" \
			-e "s|^MODE=.*|MODE='install'|" >"$S/block.sh"
	DERM_RUNNER_CI=1 lim 300 /bin/bash "$S/block.sh" </dev/null >"$S/block.out" 2>&1
	if grep -qx 'derm-runner block: done' "$S/block.out"; then ok "the root block put the runner in place"; else
		bad "the root block did not end done:"
		tail -n 20 "$S/block.out" | sed 's/^/    /'
		return 1
	fi
}
audit_user() { id -A 2>/dev/null | sed -n 's/^auid=\([0-9][0-9]*\)$/\1/p'; }
# The two deny files as they are now, for the reader: as macOS's ls has them, and
# as the step's inventory does (never what an attribute holds). Until something
# writes to cron.deny it is compressed (so on macOS 26.7.3 and 27.0.1, run
# 51261296503), and derm's write drops that: the record then has the compare's
# note. The attribute com.apple.provenance never comes here.
show_deny_files() {
	set -- "$1" /private/var/at/cron.deny /private/var/at/at.deny
	echo "    the two deny files $1:"
	ls -lOe@ "$2" "$3" 2>&1 | sed 's/^/      /'
	deny_files "$2" "$3" | sed 's/^/      /'
}

# What is so in the step's session. nohup is asked because it stopped the Mac's
# first run by hand: it fails where launchd does not know the user's session. If
# it worked here, derm-runner would have what it has not at the Mac, and a pass
# would say nothing of the run there.
in_session() { # by a shell of lim's, as the step does: setsid(2) takes no leader of a process group
	lim 20 /bin/sh -c '"$@"; exit $?' _ /bin/sh "$S/session.sh" "$@" </dev/null 2>&1
}
the_session() {
	local out code
	session_of "$STEP" >"$S/session.sh"
	out="$(cd "$START" && in_session /usr/bin/perl -e '$| = 1; print "HUP ", $SIG{HUP} // "DEFAULT", ", terminal ", (open(my $t, "<", "/dev/tty") ? "there" : "none"),
		", process group ", (getpgrp(0) == $$ ? "new" : "not new"), ", "; exec "/usr/bin/id", "-A"' | tr '\n' ' ')"
	case "$out" in
	"HUP IGNORE, terminal none, process group new, auid=$WANT "*) ok "the step's session: derm-runner's audit user, a process session of its own, no terminal, hangups ignored" ;;
	*) bad "the step's session: $out" ;;
	esac
	out="$(lim 20 /usr/bin/sudo -n -u derm-runner /usr/bin/nohup /usr/bin/true </dev/null 2>&1)"
	note "nohup, as derm-runner, in this job's session: exit $?${out:+, $out}"
	out="$(in_session /usr/bin/sudo -n -u derm-runner /usr/bin/nohup /usr/bin/true)"
	code=$?
	case "$code:$out" in
	127:*"can't detach from console"*) ok "as at the Mac, nohup cannot detach in the step's session: $out" ;;
	*) bad "nohup does not fail in the step's session as it does at the Mac: exit $code${out:+, $out}" ;;
	esac
}

# That note is a check of its own wherever the flag was there before the run ($1 is
# what stat said then) and is not after it.
flag() { stat -f %Sf /private/var/at/cron.deny 2>/dev/null; }
the_flags_note() {
	local now
	now="$(flag)"
	if [ "$1" != compressed ] || [ "$now" = compressed ]; then
		note "cron.deny's flags: ${1:-not read} before, ${now:-not read} now: no flag that went, so no note to look for"
	elif grep -qxF "note: /private/var/at/cron.deny: flag compressed went (macOS's own, not compared)" "$RECORD" 2>/dev/null; then
		ok "cron.deny came compressed, derm's write dropped that, and the record notes it"
	else
		bad "cron.deny came compressed and is not now, and the record has no note of it"
	fi
}

nothing_left() { # $1 after what; the rest: more places that it empties
	local d left="" after="$1"
	shift
	for d in /usr/local/lib/derm /private/etc/derm /private/var/lib/derm "$DB/derm" /private/etc/ssh/sshd_config.d/100-derm.conf /private/etc/sudoers.d/derm-* \
		/Library/LaunchDaemons/io.github.aetiusgular.derm.agents-pf.plist /private/var/root/derm-g2a-bridge.* /private/tmp/derm-g2a-bridge.* /private/tmp/derm-m15* \
		"$DB/derm-g2a-bridge.lock" "$DB"/derm-g2b-stage1.* "$@"; do there "$d" && left="$left $d"; done
	for d in derm-cim15 derm-cim15b; do id "$d" >/dev/null 2>&1 && left="$left the user $d"; done
	pgrep -u derm-runner -f derm- >/dev/null 2>&1 && left="$left programs of derm-runner's: $(pgrep -lu derm-runner -f derm- | tr '\n' ' ')"
	[ -z "$left" ] && ok "after $after nothing of derm's or of the tests' is left" || bad "after $after this is left:$left"
}

bridge() {
	local rc last out was
	the_session
	[ "$(basename "$BUNDLE")" = bridge-mac.tar ] && (cd "$(dirname "$BUNDLE")" && zip -q -X "$S/a.zip" bridge-mac.tar) || { bad "no zip of the bundle"; return; }
	pin_of "$S/a.zip" "$BUNDLE" >"$ETC/g2a-bridge.pin"
	(umask 077 && echo ci_not_a_token >"$ETC/g2a-bridge.read-token")
	stand_in_curl "$S/bin" "$S/a.zip"
	for_ci "$STEP" "$S/bin" >"$S/step"
	echo "    the installed step and the copy started here:"
	diff "$STEP" "$S/step" | sed 's/^/      /'
	[ "$(diff "$STEP" "$S/step" | grep -c '^[<>]')" = 4 ] && ok "the copy is the installed step but for two lines: SIP, and whose curl answers the fetch" || bad "the copy differs from the installed step in other than two lines"
	show_deny_files "before"
	was="$(flag)"
	say "the step, started by hand by $WHO"
	(cd "$START" && lim 1500 /usr/bin/sudo -n -u "$WHO" /usr/bin/sudo -n /bin/sh "$S/step") </dev/null >"$S/said" 2>&1
	rc=$?
	sed 's/^/    /' "$S/said"
	# It may have stopped waiting: the work goes on, and is waited for here.
	[ "$rc" = 3 ] && for _ in $(seq 120); do [ -f "$RECORD" ] && break; sleep 5; done
	say "the step has ended"
	last="$(tail -n 1 "$RECORD" 2>/dev/null)"
	if [ "$rc" = 0 ] && printf '%s\n' "$last" | grep -qE '^g2a-bridge: end: PASS \(tests 6 to 12: PASS, [1-9][0-9]* passed, 0 failed, exit 0; inventory: equal\)$'; then
		ok "the step by hand, from its first check to its last line: $last"
	else
		bad "the step by hand: exit $rc: ${last:-no record}"
	fi
	grep -q "^g2a-bridge: started by hand (audit user $MINE), " "$S/said" && grep -qx "audit user: $WANT (derm-runner is $WANT)" "$RECORD" &&
		ok "$WHO started it, and its work ran as an audit session of derm-runner's" || bad "whose sessions these were: $(grep -h 'audit user' "$S/said" "$RECORD" | tr '\n' ';')"
	grep -q ' https://api.github.com/repos/aetiusgular/derm/actions/artifacts/1/zip$' "$S/bin/asked" 2>/dev/null && [ "$(grep -c '' "$S/bin/asked")" = 1 ] &&
		ok "it fetched once, what root's pin names" || bad "what it asked of curl: $(cat "$S/bin/asked" 2>&1)"
	out="$(cd / && lim 60 /usr/bin/sudo -n -u derm-runner "$LIB/steps/g2a-bridge-result" </dev/null 2>&1)"
	[ -n "$last" ] && [ "$out" = "$(cat "$RECORD")" ] && ok "g2a-bridge-result gives derm-runner the whole record" || bad "g2a-bridge-result: $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ')"
	show_deny_files "after"
	the_flags_note "$was"
	# In that home too: the step's next start would stop at it (nothing_earlier).
	nothing_left "the step" /Users/derm-runner/.derm /Users/derm-runner/.config/derm "/Users/derm-runner/Library/Application Support/derm"
}

# A file's lines as they come, until the process $2 that writes them has ended.
show() {
	local n=0 m going=1
	while [ "$going" = 1 ]; do
		kill -0 "$2" 2>/dev/null || going=0
		# A line still being written waits for its end.
		if [ "$going" = 1 ]; then m="$(wc -l <"$1" | tr -d ' ')"; else m="$(grep -c '' "$1")"; fi
		[ "$m" -gt "$n" ] && sed -n "$((n + 1)),${m}p" "$1" | sed 's/^/    /' && n="$m"
		[ "$going" = 0 ] || sleep 5
	done
}

g2b() {
	local b="$S/b" work
	the_session
	mkdir -m 0700 "$b" && tar -xf "$BUNDLE" -C "$b" --no-same-owner && chown -R root:wheel "$b" && install -d -o root -g wheel -m 0700 "$b/evidence" || { bad "the bundle does not unpack"; return; }
	[ -s "$b/scripts/auto/ci/g2b/g2b-required" ] || { bad "the bundle holds no part of stage 1 (root-macos says why)"; return; }
	show_deny_files "before"
	: >"$S/exits"
	: >"$S/said"
	(cd "$START" && exec /bin/sh "$S/session.sh" /bin/bash "$HERE/by-hand.sh" parts "$b" "$S/exits") </dev/null >"$S/said" 2>&1 &
	work=$!
	show "$S/said" "$work"
	wait "$work" 2>/dev/null
	echo
	say "the parts have ended"
	ended() { # $1 the part, $2 its last line, $3 what that shows
		local code own="${1%.sh}"
		[ "$own" = turns ] && own="g2b-(turns|stage1)"
		code="$(sed -n "s/^$1 //p" "$S/exits")"
		if [ "$code" = 0 ] && grep -qE "$2" "$S/said"; then ok "$1, by hand: $3"; else bad "$1, by hand: exit ${code:-unread}: $(grep -E "^$own: " "$S/said" | tail -n 1)"; fi
	}
	ended g2b-mac.sh '^g2b-mac: [1-9][0-9]* passed, 0 failed, 0 NF with SIP on: PASS$' "every required check passed, and no other ran"
	ended turns.sh '^g2b-stage1: REHEARSAL OK$' "the turns were rehearsed"
	ended g2b-exit.sh '^g2b-exit: PASS: everything this run installed is gone$' "the install was taken back out"
	show_deny_files "after"
	nothing_left "stage 1's parts"
}

# Sourced (scripts/auto/mac/test_mac_runner.py), the script stops here.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0

[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || { echo "run as root on macOS" >&2; exit 2; }
case "$(csrutil status 2>/dev/null | sed -n 1p)" in "System Integrity Protection status: disabled"*) ;; *) echo "SIP is not off, so this is no CI machine" >&2; exit 2 ;; esac
case "$#:${1:-}" in
2:bridge | 2:g2b) ;;
3:parts) parts "$2" "$3"; exit ;;
*) echo "usage: by-hand.sh bridge|g2b <bridge-mac.tar>" >&2; exit 2 ;;
esac
WHO="${SUDO_USER:-}"
case "$WHO" in "" | root | derm-runner) echo "no person ran this through sudo" >&2; exit 2 ;; esac
[ -f "$2" ] || { echo "no bundle at $2" >&2; exit 2; }
BUNDLE="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
START="" S="$(mktemp -d /private/var/root/derm-by-hand.XXXXXX)" || exit 2
trap 'rm -rf "$S" ${START:+"$START"}' EXIT
START="$(mktemp -d /private/tmp/derm-by-hand.XXXXXX)" && chown "$WHO" "$START" && chmod 0700 "$START" || exit 2
if the_runner; then
	WANT="$(id -u derm-runner)" MINE="$(audit_user)"
	[ -n "$MINE" ] && [ "$MINE" -gt 0 ] && [ "$MINE" != "$WANT" ] && ok "this script's audit user ($MINE) is a person's, and not derm-runner's ($WANT)" || bad "this script's audit user is '$MINE'"
	"$1"
fi
echo
echo "by-hand ($1): $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ] && [ "$PASSED" -gt 0 ]
