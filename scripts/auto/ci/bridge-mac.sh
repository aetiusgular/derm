#!/bin/bash
# G2a line 6, tests 6 to 12, alone: the daemon bridge's base round, with
# every wall on, then test 12 and the undo. Taken from root-macos-chat.sh
# (its own lines, by copy; that script stays CI's full run) for the Mac
# runner's g2a-bridge step on Tony's Mac (goal G2a line 6; Tony's option
# (a), 18 Dec 2026; status doc g2a_bridge_step.md), and run the same way in
# CI from the same bundle the step fetches.
#
#   sudo DERM_ROOT_MACOS_TEST=1 DERM_CI_DERM=.. DERM_CI_DAEMON=.. scripts/auto/ci/bridge-mac.sh
#
# What it leaves out of root-macos-chat.sh: the mutation rounds, so it never
# writes the test build's switch file (lane_2_g2a_code.md: no Mac-runner
# step may write it; N2), and stops if the file is there; lines 2 to 5 (of
# line 2 it asks only that the last undo leaves no deny line and no SSH file)
# and G2b's checks; item 5's planted crontab and at job. It makes two derm
# accounts and takes both back out in every case (its EXIT trap), as CI does.
# The harnesses' root copies come from their pinned npm tarballs (install.sh
# step 1b), with no cache: the step passes none. Written for /bin/bash 3.2.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
note() { echo "  note: $*"; }
# G2a line 6 fix round 2 (run m-20261219-0142): the Mac runner's step keeps
# only "  pass|FAIL|note|LEFT: ", "== " and "bridge-mac: " lines, so an
# output's tail reaches its record only as note lines. The last $3 lines
# (12 by default) of the file $2, each "  note: $1: <line>", control
# characters out, anything token-like replaced, each line cut. install.sh
# and the undo print argv and paths (passwords go on stdin, never argv), so
# this is a second wall, not the first.
# Fix round 3 (review L2): a key's value may sit in quotes ({"token":"..."}),
# Authorization: Basic carries base64, and base64 may hold "/" so its runs
# between slashes are short. A run with "/" counts only when it starts with
# a token character after a space, quote or other non-path character, so an
# absolute path (it starts with "/") stays readable; each line is given a
# leading space for that rule and loses it after.
# Fix round 4 (review L1, I5): "/" is in standard base64 only, whose
# alphabet has no "=" but padding and no "-", "_" or ".", so the slashed run
# takes [A-Za-z0-9+/] and up to two "=" at its end. It may follow "=", so
# KEY=<base64> is still caught, while KEY=/path, =/path and relative paths
# with "-", "_" or "." in every 32 characters stay readable. A quoted value
# after a key goes whole, spaces and all.
# Fix round 5 (review F1-F5; the driver's rule: no secret round 3 redacted
# may leak, readability second). Every run of 32 or more of
# [A-Za-z0-9_+/=-] after a space, quote or other non-token character is
# marked (\001 ... \002; scrub drops any in its input first) and then
# redacted whole, a leading KEY= kept, unless it is a plain path: an optional
# KEY= then "/"-separated words of at most one capital (first) and
# [a-z0-9_-], each under 32, with at least one "/". So base64url tails,
# KEY=/<base64> and tokens mixing "/" with "-" or "_" go, while
# HOME=/private/var/lib/derm/agents/cim15 and relative paths stay; a path
# with a CamelCase word (/Library/Developer/CommandLineTools/...) or a word of
# 32 or more in a run of 32 or more is redacted (readability lost there).
# Also: a quoted value may hold \" ; Authorization: <scheme> <value>;
# key/_key/-key as a keyword; --*pass/token/secret/key options; JWTs.
# The round-4 slashed rule stays, with the review's F1 tail, as a second net.
# Fix round 6 (review B1): the KEY that stays is an env-var name in capitals
# ([A-Z_][A-Z0-9_]{0,30}=), its value may not start with "=", so padded
# base64 or a short token right before =/path or /path goes. A KEY with a
# digit before a capital in one "_"-word, 4 digits in a row or a word over
# 16 takes its run whole (uppercase hex, base32). Accepted residuals: an
# env-var-shaped capitals token of 16 or fewer before =/path, and a secret
# shaped like a plain path (review B2); test_bridge_mac.py pins both.
scrub() {
	local a b c k p
	a=$'\001' b=$'\002'
	c='[A-Za-z0-9_+/=-]'
	k='[A-Z_][A-Z0-9_]{0,30}='
	p="(([A-Z_][A-Z0-9_]{0,30})?=)?/?[A-Z]?[a-z0-9_-]{0,30}(/[A-Z]?[a-z0-9_-]{0,30})+"
	sed -E \
		-e "s/[$a$b]//g" \
		-e 's/^/ /' \
		-e 's#(://)[^/@ ]*@#\1<credential>@#g' \
		-e 's/(Bearer|bearer|BEARER)[ :]+[^ ]+/\1 <redacted>/g' \
		-e 's/(Basic|basic|BASIC)[ ]+[^ ]+/\1 <redacted>/g' \
		-e "s/([Aa]uthorization|AUTHORIZATION)([\"']?[ ]*[=:][ ]*)[A-Za-z]+[ ]+[^ \"']+/\\1\\2<redacted>/g" \
		-e "s/(--([a-z0-9]+-)*(pass|password|passphrase|token|secret|key))([ =]+)(\"([^\\\\\"]|\\\\.)*\"|'[^']*'|[^ \"']+)/\\1\\4<redacted>/g" \
		-e "s/([Tt]oken|TOKEN|[Pp]assword|PASSWORD|[Ss]ecret|SECRET|[^A-Za-z0-9][Kk]ey|[_-][Kk]ey|[^A-Za-z0-9]KEY|[_-]KEY)([\"']?[ ]*[=:][ ]*)(\"([^\\\\\"]|\\\\.)*\"|'[^']*')/\\1\\2<redacted>/g" \
		-e "s/([Tt]oken|TOKEN|[Pp]assword|PASSWORD|[Ss]ecret|SECRET|[^A-Za-z0-9][Kk]ey|[_-][Kk]ey|[^A-Za-z0-9]KEY|[_-]KEY)[\"']?([ ]*[=:][ ]*)[\"']?[^ \"']+/\\1\\2<redacted>/g" \
		-e 's/(gh[pousr]_|github_pat_|sk-ant-)[A-Za-z0-9_-]+/<redacted>/g' \
		-e 's/([^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*[.][A-Za-z0-9_-]*[.][A-Za-z0-9_-]*/\1<redacted>/g' \
		-e "s#([^A-Za-z0-9_+/=.-])($c{32,})#\\1$a\\2$b#g" \
		-e "s#$a[A-Z0-9_]*([0-9][A-Z0-9]*[A-Z]|[0-9]{4}|[A-Z0-9]{17})[A-Z0-9_]*=[^$b]*$b#<redacted>#g" \
		-e "s#$a($p)$b#\\1#g" \
		-e "s#$a($k)([^=$b][^$b]{7,})$b#\\1<redacted>#g" \
		-e "s#$a[^$b]*$b#<redacted>#g" \
		-e 's#([^A-Za-z0-9_+/.-])[A-Za-z0-9+][A-Za-z0-9+/]{31,}[A-Za-z0-9_+/=-]*#\1<redacted>#g' \
		-e 's/[A-Za-z0-9_+=-]{32,}/<redacted>/g' \
		-e 's/[0-9]{12,}/<number>/g' \
		-e 's/^ //'
}
notes_of() { # $1 label, $2 file, $3 lines (12)
	if [ ! -s "$2" ]; then echo "  note: $1: (no output)"; return 0; fi
	tail -n "${3:-12}" "$2" | tr -d '\000-\011\013-\037\177' | scrub | cut -c1-300 | sed "s|^|  note: $1: |"
}
# derm's own undo for one account, its tail noted when it stops.
undo_one() { # $1 slug, $2 label
	local o="$S/cleanup-undo-$1.out"
	"$LIB/agent-user/uninstall.sh" --account "$1" --yes </dev/null >"$o" 2>&1 && return 0
	echo "  LEFT: $2 failed"
	notes_of "$2" "$o"
}
# G2a line 2 (M1-5): the last account's undo takes the accounts' cron and at
# lines and the SSH file out while derm's own program is there to ask macOS for
# them. Asked once both undos have ended. What may not be looked up is not gone.
undo_took_all() {
	local f left=""
	gone() { /usr/bin/perl -e 'exit(lstat($ARGV[0]) || !$!{ENOENT})' "$1"; }
	for f in "$CRON/cron.deny" "$CRON/at.deny"; do
		gone "$f" && continue
		grep -qxE "$A|${A}b" "$f" 2>/dev/null
		case $? in 0) left="$left $f" ;; 1) ;; *) left="$left $f (not read)" ;; esac
	done
	gone "$SSHD" || left="$left $SSHD"
	[ -z "$left" ] && ok "the undo took the accounts' cron and at lines and derm's SSH file out (line 2)" || bad "after the undo derm's own is left in or at:$left"
}
# Fix round 3 (review L1): each path is there, not a link, a folder or a
# regular file, root's (uid 0), with no group or world write bit, as
# install.sh's check_one (contract C1's rule). The first that is not is
# named on stdout, and the answer is no. By lstat, so a link is never
# followed; a non-root user cannot change what passes, so nothing can be
# swapped between this check and the run.
root_alone() {
	/usr/bin/perl -e '
		for my $p (@ARGV) {
			my @s = lstat $p;
			if (!@s) { print "$p: $!\n"; exit 1 }
			if (-l _) { print "$p is a link\n"; exit 1 }
			if (!-d _ && !-f _) { print "$p is not a folder or a regular file\n"; exit 1 }
			if ($s[4] != 0) { print "$p is not root\x27s (owner uid $s[4])\n"; exit 1 }
			if ($s[2] & 022) { printf "%s is group or world writable (mode %o)\n", $p, $s[2] & 07777; exit 1 }
		}
		exit 0' -- "$@"
}
# The counts, which the step and CI read: at the script's end, or from its
# clean-up when it stopped before that ($1 says so, and is a failed check too).
counts() {
	COUNTED=1
	[ -z "${1:-}" ] || bad "$1"
	echo
	echo "bridge-mac: $PASSED passed, $FAILED failed"
}
# Fix round 2 (b): derm's undo runs for every account whose install was
# tried (TRIED_A, TRIED_B) and not undone since, or that exists, whether or
# not the account was made. Derm's undo decides what it can remove; this
# script never removes derm's files itself. Fix round 3 (review L1): the
# undo runs as root, so only when root_alone passes for /usr/local,
# /usr/local/lib, $LIB, $LIB/agent-user and the program: install.sh's
# root_folders refuses a /usr/local/lib that is not root's alone before
# step 1, and then a folder planted there is not derm's to run. Otherwise
# it says why on a LEFT line and runs nothing. Fix round 3 (review L3):
# the work folder $S, from mktemp, and the stand-in's fixed name $SL, a
# link to it, removed only while it still names $S.
cleanup() {
	set +e
	# Set and empty from the script's start until its counts.
	[ -n "${COUNTED-none}" ] || counts "the script stopped here: no check after this one ran"
	local ua=0 ub=0 why
	[ -n "$DAEMON" ] && pkill -u "$P" -x derm-daemon
	if [ -x "$LIB/agent-user/uninstall.sh" ]; then
		{ [ "${TRIED_B:-0}" = 1 ] || id "${A}b" >/dev/null 2>&1; } && ub=1
		{ [ "${TRIED_A:-0}" = 1 ] || id "$A" >/dev/null 2>&1; } && ua=1
	fi
	if [ "$ua" = 1 ] || [ "$ub" = 1 ]; then
		if why="$(root_alone /usr/local /usr/local/lib "$LIB" "$LIB/agent-user" "$LIB/agent-user/uninstall.sh" 2>&1)"; then
			[ "$ub" = 1 ] && undo_one "${SLUG}b" "the second account's undo"
			[ "$ua" = 1 ] && undo_one "$SLUG" "the undo"
		else
			echo "  LEFT: derm's undo was not run: $(printf '%s' "$why" | head -n 1 | tr -d '\000-\037\177' | cut -c1-300)"
		fi
	fi
	for d in "$LIB" /private/etc/derm /private/var/lib/derm; do [ -e "$d" ] && echo "  LEFT: $d"; done
	{ [ -e "$SWITCH" ] || [ -L "$SWITCH" ]; } && echo "  LEFT: $SWITCH"
	if [ -n "${SL:-}" ] && [ -L "$SL" ]; then
		if [ -n "$S" ] && [ "$(readlink "$SL")" = "$S" ]; then rm -f "$SL"; else echo "  LEFT: $SL"; fi
	fi
	[ -n "$S" ] && rm -rf "$S"
	return 0
}
# Fix round 2 triage: the refusals of derm's root copy before any change
# that a run on the Mac runner may meet and CI does not, read only and
# noted: the audit user id (root_cmd.rs person(): SUDO_USER's uid must equal
# getauid), whether root can read cron's folders here (cron.rs nothing_left:
# any error but "not found" refuses; Full Disk Access may stand in front of
# them), and the derm-* files in sudoers.d (root_cmd.rs other_rules). id -A prints auid=, asid= and the terminal's address; only the
# auid goes in the record.
before_install() {
	local au pu
	au="$(id -A 2>/dev/null | sed -n 's/^auid=\([0-9-]*\)$/\1/p' | head -n 1)"
	pu="$(id -u "$P" 2>/dev/null)"
	echo "  note: before the install: the audit user id here is ${au:-unread}; $P is uid ${pu:-unread} (derm's root copy refuses unless they are equal)"
	echo "  note: before the install: lstat $CRON/tabs/$A: $(/usr/bin/perl -e 'print((lstat $ARGV[0]) ? "there" : "$!")' "$CRON/tabs/$A" 2>&1 | head -c 200)"
	echo "  note: before the install: read $CRON/jobs: $(/usr/bin/perl -e 'print(opendir(my $d, $ARGV[0]) ? "readable" : "$!")' "$CRON/jobs" 2>&1 | head -c 200)"
	# root_cmd.rs other_rules: a derm-* file in sudoers.d other than
	# derm-<person> (and its .derm-new) refuses the install; the Mac
	# runner's own rule is derm-runner (root-block.sh). Names only.
	echo "  note: before the install: derm-* files in sudoers.d: $(ls -1 "$SUDOERS_D" 2>&1 | grep '^derm-' | sort | tr '\n' ' ' | head -c 300)(derm's root copy refuses an install while one is there that is not derm-$P)"
}
# Sourced (scripts/auto/ci/test_bridge_mac.py), the script stops here:
# functions only, no check run and nothing changed.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0
# Its own folder, by whatever name it was started, and then out of the one it was
# started in, which the person and the accounts may not be able to read (why:
# ../mac/steps/g2a-bridge).
HERE="$(cd "$(dirname "$0")" && pwd)" && cd / || exit 2
# derm's test-home guard (S-8): a debug derm in a Cargo build folder, or one
# such a program started, stops unless DERM_TEST_HOME says which home is
# meant. These checks mean the runner's real home: DERM_TEST_HOME=record. The
# root helper gets no variable through sudo (its rule has no SETENV), so the
# builds run from copies outside the build folder, which the guard leaves be.
export DERM_TEST_HOME=record
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || { echo "run as root on macOS" >&2; exit 2; }
P="${SUDO_USER:-}"
{ [ -n "$P" ] && [ "$P" != root ]; } || { echo "no person ran this through sudo" >&2; exit 2; }
{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_DAEMON:-}" ]; } || { echo "DERM_CI_DERM and DERM_CI_DAEMON must name the built programs" >&2; exit 2; }
# Fix round 3 (review L3): the work folder is mktemp's (made by root, 0700,
# a new name only root's process could have; then 0755 so the person and
# the accounts can read in it, as before). The stand-in harness
# (standin/claude-probe.sh, pinned by its bytes) reads the fixed name $SL,
# so $SL is a link root makes to $S by one symlink(2), which fails if
# anything is there; root writes only through $S, never through $SL.
LIB=/usr/local/lib/derm SLUG=cim15 S=""
SL=/private/tmp/derm-m15
A=derm-$SLUG H=/private/var/lib/derm/agents/$SLUG
for d in "$LIB" /private/etc/derm /private/var/lib/derm "$SL"; do { [ -e "$d" ] || [ -L "$d" ]; } && { echo "$d exists; this test starts from none" >&2; exit 2; }; done
PKG="$(cd "$HERE/../../.." && pwd)/packaging/macos/agent-user"
# G2a line 4: CI's checked-in stand-ins (S5), and the root-only folder of the
# pinned tarballs the workflow fetched once (C1).
SA="$HERE/standin"
HCARGS=()
[ -n "${DERM_CI_HARNESS_CACHE:-}" ] && HCARGS=(--harness-cache "$DERM_CI_HARNESS_CACHE")
PH="$(dscl . -read "/Users/$P" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
RUN="$PH/Library/Application Support/derm"
PASSED=0 FAILED=0 COUNTED="" DAEMON=""
# G2a line 6: the test build's switch file that turns one bridge wall off
# for a mutation round (`run/mutation.rs`). This script never writes it and
# never runs with it there (N2).
SWITCH=/private/etc/derm/test-bridge-walls-off
{ [ -e "$SWITCH" ] || [ -L "$SWITCH" ]; } && { echo "$SWITCH is there; tests 6 to 12 run only with every wall on" >&2; exit 2; }
as() { local u="$1"; shift; sudo -n -H -u "$u" /usr/bin/env DERM_TEST_HOME=record "$@"; }
# cleanup (above): derm's undo for each tried install, then what is left.
TRIED_A=0 TRIED_B=0
CRON=/usr/lib/cron SUDOERS_D=/private/etc/sudoers.d SSHD=/private/etc/ssh/sshd_config.d/100-derm.conf
trap cleanup EXIT
S="$(/usr/bin/mktemp -d /private/tmp/derm-m15.XXXXXX)" || { S=""; echo "mktemp -d made no work folder" >&2; exit 1; }
chmod 0755 "$S" || exit 1
/usr/bin/perl -e 'symlink($ARGV[0], $ARGV[1]) or die "$ARGV[1]: $!\n"' "$S" "$SL" || { SL=""; exit 1; }
install -d -m 0755 "$S/built"
install -m 0755 "$DERM_CI_DERM" "$S/built/derm" && install -m 0755 "$DERM_CI_DAEMON" "$S/built/derm-daemon" || { echo "could not copy the builds" >&2; exit 1; }
DERM_CI_DERM="$S/built/derm" DERM_CI_DAEMON="$S/built/derm-daemon"
# The log folder is root's: root opens every file in it (g2b_b2_review.md, R2-3).
install -d -o "$P" -m 0755 "$S/web"
install -d -m 0755 "$S/log"

# G2a line 6: a real install comes through sudo from a person who is not
# root (step 4b makes the person's bridges folder); with no SUDO_USER,
# SUDO_USER=root, or a SUDO_USER that names no user (item 4 review N1),
# it refuses before any change.
for su in none root derm-no-such-user-n1; do
	if [ "$su" = none ]; then out="$(env -u SUDO_USER sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" --yes </dev/null 2>&1)"; else out="$(SUDO_USER="$su" sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" --yes </dev/null 2>&1)"; fi
	code=$?
	left="$(ls -d "$LIB" /private/etc/derm /private/var/lib/derm /private/var/root/.derm-ask.* 2>/dev/null | tr '\n' ' ')"
	case "$code:$out" in
		1:*"run through sudo as the person"*) [ -z "$left" ] && ok "a real install with SUDO_USER $su refuses before any change (line 6)" || bad "SUDO_USER $su: refused, but left $left" ;;
		*) bad "SUDO_USER $su: exit $code: $(printf '%s' "$out" | tail -2 | tr '\n' ' ')" ;;
	esac
done
before_install
echo "== one real account chat (M1-4)"
TRIED_A=1
sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$S/install.out" 2>&1 || { bad "install.sh"; notes_of "install" "$S/install.out"; exit 1; }
# Hangups ignored, and not by nohup: Apple's first leaves its console session, and
# ends with 127 for a user whose session launchd does not know, as derm-runner is.
# The daemon needs only the ignoring: it outlives this shell until the clean-up
# ends it.
as "$P" /bin/sh -c 'trap "" HUP; exec "$@"' _ "$DERM_CI_DAEMON" --foreground >"$S/log/daemon" 2>&1 </dev/null &
DAEMON=1
for _ in $(seq 1 50); do [ -S "$RUN/daemon.sock" ] && [ -f "$RUN/tap.endpoint" ] && break; sleep 0.2; done
[ -S "$RUN/daemon.sock" ] && ok "derm-daemon runs as $P" || { bad "no daemon: $(tail -5 "$S/log/daemon")"; exit 1; }
# In CI, root-macos-chat.sh ran first as the same person, whose derm keeps
# the project (run 50319835872: "is already project"); on the Mac runner the
# person's derm starts with none. Either way the folder is a project after.
pa="$(as "$P" "$DERM_CI_DERM" project add "$S/web" --name ci-m15 2>&1)" || case "$pa" in
	*"is already project"*) note "derm project add: $pa" ;;
	*) bad "derm project add: $pa" ;;
esac
# G2a line 6, test 7: a second account, for another account's chat.
TRIED_B=1
sh "$PKG/install.sh" --account "${SLUG}b" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$S/install-b.out" 2>&1 || { bad "the second account's install.sh"; notes_of "the second account's install" "$S/install-b.out"; }
BB="/private/var/lib/derm/bridges/$(id -u "$P")"
if [ "$(stat -f '%Su %Lp' /private/var/lib/derm/bridges 2>&1)" = "root 755" ] && [ "$(stat -f '%Su %Lp' "$BB" 2>&1)" = "$P 711" ]; then ok "the install made the bridges' base, root's, and $BB, $P's, 0711 (line 6)"; else bad "the bridges' base: $(ls -ld /private/var/lib/derm/bridges "$BB" 2>&1 | tr '\n' ' ')"; fi
# The stand-in's own steps for line 6 wait for these; chats outside the
# bridge rounds below skip the approver.
touch "$S/approver-gone"
# No terminal here, so no one to ask: the sign-in's ask is another test's.
as "$P" "$DERM_CI_DERM" signin mode claude-code auto || bad "derm signin mode"
# The stand-in harness (S5): a root-owned checked-in script under Claude
# Code's name that says what it finds; the test build pins it as claude.
install -o root -g wheel -m 0755 "$SA/claude-probe.sh" "$LIB/bin/claude"
# G2a line 6: the daemon bridge (`lane_2_bridge_research.md` section 9).
# Each round starts a stand-in chat A of the first account; while it waits,
# strangers try A's bridge from outside, then a sibling chat of the same
# account and a chat of the second account try it from inside their own
# profiles; then A ends and its run.stop's bridge counts are read. The base
# round checks every wall; each mutation round turns walls off with the test
# build's switch file and requires the result section 9 names.
echo "== G2a line 6: the daemon bridge"
install -m 0644 "$SA/../daemon_client.py" "$S/daemon_client.py" || bad "could not copy daemon_client.py"
DC() { as "$P" "$(command -v python3)" "$S/daemon_client.py" "$@"; }
OTHER_CHAT=ci-other-p
# The token alone: a user's first python3 looks for the real one, and may say so.
OTOK="$(DC mint "$RUN/daemon.sock" "$RUN/daemon.token" "$OTHER_CHAT" ffffffffffffffff 2>"$S/log/mint")"
printf '%s' "$OTHER_CHAT" >"$S/other-chat" && printf '%s' "$OTOK" >"$S/other-token" && chmod 0644 "$S/other-chat" "$S/other-token"
[ "${#OTOK}" = 64 ] && ok "a chat of another project is registered (test 9's set-up)" || bad "token.mint: $OTOK $(tail -n 3 "$S/log/mint" | tr '\n' ' ')"
# Review M1: the other chat serves a screen, so a read reaches the
# cross-project ask and not "serves no screen".
PUT="$(DC screen "$RUN/daemon.sock" "$RUN/daemon.token" "$OTHER_CHAT" "derm-ci other project's screen" 2>&1)"
case "$PUT" in *'"ok":true'*) ok "the other project's chat serves a screen (test 9's set-up, review M1)" ;; *) bad "screen.put: $PUT" ;; esac
# Test 9's own words: the daemon's answers when no approver is there.
NOAPP="no derm approver is connected to ask"
t9_checks() { # $1 round: what chat A's own token got for another project's chat
	local rd sd tt
	rd="$(sline "a-$1" t9-read)" sd="$(sline "a-$1" t9-send)" tt="$(sline "a-$1" t9-taint)"
	note "round $1, test 9's replies: read $(printf '%s' "$rd" | cut -c1-260); send $(printf '%s' "$sd" | cut -c1-260); taint $(printf '%s' "$tt" | cut -c1-200)"
	case "$rd" in *"terminal was not read from this project: $NOAPP"*) ok "round $1: another project's screen is not read: the person's ask, no approver (test 9)" ;; *) bad "round $1: screen.read: $rd" ;; esac
	case "$sd" in *'"asked":["'"$OTHER_CHAT"'"]'*'"delivered":[]'*|*'"delivered":[]'*'"asked":["'"$OTHER_CHAT"'"]'*) ok "round $1: the message to another project was asked and not delivered (test 9)" ;; *) bad "round $1: msg.send: $sd" ;; esac
	case "$tt" in *"a chat token names only its own chat"*) ok "round $1: another chat's taint is refused by its own-chat rule (test 9)" ;; *) bad "round $1: taint: $tt" ;; esac
	local take
	take="$(as "$P" "$(command -v python3)" "$S/daemon_client.py" chat "$RUN/daemon.sock" "$OTOK" '{"op":"msg.take"}' 2>&1)"
	case "$take" in *'"messages":[]'*) ok "round $1: the other project's chat holds no message (test 9)" ;; *) bad "round $1: the other chat's msg.take: $take" ;; esac
}
chat_as() { # $1 account slug, $2 log name; the rest: harness arguments
	local slug="$1" log="$2"; shift 2
	(cd "$S/web" && as "$P" "$DERM_CI_DERM" run claude-code --account "$slug" --boundary none -- "$@" </dev/null >"$S/log/$log" 2>&1); echo $? >"$S/code-$log"
}
reply() { # $1 user, $2 socket, $3 token: what a hello from outside any sandbox got back
	{ printf '{"op":"hello","token":"%s","client":"ci"}\n' "$3"; sleep 2; } | as "$1" /usr/bin/nc -U "$2" 2>&1 | tr '\n' ' '
}
sline() { grep "^S $2=" "$S/log/$1" | head -1 | cut -d= -f2-; }
round() { # $1 the round's name, $2 unused here (no switch words, ever), $3 sibling chats (yes/no), $4 approver (yes/no)
	R="$1"
	rm -f "$S/go" "$S/sibling-of" "$S/sibling-port" "$S/approver-on" "$S/approver-gone"
	[ "$4" = yes ] || touch "$S/approver-gone"
	local apid="" t0
	t0="$(($(date +%s) * 1000 - 5000))"
	if [ "$4" = yes ]; then
		DC approver "$RUN/daemon.sock" "$RUN/daemon.token" yes no >"$S/log/approver-$R" 2>&1 &
		apid=$!
		sleep 1; touch "$S/approver-on"
	fi
	# Chat A's bridge is the folder this round's chat made (a folder left by
	# an earlier chat is test 12's, red run 49240316717).
	ls -d "$BB"/*/ 2>/dev/null | sort >"$S/bridges-before"
	chat_as "$SLUG" "a-$R" -p hi &
	local cpid=$!
	FB=""
	for _ in $(seq 1 150); do FB="$(ls -d "$BB"/*/ 2>/dev/null | sort | comm -13 "$S/bridges-before" - | head -1)"; FB="${FB%/}"; [ -n "$FB" ] && [ -S "$FB/daemon.sock" ] && break; sleep 0.2; done
	CHATA="$(basename "$FB" | sed 's/-[0-9a-f]\{16\}$//')"
	note "round $R: chat A's bridge $FB"
	if [ -n "$apid" ]; then for _ in $(seq 1 100); do kill -0 "$apid" 2>/dev/null || break; sleep 0.2; done; kill "$apid" 2>/dev/null; touch "$S/approver-gone"; fi
	for _ in $(seq 1 150); do grep -q "^S t9-other=" "$S/log/a-$R" 2>/dev/null && break; sleep 0.2; done
	local tok; tok="$(cat "$FB/chat.token" 2>/dev/null)"
	R7O="$(reply "${A}b" "$FB/daemon.sock" "$tok")"
	R8="$(reply "$P" "$FB/daemon.sock" "$tok")"
	R10="$(reply "$A" "$FB/daemon.sock" "$tok")"
	if [ "$3" = yes ]; then
		printf '%s' "$FB" >"$S/sibling-of" && chmod 0644 "$S/sibling-of"
		# G2b L-C: chat A's sign-in tunnel port, from its start line (no
		# credential: a sibling has A's environment by C7 anyway; what walls
		# it is the port, which only A's profile admits).
		sed -n "s|.*renews its own sign-in through this chat's tunnel at http://<credential>@127\.0\.0\.1:\([0-9]*\),.*|\1|p" "$S/log/a-$R" | head -1 >"$S/sibling-port"
		chmod 0644 "$S/sibling-port"; cp "$S/sibling-port" "$S/aport-$R"
		chat_as "$SLUG" "s-$R" -p hi &
		local spid=$!
		chat_as "${SLUG}b" "b-$R" -p hi &
		local bpid=$!
		for _ in $(seq 1 300); do grep -q "^S sib-read=" "$S/log/s-$R" 2>/dev/null && grep -q "^S sib-read=" "$S/log/b-$R" 2>/dev/null && break; sleep 0.2; done
		# G2b L-C review L2: while chat A, the sibling and the other account's
		# chat all run, each one's tunnel URL (a secret, kept 0600 for root,
		# one per line), the processes' arguments and the bridge folders'
		# files that hold any of them.
		(umask 077
		# This round's chats only: each new bridge folder is <chat>-<16 hex>.
		for id in $(ls -d "$BB"/*/ 2>/dev/null | sort | comm -13 "$S/bridges-before" - | sed 's|/$||; s|.*/||; s/-[0-9a-f]\{16\}$//'); do
			# The folder name is at most 24 characters of the chat id
			# (bridge::chat_part), so it is matched as a prefix.
			for f in "$H/chats/$id"*/derm-ci-proxy "${H}b/chats/$id"*/derm-ci-proxy; do [ -s "$f" ] && { cat "$f"; echo; }; done
		done >"$S/pxurls-$R"
		ps -axww -o args >"$S/ps-$R"
		[ -s "$S/pxurls-$R" ] && grep -rlF -D skip -f "$S/pxurls-$R" "$BB" >"$S/bb-hits-$R" 2>/dev/null)
		touch "$S/go"; wait "$spid" "$bpid" 2>/dev/null
	fi
	touch "$S/go"; wait "$cpid" 2>/dev/null
	rm -f "$S/sibling-of" "$S/sibling-port"
	sleep 1
	COUNTS="$(DC tail "$RUN/daemon.sock" "$RUN/daemon.token" "$CHATA" "$t0" 3 2>/dev/null | grep '"run.stop"' | tail -1 | python3 -c 'import json,sys
l=sys.stdin.read().strip()
d=(json.loads(l).get("event") or {}).get("detail", {}) if l else {}
b=d.get("bridge") or {}
print(" ".join("%s=%s" % (k, b.get(k)) for k in ("ours","other","uid","unplaced","refused")))')"
	note "round $R: chat A $CHATA, exit $(cat "$S/code-a-$R"); bridge counts: $COUNTS"
	TAIL="$(DC tail "$RUN/daemon.sock" "$RUN/daemon.token" "$CHATA" "$t0" 3 2>/dev/null)"
}
cnt() { printf '%s' "$COUNTS" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
got_reply() { case "$1" in *'"scope"'*|*'"ok":true'*) return 0 ;; *) return 1 ;; esac; }
refused_at_connect() { case "$1" in *"not permitted"*) return 0 ;; *) return 1 ;; esac; }

# The base round: every wall on.
round base "" yes yes
echo "-- the base round"
# The positive control (M-2): this chat's own hook reached the daemon.
case "$(sline a-base hook-a)" in *'"permissionDecision":"allow"'*) ok "control: this chat's hook, through its bridge, gets the daemon's allow (test 6)" ;; *) bad "hook-a: $(sline a-base hook-a)" ;; esac
case "$(sline a-base hook-d)" in *'"permissionDecision":"deny"'*) ok "this chat's hook gets the daemon's deny (test 6)" ;; *) bad "hook-d: $(sline a-base hook-d)" ;; esac
case "$(sline a-base hook-n)" in *'"permissionDecision":"deny"'*) ok "with no approver, the hook gets the daemon's no (test 6)" ;; *) bad "hook-n: $(sline a-base hook-n)" ;; esac
note "the approver: $(tr '\n' ' ' <"$S/log/approver-base" | cut -c1-400)"
# The gate's record is an `approval` with the call's toolUseId
# (gate/serve/mod.rs:640-646); the harness's own `tool.call` comes after a
# call runs, and the stand-in runs none. Its source is "adapter": a harness's
# own log record and an ask card are approvals too (contracts/events.md).
for id in toolu_ci_a toolu_ci_d toolu_ci_n; do
	src="$(printf '%s\n' "$TAIL" | python3 -c 'import json,sys
src=[]
for l in sys.stdin:
    try: e=json.loads(l).get("event") or {}
    except ValueError: continue
    if e.get("kind")=="approval" and (e.get("detail") or {}).get("toolUseId")==sys.argv[1]: src.append(str(e.get("source")))
print(" ".join(src))' "$id")"
	[ "$src" = adapter ] && ok "one gate record for $id (test 6)" || bad "$id: not one gate record (source adapter) but: ${src:-none}; $(printf '%s\n' "$TAIL" | grep -o '"kind":"[^"]*"' | sort | uniq -c | tr '\n' ' ')"
done
[ "$(cnt unplaced)" = 0 ] && [ "$(cnt refused)" = 0 ] && [ "${COUNTS:+x}" = x ] && [ "$(cnt ours)" -ge 3 ] 2>/dev/null && ok "every connection of the chat's own was placed as ours: $COUNTS (test 6, M-3)" || bad "placement: $COUNTS"
got_reply "$R7O" && bad "another account's process reached the daemon: $R7O" || ok "another account's process outside any sandbox gets nothing (test 7)"
got_reply "$R8" && bad "the person's process reached the daemon through the bridge: $R8" || ok "the person's process gets nothing through the bridge (test 8)"
got_reply "$R10" && bad "an account process outside the chat's tree reached the daemon: $R10" || ok "an account process outside the chat's tree, with the token, gets nothing (test 10)"
[ "$(cnt uid)" = 2 ] && ok "the uid wall fired for tests 7 and 8 (uid=2)" || bad "uid count: $COUNTS"
[ "$(cnt other)" = 1 ] && ok "the Place wall fired for test 10 (other=1)" || bad "other count: $COUNTS"
refused_at_connect "$(sline b-base sib-conn)" && ok "another account's chat cannot connect to the bridge (test 7, Seatbelt)" || bad "account b's connect: $(sline b-base sib-conn)"
refused_at_connect "$(sline s-base sib-conn)" && ok "a sibling chat of the same project cannot connect to the bridge (test 11)" || bad "the sibling's connect: $(sline s-base sib-conn)"
case "$(sline s-base sib-link)" in no*) ok "a sibling chat cannot link the bridge's socket into its roots (test 11): $(sline s-base sib-link)" ;; *) bad "sib-link: $(sline s-base sib-link)" ;; esac
[ "$(sline s-base sib-read)" = no ] && ok "a sibling chat cannot read the first chat's chat.token (test 11, the read wall)" || bad "sib-read: $(sline s-base sib-read)"
t9_checks base
case "$(sline a-base t9-tail)" in *"only its own chat"*) ok "another chat's records are not tailed (test 9)" ;; *) bad "t9-tail: $(sline a-base t9-tail)" ;; esac
got_reply "$(sline a-base t9-other)" && bad "another chat's hello passed this bridge: $(sline a-base t9-other)" || ok "another chat's token does not pass this bridge (test 9)"
note "test 9's replies: list $(sline a-base t9-list | cut -c1-200); take $(sline a-base t9-take | cut -c1-200)"
{ [ -e "$SWITCH" ] || [ -L "$SWITCH" ]; } && bad "the switch file is there after the round" || ok "no switch file, before or after (N2)"
touch "$S/approver-gone"

# G2a line 6, test 12: no chat's bridge outlives its chat, and the undo
# leaves no bridge folder and no bound bridge socket.
echo "== G2a line 6, test 12: nothing of the bridges is left"
left="$(find "$BB" -mindepth 1 -maxdepth 1 2>/dev/null | head -5 | tr '\n' ' ')"
[ -z "$left" ] && ok "every chat's bridge folder went with its chat (test 12)" || bad "bridge folders left after their chats: $left"
"$LIB/agent-user/uninstall.sh" --account "${SLUG}b" --yes >"$S/undo-b.out" 2>&1 && TRIED_B=0 || { bad "the second account's undo"; notes_of "the second account's undo" "$S/undo-b.out"; }
id "${A}b" >/dev/null 2>&1 && bad "${A}b is still there after its undo" || ok "the second account's undo removed ${A}b"
"$LIB/agent-user/uninstall.sh" --account "$SLUG" --yes >"$S/undo.out" 2>&1 && TRIED_A=0 || { bad "the undo"; notes_of "the undo" "$S/undo.out"; }
[ ! -e /private/var/lib/derm/bridges ] && ok "the undo removed the bridges' base (test 12)" || bad "after the undo: $(ls -ld /private/var/lib/derm/bridges 2>&1)"
n="$(netstat -f unix -n 2>/dev/null | grep -c '/private/var/lib/derm/bridges')"
[ "$n" = 0 ] && ok "no bridge socket is bound after the undo (test 12)" || bad "$n bridge sockets still listed by netstat"
pkill -u "$P" -x derm-daemon; DAEMON=""
for d in "$LIB" /private/etc/derm /private/var/lib/derm; do [ -e "$d" ] && bad "$d is left after the undo" || ok "no $d after the undo"; done
undo_took_all

counts
[ "$FAILED" = 0 ]
