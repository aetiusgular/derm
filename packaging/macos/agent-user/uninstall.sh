#!/bin/sh
# Undoes install.sh on macOS (lane B2; contracts/macos-accounts.md C2 (3)).
# Run as root, from the copy install.sh made where only root writes:
#
#   sudo /usr/local/lib/derm/agent-user/uninstall.sh --account <slug> [--dry-run] [--yes]
#
# It first checks itself, derm's root copy and the root helper: every
# folder from / to each is root's alone and not a link, and each file's
# sha256 is the one install.sh recorded in /private/etc/derm/install.sha256;
# otherwise it changes nothing. Then:
#   1. By derm's root copy (`derm agents macos-uninstall`, the runners in
#      crates/derm-cli/src/agents/macos/install/apply.rs). The account's
#      mark is read first (dscl RealName "derm agent <slug>" and its uid): an
#      account that is there and not derm's removes nothing. Then
#      launchctl bootout user/<uid> (a failure there is read as "not loaded,
#      already gone"), sysadminctl -deleteUser <name> -secure (skipped when
#      the account is already gone), then the account read again by dscl:
#      while it is there, or the read fails, nothing shared goes and this
#      copy and the registry stay, so running this again finishes (M1-1);
#      the home (lstat first: a link, or a
#      parent that is not root's alone, is never removed), the account's
#      crontab and at jobs, then its cron and at lines. With other accounts
#      left, the pf anchor is rewritten without its uid and loaded again, and
#      nothing shared goes.
#      With the last account, after its lines and in this order (G2a line 2,
#      M1-5): C9's SSH file; the group (skipped when gone); the home ACL
#      entry; the LaunchDaemon and its plist; the pf anchor, its -E token and
#      the token file; the sudoers file; then derm's root folders, the
#      registry's next to last, and last the one that holds derm's own program
#      and this copy, and with them the chats' ZDOTDIR and its
#      zdotdir/.zprofile (G2b decision 43). macOS names a program that asks for
#      a protected place by its path and refuses one whose file is gone, so
#      what derm itself writes comes before its program goes. Every removal is
#      followed by a check that the path is gone.
#      The account's entry then leaves the registry (C1); with the last
#      account the registry goes with /private/etc/derm.
#      A thing that cannot go (a locked file, or macOS's refusal) is named and
#      keeps derm's root folders, so the same command, printed, finishes.
#   2. C9's SSH file once more, only when that was the last account (derm's
#      /private/etc/derm gone): refused if it is a link, removed if an older
#      derm's root copy left it, and checked gone.
# With derm's root copy or its records gone, there is no undo to run: this
# changes nothing and prints what is left with the command that removes each.
# It ends with 0 only when it could read each place it looks at (way_out) and
# nothing is there. An undo older than that order left a Mac like that when macOS
# refused it.

set -eu
umask 022
# As install.sh: macOS's sudo keeps the person's PATH (rules case 380), and
# nothing root runs here is taken from it.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

SLUG=""
DRY=0
YES=0
ROOT_LIB=/usr/local/lib/derm
ROOT_DERM=$ROOT_LIB/bin/derm
ROOT_HELPER=$ROOT_LIB/bin/derm-macos-account
ROOT_UNDO=$ROOT_LIB/agent-user/uninstall.sh
ETC_DERM=/private/etc/derm
SUMS=$ETC_DERM/install.sha256
REGISTRY=$ETC_DERM/agents.json
VAR_LIB=/private/var/lib/derm
VAR_DB=/private/var/db/derm
SSHD_DROPIN=/private/etc/ssh/sshd_config.d/100-derm.conf
CRON_DENY=/usr/lib/cron/cron.deny
AT_DENY=/usr/lib/cron/at.deny
CRON_TABS=/usr/lib/cron/tabs
SUDOERS_D=/private/etc/sudoers.d
PF_LABEL=io.github.aetiusgular.derm.agents-pf
PF_PLIST=/Library/LaunchDaemons/$PF_LABEL.plist
PF_ANCHOR=com.apple/derm-agents

die() { echo "uninstall.sh: $*" >&2; exit 1; }
say() { echo "== $*"; }
run() {
	printf '   $'
	printf ' %s' "$@"
	printf '\n'
	if [ "$DRY" = 0 ]; then "$@"; fi
}
there() { [ -e "$1" ] || [ -L "$1" ]; }

while [ $# -gt 0 ]; do
	case "$1" in
		--account) SLUG="${2:-}"; shift 2 ;;
		--dry-run) DRY=1; shift ;;
		--yes) YES=1; shift ;;
		-h|--help) sed -n '2,/^$/p' "$0"; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done

case "$SLUG" in
	''|*[!a-z0-9-]*) die "--account must be 1 to 15 of a-z, 0-9 and - (got '$SLUG')" ;;
	agent|agents|agent-*) die "--account $SLUG is reserved" ;;
esac
[ "${#SLUG}" -le 15 ] || die "--account must be at most 15 characters"

if [ "$DRY" = 0 ]; then
	[ "$(uname -s)" = Darwin ] || die "this uninstaller is for macOS (use --dry-run elsewhere)"
	[ "$(id -u)" = 0 ] || die "run as root (or with --dry-run)"
fi

# As install.sh: every folder from / to $1 a real folder of root's that only
# root can change.
check_one() {
	[ ! -L "$1" ] || die "$1 is a link: refused"
	[ -d "$1" ] || die "$1 is not a folder"
	set -- "$1" "$(stat -f '%u %Lp' "$1")"
	owner="${2%% *}"
	mode="${2#* }"
	[ "$owner" = 0 ] || die "$1 is not root's (owner uid $owner)"
	case "$mode" in
		*[2367]?|*[2367]) die "$1 is group or world writable (mode $mode)" ;;
	esac
}
root_folders() {
	at=""
	rest="${1#/}"
	check_one /
	while [ -n "$rest" ]; do
		part="${rest%%/*}"
		if [ "$part" = "$rest" ]; then rest=""; else rest="${rest#*/}"; fi
		at="$at/$part"
		check_one "$at"
	done
}

# One thing that is left: what it is, and the command that removes it, if one can.
left() {
	LEFT=1
	if [ $# = 1 ]; then echo "$1."; else printf '%s:\n   sudo %s\n' "$1" "$2"; fi
}

# derm's names for its accounts, among the lines on stdin.
derm_names() { grep -Ex 'derm-[a-z0-9-]{1,15}' | sort -u; }

# What an undo that cannot run again left, each thing with the command that
# removes it. It only reads and prints; it ends this script, with 0 only when it
# could read each place below and nothing is there. The group goes after the
# last account, so while it is there an account may be: then, and while an
# account is a user of this Mac, no command here takes one of its walls away.
way_out() {
	LEFT=0
	group="$(dscl . -read /Groups/derm-agents PrimaryGroupID 2>&1)" || true
	case "$group" in
	*eDSRecordNotFound*) ;;
	*)
		echo "The group derm-agents is there or could not be read, so an agent account may be there, and"
		echo "nothing here takes one of its walls away. Run derm's install.sh for derm-$SLUG again: it puts"
		echo "derm's root copy back, or says what stands in the way. Then: sudo $ROOT_UNDO --account $SLUG"
		exit 1
		;;
	esac
	# derm's mark is the account's RealName (contract C2). A user of such a name
	# without it is someone else's.
	if ! users="$(dscl . -list /Users 2>&1)" || [ -z "$users" ]; then
		echo "The users of this Mac could not be read, so an agent account may be there, and nothing here"
		echo "takes one of its walls away: $users"
		exit 1
	fi
	for name in $(printf '%s\n' "$users" | derm_names); do
		mark="$(dscl . -read "/Users/$name" RealName 2>&1 | tr -s '[:space:]' ' ')"
		case "${mark% }" in
		"RealName: derm agent ${name#derm-}")
			left "$name, an agent account, is still a user of this Mac" "sysadminctl -deleteUser $name -secure" ;;
		*RealName*) ;;
		*) left "$name may be an agent account: its record could not be read ($mark)" ;;
		esac
	done
	if [ "$LEFT" = 1 ]; then
		echo "Its walls stay while it is there. Once it is gone, run this again: it names the rest."
		exit 1
	fi
	is_user() { printf '%s\n' "$users" | grep -qxF "$1" || id -u "$1" >/dev/null 2>&1; }

	if ! there "$CRON_TABS"; then
		:
	elif tabs="$(ls -1 "$CRON_TABS" 2>&1)"; then
		for name in $(printf '%s\n' "$tabs" | derm_names); do
			if is_user "$name"; then continue; fi
			left "$CRON_TABS/$name, the crontab of an account that is gone, is there" "rm $CRON_TABS/$name"
		done
	else
		left "$CRON_TABS could not be read, so the crontab of an account that is gone may be in it ($tabs)"
	fi
	for f in "$CRON_DENY" "$AT_DENY"; do
		if there "$f.derm-tmp"; then
			left "$f.derm-tmp, a new file that a stop left, is there" "rm $f.derm-tmp"
		fi
		there "$f" || continue
		if [ -L "$f" ] || [ ! -f "$f" ]; then
			left "$f is a link or a folder, which derm never makes. Look at it (ls -ld $f); take out any line derm-<slug> of an account that is gone"
			continue
		fi
		if ! cat "$f" >/dev/null; then
			left "$f could not be read (above): it may still name derm-$SLUG"
			continue
		fi
		for name in $(derm_names <"$f"); do
			if is_user "$name"; then
				left "$f names $name, a user of this Mac without derm's mark. Look at it: that line may be its wall"
			else
				left "$f names $name, an account that is gone" "sed -i '' '/^$name\$/d' $f"
			fi
		done
	done
	if there "$SSHD_DROPIN"; then
		left "$SSHD_DROPIN, derm's SSH rule, is there" "rm $SSHD_DROPIN"
	fi
	if launchctl print "system/$PF_LABEL" >/dev/null 2>&1; then
		left "derm's LaunchDaemon is loaded" "launchctl bootout system/$PF_LABEL"
	fi
	if there "$PF_PLIST"; then
		left "$PF_PLIST, derm's LaunchDaemon, is there" "rm $PF_PLIST"
	fi
	if [ -n "$(pfctl -a "$PF_ANCHOR" -s rules 2>/dev/null)" ]; then
		left "derm's pf rules are loaded" "pfctl -a $PF_ANCHOR -F all"
	fi
	for f in "$SUDOERS_D"/derm-*; do
		# derm's own names its root helper; another program's may have such a name.
		if there "$f" && grep -qF "$ROOT_HELPER" "$f"; then
			left "$f, derm's sudoers rule, is there" "rm $f"
		fi
	done
	for f in "$VAR_LIB" "$VAR_DB" "$ETC_DERM" "$ROOT_LIB"; do
		if there "$f"; then left "$f, a folder of derm's own, is there" "rm -fr $f"; fi
	done
	if [ "$LEFT" = 0 ]; then
		echo "Nothing of derm's agent accounts is left on this Mac: no account, group, crontab, deny line,"
		echo "SSH or sudoers rule, LaunchDaemon, pf rule or folder."
		exit 0
	fi
	echo "If one says \"Operation not permitted\": the file is locked (ls -lO shows uchg or schg; chflags"
	echo "nouchg,noschg takes it off), or this terminal has no Full Disk Access (System Settings,"
	echo "Privacy & Security)."
	exit 1
}

if [ "$DRY" = 0 ]; then
	for f in "$ROOT_DERM" "$ROOT_UNDO" "$SUMS"; do
		there "$f" && continue
		echo "uninstall.sh: $f is not there, so there is no undo to run; nothing changed."
		way_out
	done
fi

say "0. this copy and derm's root copy, with the root helper, against $SUMS"
if [ "$DRY" = 0 ]; then
	root_folders "$ROOT_LIB/bin"
	root_folders "$ROOT_LIB/agent-user"
	root_folders "$ETC_DERM"
	for f in "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO" "$SUMS"; do
		[ -f "$f" ] && [ ! -L "$f" ] || die "$f is not a regular file: nothing changed"
	done
	want="$(cat "$SUMS")"
	have="$(/usr/bin/shasum -a 256 "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO")"
	[ "$want" = "$have" ] || die "a root copy's sha256 is not the one install.sh recorded: nothing changed"
else
	echo "   (checked on a real run)"
fi

echo "This removes the agent account derm-$SLUG and, with the last account, every"
echo "file derm installed as root (contract C2 (3))."
[ "$DRY" = 1 ] && echo "(dry run: nothing changes)"
if [ "$DRY" = 0 ] && [ "$YES" = 0 ]; then
	printf 'Go ahead? [y/N] '
	read -r answer
	[ "$answer" = y ] || [ "$answer" = Y ] || die "stopped; nothing changed"
fi

say "1. the account derm-$SLUG, and with the last account the SSH file and derm's root files, by derm's root copy"
run "$ROOT_DERM" agents macos-uninstall --account "$SLUG" || {
	echo "uninstall.sh: the root copy's 'agents macos-uninstall' did not finish (above)" >&2
	if there "$ROOT_DERM" && there "$ROOT_UNDO" && there "$SUMS" && there "$REGISTRY"; then
		die "derm's root copy and its records are there, so once that is mended this finishes: sudo $ROOT_UNDO --account $SLUG"
	fi
	echo "derm's root copy or its records are gone, so it cannot run again. What is left:"
	way_out
}

say "2. SSH (contract C9): $SSHD_DROPIN, only when that was the last account"
if [ "$DRY" = 1 ]; then
	echo "   (on a real run: gone with step 1; looked at again only when $ETC_DERM is gone)"
elif there "$ETC_DERM"; then
	echo "   kept: other agent accounts are left ($ETC_DERM is there)"
elif [ -L "$SSHD_DROPIN" ]; then
	die "$SSHD_DROPIN is a link: not removed (remove what it is by hand)"
elif [ -e "$SSHD_DROPIN" ]; then
	run /bin/rm -f "$SSHD_DROPIN"
	run /bin/test ! -e "$SSHD_DROPIN"
else
	echo "   gone"
fi
say "done"
