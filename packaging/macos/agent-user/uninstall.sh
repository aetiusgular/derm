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
#      cron and at lines; with other accounts left, the pf anchor is
#      rewritten without its uid and loaded again, and nothing shared goes.
#      With the last account, also: the group (skipped when gone); the home
#      ACL entry; the LaunchDaemon and its plist; the pf anchor, its -E
#      token and the token file; the sudoers file; derm's root folders, this
#      copy among them, and with them the chats' ZDOTDIR and its
#      zdotdir/.zprofile (G2b decision 43). Every removal is followed by a check that the path
#      is gone.
#      The account's entry then leaves the registry (C1); with the last
#      account the registry goes with /private/etc/derm.
#   2. C9's SSH file, removed (refused if it is a link) and checked gone,
#      only when that was the last account (derm's /private/etc/derm gone).

set -eu
umask 022

SLUG=""
DRY=0
YES=0
ROOT_LIB=/usr/local/lib/derm
ROOT_DERM=$ROOT_LIB/bin/derm
ROOT_HELPER=$ROOT_LIB/bin/derm-macos-account
ROOT_UNDO=$ROOT_LIB/agent-user/uninstall.sh
ETC_DERM=/private/etc/derm
SUMS=$ETC_DERM/install.sha256
SSHD_DROPIN=/private/etc/ssh/sshd_config.d/100-derm.conf

die() { echo "uninstall.sh: $*" >&2; exit 1; }
say() { echo "== $*"; }
run() {
	printf '   $'
	printf ' %s' "$@"
	printf '\n'
	if [ "$DRY" = 0 ]; then "$@"; fi
}

while [ $# -gt 0 ]; do
	case "$1" in
		--account) SLUG="${2:-}"; shift 2 ;;
		--dry-run) DRY=1; shift ;;
		--yes) YES=1; shift ;;
		-h|--help) sed -n '2,32p' "$0"; exit 0 ;;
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

say "1. the account derm-$SLUG, and with the last account derm's root files, by derm's root copy"
run "$ROOT_DERM" agents macos-uninstall --account "$SLUG" ||
	die "the root copy's 'agents macos-uninstall' did not finish (above); run this again"

say "2. SSH (contract C9): $SSHD_DROPIN, only when that was the last account"
if [ "$DRY" = 1 ]; then
	echo "   (on a real run: removed only when $ETC_DERM is gone)"
elif [ -e "$ETC_DERM" ] || [ -L "$ETC_DERM" ]; then
	echo "   kept: other agent accounts are left ($ETC_DERM is there)"
elif [ -L "$SSHD_DROPIN" ]; then
	die "$SSHD_DROPIN is a link: not removed (remove what it is by hand)"
elif [ -e "$SSHD_DROPIN" ]; then
	run /bin/rm -f "$SSHD_DROPIN"
	run /bin/test ! -e "$SSHD_DROPIN"
else
	echo "   already gone"
fi
say "done"
