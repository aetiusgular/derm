#!/bin/sh
# Undoes install.sh on macOS (lane B2; contracts/macos-accounts.md C2 (3)).
# Run as root, from the copy install.sh made where only root writes:
#
#   sudo /usr/local/lib/derm/agent-user/uninstall.sh --account <slug> [--dry-run] [--yes]
#
# It first checks itself and derm's root copy: every folder from / to each
# is root's alone and not a link, and each file's sha256 is the one
# install.sh recorded in /private/etc/derm/install.sha256; otherwise it
# changes nothing. Then:
#   1. C9's SSH file, removed (refused if it is a link), and checked gone.
#   2. The rest by derm's root copy (`derm agents macos-uninstall`, the runner
#      in crates/derm-cli/src/agents/macos/install/apply.rs): per account
#      launchctl bootout user/<uid> (a failure there is read as "not loaded,
#      already gone"), sysadminctl -deleteUser <name> -secure, the home
#      (lstat first: a link, or a parent that is not root's alone, is never
#      removed); the group; the home ACL entry; the LaunchDaemon and its
#      plist; the pf anchor, its -E token and the token file; the sudoers
#      file; derm's root folders, this copy last among them. Every removal is
#      followed by a check that the path is gone; the cron and at lines are
#      written back without the accounts.
#      NOT BUILT YET: `agents macos-uninstall` is wired by integration
#      (request R-4); until then step 2 stops and says so.

set -eu
umask 022

SLUG=""
DRY=0
YES=0
ROOT_LIB=/usr/local/lib/derm
ROOT_DERM=$ROOT_LIB/bin/derm
ROOT_UNDO=$ROOT_LIB/agent-user/uninstall.sh
SUMS=/private/etc/derm/install.sha256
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
		-h|--help) sed -n '2,24p' "$0"; exit 0 ;;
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

say "0. this copy and derm's root copy, against $SUMS"
if [ "$DRY" = 0 ]; then
	root_folders "$ROOT_LIB/bin"
	root_folders "$ROOT_LIB/agent-user"
	root_folders /private/etc/derm
	for f in "$ROOT_DERM" "$ROOT_UNDO" "$SUMS"; do
		[ -f "$f" ] && [ ! -L "$f" ] || die "$f is not a regular file: nothing changed"
	done
	want="$(cat "$SUMS")"
	have="$(/usr/bin/shasum -a 256 "$ROOT_DERM" "$ROOT_UNDO")"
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

say "1. SSH (contract C9): $SSHD_DROPIN"
if [ -L "$SSHD_DROPIN" ]; then
	die "$SSHD_DROPIN is a link: not removed (remove what it is by hand)"
elif [ -e "$SSHD_DROPIN" ]; then
	run /bin/rm -f "$SSHD_DROPIN"
	run /bin/test ! -e "$SSHD_DROPIN"
else
	echo "   already gone"
fi

say "2. the account derm-$SLUG and derm's root files, by derm's root copy"
run "$ROOT_DERM" agents macos-uninstall --account "$SLUG" ||
	die "the root copy's 'agents macos-uninstall' failed or is not built yet (request R-4); run this again once it is"
say "done"
