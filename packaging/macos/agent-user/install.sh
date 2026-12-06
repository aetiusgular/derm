#!/bin/sh
# Sets up derm's agent accounts on macOS (lane B2; contracts/macos-accounts.md).
# OFF: macOS agent accounts are not ready (goal G2); a default build refuses.
# Run as root, on the person's yes. It changes the system: read what it
# prints first, or run it with --dry-run (which changes nothing and runs
# anywhere). uninstall.sh undoes every step.
#
#   sudo packaging/macos/agent-user/install.sh --account <slug> --subscription <label> [--derm <path>] [--dry-run] [--yes]
#
# What it does, each step printed before it runs:
#   1. C6: derm's root copy. /usr/local/lib/derm/bin/derm (root:wheel, 0755),
#      copied from --derm (default: the derm on PATH); every folder from / to
#      it must be a real folder of root's that only root can change. The same
#      binary again as /usr/local/lib/derm/bin/derm-macos-account, the root
#      helper C5's sudoers rule names (derm starts as the helper when run by
#      that name: request R-4, main.rs). The undo, uninstall.sh, is copied
#      the same way to /usr/local/lib/derm/agent-user/. Each is installed
#      from root's own copy, made by a redirect in a 0700 folder of root's
#      (so no ACL of the source reaches a root copy). The three sha256s,
#      read back from the copies, go in /private/etc/derm/install.sha256;
#      the undo checks them before it runs.
#   2. C9: /private/etc/ssh/sshd_config.d/100-derm.conf with
#      "DenyGroups derm-agents", only when sshd_config has its Include line
#      (else it says so, and you add the line by hand).
#   3. Lists the system extensions (systemextensionsctl list): a network
#      extension in front of pf may answer the account's DNS (contract C4).
#   4. The account steps, run by the root copy (never by a derm the person
#      can change): the group and the account (C2), its home 0700 and the
#      sign-in folders (C3, C10), the locked keychain (C10), the cron and at
#      deny lines (C2 (2)), the pf anchor and its LaunchDaemon (C4), the
#      sudoers rule last (C5); the account goes in the registry
#      (/private/etc/derm/agents.json, C1) with --subscription's label
#      before the first of them, so the undo finds it.
#      NOT BUILT YET: the steps as the account (the keychain, C10) wait on
#      the root helper's session drop; until then step 4 stops after the
#      account is made, says so and names the undo (uninstall.sh), which
#      removes what was made.

set -eu
umask 022

SLUG=""
LABEL=""
DERM=""
DRY=0
YES=0
ROOT_LIB=/usr/local/lib/derm
ROOT_DERM=$ROOT_LIB/bin/derm
ROOT_HELPER=$ROOT_LIB/bin/derm-macos-account
ROOT_UNDO=$ROOT_LIB/agent-user/uninstall.sh
HERE="$(cd "$(dirname "$0")" && pwd -P)"
ETC_DERM=/private/etc/derm
SUMS=$ETC_DERM/install.sha256
SSHD_CONFIG=/private/etc/ssh/sshd_config
SSHD_DROPIN=/private/etc/ssh/sshd_config.d/100-derm.conf

die() { echo "install.sh: $*" >&2; exit 1; }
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
		--subscription) LABEL="${2:-}"; shift 2 ;;
		--derm) DERM="${2:-}"; shift 2 ;;
		--dry-run) DRY=1; shift ;;
		--yes) YES=1; shift ;;
		-h|--help) sed -n '2,35p' "$0"; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done

# The slug as Linux's (run/user/slug.rs): 1 to 15 of a-z, 0-9 and -;
# agent, agents and agent-* reserved.
case "$SLUG" in
	''|*[!a-z0-9-]*) die "--account must be 1 to 15 of a-z, 0-9 and - (got '$SLUG')" ;;
	agent|agents|agent-*) die "--account $SLUG is reserved" ;;
esac
[ "${#SLUG}" -le 15 ] || die "--account must be at most 15 characters"
ACCOUNT="derm-$SLUG"
# B3-R4: the label goes to C1's `subscription` (as Linux's installer);
# derm's root copy checks it with the registry's own parser.
[ -n "$LABEL" ] || die "--subscription <label> is needed (the subscription this account signs in to)"
# Fix 1a (review 1 L1): no space at either end, as derm's own check
# (registry::label_ok), which the root copy runs in step 4 before the
# account's first change and which also refuses control and format
# characters (U+202E and the like) that sh cannot tell apart portably.
case "$LABEL" in
	' '*|*' ') die "--subscription must have no space at either end" ;;
esac

if [ "$DRY" = 0 ]; then
	[ "$(uname -s)" = Darwin ] || die "this installer is for macOS (use --dry-run elsewhere)"
	[ "$(id -u)" = 0 ] || die "run as root (or with --dry-run)"
fi
if [ -z "$DERM" ]; then DERM="$(command -v derm || true)"; fi
[ -n "$DERM" ] || die "no derm on PATH; name it with --derm <path>"
case "$DERM" in
	/*) ;;
	*) die "--derm must be an absolute path (got '$DERM')" ;;
esac
[ -f "$DERM" ] && [ ! -L "$DERM" ] || die "$DERM is not a regular file"

# macOS agent accounts are off (Tony's C18 (b), 6 Dec 2026; goal G2): only a
# test build of derm installs one. The build answers, not a flag: a copy of
# it that only root can change is asked, before anything else changes.
OFF="macOS agent accounts are not ready (goal G2); Linux is"
if [ "$DRY" = 0 ]; then
	ask="$(/usr/bin/mktemp -d /private/var/root/.derm-ask.XXXXXX)" || die "$OFF (and this derm could not be asked)"
	/bin/cat <"$DERM" >"$ask/derm"
	/bin/chmod 0700 "$ask/derm"
	said="$(/usr/bin/env -i "$ask/derm" agents macos-accounts-test 2>/dev/null </dev/null)" || said=""
	/bin/rm -f "$ask/derm"
	/bin/rmdir "$ask"
	[ "$said" = macos-accounts-test ] || die "$OFF. Nothing changed"
else
	echo "$OFF: a real run stops here unless $DERM is a test build"
fi

# Every folder from / to $1 is a real folder of root's that only root can
# change (contract C1's rule, rules case 37). macOS stat: -f '%u %Lp'.
root_folders() {
	path="$1"
	at=""
	rest="${path#/}"
	check_one /
	while [ -n "$rest" ]; do
		part="${rest%%/*}"
		if [ "$part" = "$rest" ]; then rest=""; else rest="${rest#*/}"; fi
		at="$at/$part"
		[ -e "$at" ] || [ -L "$at" ] || continue
		check_one "$at"
	done
}
check_one() {
	[ ! -L "$1" ] || die "$1 is a link: refused (contract C6)"
	[ -d "$1" ] || die "$1 is not a folder"
	set -- "$1" "$(stat -f '%u %Lp' "$1")"
	owner="${2%% *}"
	mode="${2#* }"
	[ "$owner" = 0 ] || die "$1 is not root's (owner uid $owner)"
	case "$mode" in
		*[2367]?|*[2367]) die "$1 is group or world writable (mode $mode)" ;;
	esac
}

echo "This sets up the agent account $ACCOUNT (derm, contracts/macos-accounts.md)."
echo "derm's root copy: $ROOT_DERM, from $DERM."
[ "$DRY" = 1 ] && echo "(dry run: nothing changes)"
if [ "$DRY" = 0 ] && [ "$YES" = 0 ]; then
	printf 'Go ahead? [y/N] '
	read -r answer
	[ "$answer" = y ] || [ "$answer" = Y ] || die "stopped; nothing changed"
fi

say "1. derm's root copy (contract C6)"
if [ "$DRY" = 0 ]; then root_folders /usr/local/lib; fi
run /usr/bin/install -d -o root -g wheel -m 0755 "$ROOT_LIB" "$ROOT_LIB/bin" "$ETC_DERM"
if [ "$DRY" = 0 ]; then root_folders "$ROOT_LIB/bin"; root_folders "$ETC_DERM"; fi
# Fix 4 (review 3 L1): install(1) gives the copy it makes its source's ACL
# (file_cmds-479 install/xinstall.c:1203) before chmod -N below clears it,
# so a --derm of the person's with an ACL that lets them write could hand
# one of their processes a descriptor on the root helper in between. So
# root first copies --derm and the undo by a redirect (a file the shell
# makes carries no ACL or extended attribute) into a folder of its own
# (0700, in $ROOT_LIB, which only root can change: checked above) and
# installs every root copy from there.
SRC="$ROOT_LIB/.install.$$"
src_out() {
	if [ "$DRY" = 0 ] && [ -d "$SRC" ] && [ ! -L "$SRC" ]; then
		/bin/rm -f "$SRC/derm" "$SRC/uninstall.sh"
		/bin/rmdir "$SRC" || true
	fi
}
# dash runs no EXIT trap on a signal, so a signal exits, which runs it.
trap src_out EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
run /bin/mkdir -m 0700 "$SRC"
echo "   by redirect (no ACL rides along): $DERM to $SRC/derm, $HERE/uninstall.sh to $SRC/uninstall.sh"
if [ "$DRY" = 0 ]; then
	/bin/cat <"$DERM" >"$SRC/derm"
	/bin/cat <"$HERE/uninstall.sh" >"$SRC/uninstall.sh"
fi
run /usr/bin/install -o root -g wheel -m 0755 "$SRC/derm" "$ROOT_DERM"
run /usr/bin/install -o root -g wheel -m 0755 "$SRC/derm" "$ROOT_HELPER"
run /usr/bin/install -d -o root -g wheel -m 0755 "$ROOT_LIB/agent-user"
run /usr/bin/install -o root -g wheel -m 0755 "$SRC/uninstall.sh" "$ROOT_UNDO"
# install(1) copies its source's ACL and extended attributes (file_cmds-479
# install/xinstall.c:1124, :1203): no ACL stays on a root copy, whatever
# the copy in $SRC carries.
run /bin/chmod -N "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO"
run /bin/rm -f "$SRC/derm" "$SRC/uninstall.sh"
run /bin/rmdir "$SRC"
trap - EXIT
echo "   sha256 of $ROOT_DERM, $ROOT_HELPER and $ROOT_UNDO, read back from the copies, into $SUMS (root's, 0644)"
if [ "$DRY" = 0 ]; then
	[ ! -L "$ROOT_DERM" ] && [ ! -L "$ROOT_HELPER" ] && [ ! -L "$ROOT_UNDO" ] || die "a root copy is a link"
	sum="$(/usr/bin/shasum -a 256 "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO")"
	[ ! -L "$SUMS" ] || die "$SUMS is a link"
	printf '%s\n' "$sum" >"$SUMS.new"
	/bin/chmod 0644 "$SUMS.new"
	/bin/mv -f "$SUMS.new" "$SUMS"
fi

say "2. SSH (contract C9): $SSHD_DROPIN"
if [ -f "$SSHD_CONFIG" ] && grep -Eq '^[[:space:]]*[Ii]nclude[[:space:]]+(/private)?/etc/ssh/sshd_config\.d/\*' "$SSHD_CONFIG"; then
	echo "   DenyGroups derm-agents"
	if [ "$DRY" = 0 ]; then
		[ ! -L "$SSHD_DROPIN" ] || die "$SSHD_DROPIN is a link"
		printf '# derm agent accounts (contract C9): no SSH sign-in. Undo: uninstall.sh\nDenyGroups derm-agents\n' >"$SSHD_DROPIN.new"
		/bin/chmod 0644 "$SSHD_DROPIN.new"
		/bin/mv -f "$SSHD_DROPIN.new" "$SSHD_DROPIN"
	fi
else
	echo "   NOT INSTALLED: $SSHD_CONFIG has no 'Include /etc/ssh/sshd_config.d/*'."
	echo "   Add 'DenyGroups derm-agents' to $SSHD_CONFIG by hand to keep the accounts out of SSH."
fi

say "3. system extensions (contract C4: one may answer DNS in front of pf)"
if [ "$DRY" = 0 ]; then
	/usr/bin/systemextensionsctl list || echo "   (systemextensionsctl list failed; read it by hand)"
else
	echo "   \$ /usr/bin/systemextensionsctl list"
fi

say "4. the account $ACCOUNT, by derm's root copy"
code=0
run "$ROOT_DERM" agents macos-install --account "$SLUG" --subscription "$LABEL" || code=$?
case "$code" in
	0) ;;
	# root_cmd.rs ALREADY_SET_UP: an upgrade of an account that is whole.
	3) die "derm's root copies are updated (step 1); $ACCOUNT was set up before and is kept as it was; no undo is needed" ;;
	*) die "the root copy's 'agents macos-install' stopped (above); undo with: sudo $ROOT_UNDO --account $SLUG" ;;
esac
say "done"
echo "Undo: sudo $ROOT_UNDO --account $SLUG"
