#!/bin/sh
# Sets up derm's agent accounts on macOS (lane B2; contracts/macos-accounts.md).
# OFF: macOS agent accounts are not ready (goal G2); a default build refuses.
# Run as root, on the person's yes. It changes the system: read what it
# prints first, or run it with --dry-run (which changes nothing and runs
# anywhere). uninstall.sh undoes every step.
#
#   sudo packaging/macos/agent-user/install.sh --account <slug> --subscription <label> [--derm <path>] [--harness-cache <folder>] [--dry-run] [--yes]
#
# What it does, each step printed before it runs:
#   1. C6: derm's root copy. /usr/local/lib/derm/bin/derm (root:wheel, 0755),
#      copied from --derm (default: the derm on PATH); every folder from / to
#      it must be a real folder of root's that only root can change. The same
#      binary again as /usr/local/lib/derm/bin/derm-macos-account, the root
#      helper C5's sudoers rule names (derm starts as the helper when run by
#      that name: request R-4, main.rs). The undo, uninstall.sh, is copied
#      the same way to /usr/local/lib/derm/agent-user/, and
#      /usr/local/lib/derm/zdotdir is made, the chats' ZDOTDIR (G2b PA-4),
#      holding only root's .zprofile, which sets PATH to derm's root
#      folders (G2b decision 43).
#      Each is installed
#      from root's own copy, made by a redirect in a 0700 folder of root's
#      (so no ACL of the source reaches a root copy). The three sha256s,
#      read back from the copies, go in /private/etc/derm/install.sha256;
#      the undo checks them before it runs. --derm is read once: the copy
#      the test-build gate asked is the one installed.
#  1b. G2a line 4: the harnesses' root copies, /usr/local/lib/derm/bin/claude
#      and codex (root:wheel 0755), at the pins derm's root copy prints
#      (`derm agents macos-harness-pins`: Claude Code 2.1.322 and Codex
#      0.167.2 for arm64, each the vendor's npm tarball by URL, size and
#      sha256). A copy already there with its pinned bytes is re-made from
#      them; otherwise the tarball comes from --harness-cache (a folder only
#      root can reach) or is fetched by curl from registry.npmjs.org. Every
#      byte goes through the root copy's `macos-harness-take`: one no-follow
#      open, the pinned size before any byte is copied, the sha256 after;
#      tar reads only a tarball that passed, and the program goes in by
#      rename only after its own size and sha256 passed. Nothing fetched is
#      ever run. The undo removes them with the last account.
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
#      before the first of them, so the undo finds it. A stop before the
#      registry is written changes no account, and then this run's own
#      steps 1, 1b and 2 are taken back (fix round 3).
#      NOT BUILT YET: the steps as the account (the keychain, C10) wait on
#      the root helper's session drop; until then step 4 stops after the
#      account is made, says so and names the undo (uninstall.sh), which
#      removes what was made.

set -eu
umask 022
# Run as root under a sudo that keeps the person's PATH (rules case 380):
# nothing is taken from it but --derm's default (item 4 review R2-L2).
PERSON_PATH="${PATH:-}"
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

SLUG=""
LABEL=""
DERM=""
CACHE=""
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
		--harness-cache) CACHE="${2:-}"; shift 2 ;;
		--dry-run) DRY=1; shift ;;
		--yes) YES=1; shift ;;
		-h|--help) sed -n '2,49p' "$0"; exit 0 ;;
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
	# G2a line 6: step 4b makes the person's own daemon bridges folder, so
	# the person is a real user who is not root (review N1: a name that
	# resolves to no user stops here, before any change). First, so a unit
	# test reaches it on any system.
	PERSON_UID="$(/usr/bin/id -u -- "${SUDO_USER:-}" 2>/dev/null)" || PERSON_UID=""
	case "$PERSON_UID" in ''|*[!0-9]*) PERSON_UID="" ;; esac
	{ [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && [ -n "$PERSON_UID" ] && [ "$PERSON_UID" != 0 ]; } || die "run through sudo as the person whose chats use the account (step 4b makes their bridges folder)"
	# By full path: macOS's sudo keeps the person's PATH (rules case 380),
	# so a bare name would run whatever `id` comes first on it, as root
	# (item 4 review L4).
	[ "$(/usr/bin/uname -s)" = Darwin ] || die "this installer is for macOS (use --dry-run elsewhere)"
	[ "$(/usr/bin/id -u)" = 0 ] || die "run as root (or with --dry-run)"
fi
if [ -z "$DERM" ]; then DERM="$(PATH="$PERSON_PATH"; command -v derm || true)"; fi
[ -n "$DERM" ] || die "no derm on PATH; name it with --derm <path>"
case "$DERM" in
	/*) ;;
	*) die "--derm must be an absolute path (got '$DERM')" ;;
esac
[ -f "$DERM" ] && [ ! -L "$DERM" ] || die "$DERM is not a regular file"
case "$CACHE" in
	''|/*) ;;
	*) die "--harness-cache must be an absolute path (got '$CACHE')" ;;
esac

# What a stop leaves behind is removed by one trap (dash runs no EXIT trap on
# a signal, so a signal exits, which runs it): the gate's copy of --derm, the
# root-only folder step 1 installs from, and step 1b's folder and any
# bin/.<program>.new. Each only when it is a real folder or file, not a link.
ASK=""
SRC="$ROOT_LIB/.install.$$"
HSRC="$ROOT_LIB/.harness.$$"
# The tarball members step 1b took out, for its clean-up (no "rm -r" in
# this script: it removes only the names it made, then the folders).
HMEMBERS=""
ask_out() {
	if [ "$DRY" = 0 ] && [ -n "$ASK" ] && [ -d "$ASK" ] && [ ! -L "$ASK" ]; then
		/bin/rm -f "$ASK/derm"
		/bin/rmdir "$ASK" || true
	fi
	ASK=""
}
src_out() {
	if [ "$DRY" = 0 ] && [ -d "$SRC" ] && [ ! -L "$SRC" ]; then
		/bin/rm -f "$SRC/derm" "$SRC/uninstall.sh"
		/bin/rmdir "$SRC" || true
	fi
}
# One member of a tarball and the folders tar made for it, deepest first;
# a folder another member still uses stays until that one goes.
member_out() {
	/bin/rm -f "${HSRC:?}/${1:?}"
	d="$1"
	while :; do
		case "$d" in */*) d="${d%/*}" ;; *) break ;; esac
		/bin/rmdir "${HSRC:?}/${d:?}" 2>/dev/null || break
	done
}
harness_out() {
	if [ "$DRY" = 0 ] && [ -d "$HSRC" ] && [ ! -L "$HSRC" ]; then
		for f in claude.download claude.tgz codex.download codex.tgz; do /bin/rm -f "${HSRC:?}/$f"; done
		for m in $HMEMBERS; do member_out "$m"; done
		/bin/rmdir "${HSRC:?}" || true
	fi
	for f in "$ROOT_LIB/bin/.claude.new" "$ROOT_LIB/bin/.codex.new"; do
		if [ "$DRY" = 0 ] && [ -f "$f" ] && [ ! -L "$f" ]; then /bin/rm -f "$f"; fi
	done
}
# Review F1: a stop in step 1b, in a run that made derm's root folders,
# takes step 1 back too: its root copies, the undo and install.sha256, each
# only as a regular file and not a link, then the folders by rmdir (never
# "rm -r"). The undo needs a registry, which step 4 writes, so without this
# nothing of derm's would remove them. An upgrade's folders were there
# before; its new copies stay, and its chats fail closed until a re-run.
#
# G2a line 6 fix round 3 (the driver's call 2; run m-20261219-0142): a stop
# in step 4 before derm's registry is written (derm's root copy refused
# before any account change: other_rules, cron_left and the like) is taken
# back the same way, with step 2's drop-in when this run wrote it where none
# was (DROPIN_NEW) and derm's agents.lock when this run made $ETC_DERM: the
# undo refuses with no registry, so without this they would stay. With a
# registry, the undo (uninstall.sh) is the way back, as before. Anything
# else in these folders (a person record derm could not take out, say)
# keeps its folder, since rmdir leaves a folder that is not empty.
NEW_LIB=0
NEW_ETC=0
IN_1B=0
BACK_4=0
DROPIN_NEW=0
REGISTRY=$ETC_DERM/agents.json
REG_LOCK=$ETC_DERM/agents.lock
step1_back() {
	if [ "$DRY" != 0 ]; then return 0; fi
	if [ "$IN_1B" != 1 ] && [ "$BACK_4" != 1 ]; then return 0; fi
	if [ "$NEW_LIB" = 1 ]; then
		for f in "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO" "$ROOT_LIB/bin/claude" "$ROOT_LIB/bin/codex" "$ROOT_LIB/zdotdir/.zprofile"; do
			if [ -f "$f" ] && [ ! -L "$f" ]; then /bin/rm -f "$f"; fi
		done
		for d in "$ROOT_LIB/agent-user" "$ROOT_LIB/zdotdir" "$ROOT_LIB/bin" "$ROOT_LIB"; do
			if [ -d "$d" ] && [ ! -L "$d" ]; then /bin/rmdir "$d" 2>/dev/null || true; fi
		done
	fi
	if [ "$NEW_ETC" = 1 ]; then
		for f in "$SUMS" "$REG_LOCK"; do
			if [ -f "$f" ] && [ ! -L "$f" ]; then /bin/rm -f "$f"; fi
		done
		if [ -d "$ETC_DERM" ] && [ ! -L "$ETC_DERM" ]; then /bin/rmdir "$ETC_DERM" 2>/dev/null || true; fi
	fi
	if [ "$BACK_4" = 1 ] && [ "$DROPIN_NEW" = 1 ] && [ -f "$SSHD_DROPIN" ] && [ ! -L "$SSHD_DROPIN" ]; then
		/bin/rm -f "$SSHD_DROPIN"
	fi
}
all_out() {
	src_out
	harness_out
	step1_back
	ask_out
}
trap all_out EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# macOS agent accounts are off (Tony's C18 (b), 6 Dec 2026; goal G2): only a
# test build of derm installs one. The build answers, not a flag: a copy of
# it that only root can change is asked, before anything else changes.
OFF="macOS agent accounts are not ready (goal G2); Linux is"
if [ "$DRY" = 0 ]; then
	ASK="$(/usr/bin/mktemp -d /private/var/root/.derm-ask.XXXXXX)" || die "$OFF (and this derm could not be asked)"
	# The only read of --derm: step 1 installs these bytes, not what is at
	# that path later.
	/bin/cat <"$DERM" >"$ASK/derm"
	/bin/chmod 0700 "$ASK/derm"
	said="$(/usr/bin/env -i "$ASK/derm" agents macos-accounts-test 2>/dev/null </dev/null)" || said=""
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
	# G2a line 4 (review R2, C2): no ACL entry but a deny. `ls -led` lists
	# entries as " <n>: <principal> [inherited] allow|deny <perms>"; the
	# kind is its own field.
	if /bin/ls -led "$1" | /usr/bin/awk 'NR > 1 && /^ *[0-9]+: / { k = ($3 == "inherited") ? $4 : $3; if (k != "deny") x = 1 } END { exit !x }'; then
		die "$1 has an ACL entry that is not a deny: refused (G2a line 4)"
	fi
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
if [ "$DRY" = 0 ]; then
	if [ ! -e "$ROOT_LIB" ] && [ ! -L "$ROOT_LIB" ]; then NEW_LIB=1; fi
	if [ ! -e "$ETC_DERM" ] && [ ! -L "$ETC_DERM" ]; then NEW_ETC=1; fi
fi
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
run /bin/mkdir -m 0700 "$SRC"
echo "   by redirect (no ACL rides along): $DERM to $SRC/derm, $HERE/uninstall.sh to $SRC/uninstall.sh"
echo "   (--derm's bytes are the gate's own copy, read once: not $DERM again)"
if [ "$DRY" = 0 ]; then
	/bin/cat <"$ASK/derm" >"$SRC/derm"
	/bin/cat <"$HERE/uninstall.sh" >"$SRC/uninstall.sh"
	ask_out
fi
run /usr/bin/install -o root -g wheel -m 0755 "$SRC/derm" "$ROOT_DERM"
run /usr/bin/install -o root -g wheel -m 0755 "$SRC/derm" "$ROOT_HELPER"
run /usr/bin/install -d -o root -g wheel -m 0755 "$ROOT_LIB/agent-user"
# G2b PA-4: the chats' ZDOTDIR, root's, so a chat's zsh reads no start-up
# file the chat can write. G2b decision 43 (design g2b_settings_port_design.md
# 2.4): it holds one file, root's .zprofile (0644), which sets PATH to the
# chats' root folders (contract C6, launch.rs CHAT_PATH). A login zsh reads
# $ZDOTDIR/.zprofile after /etc/zprofile, whose path_helper puts
# /usr/local/bin and /opt/homebrew/bin first (zsh manual, Startup/Shutdown
# Files; probe round 1 'ro'), so every fallback shell of Claude Code's ends
# with derm's PATH. Written to a new name and moved over, never through a
# link.
run /usr/bin/install -d -o root -g wheel -m 0755 "$ROOT_LIB/zdotdir"
echo "   $ROOT_LIB/zdotdir/.zprofile (root:wheel 0644): export PATH=/usr/local/lib/derm/bin:/usr/bin:/bin:/usr/sbin:/sbin"
if [ "$DRY" = 0 ]; then
	[ ! -L "$ROOT_LIB/zdotdir/.zprofile" ] || die "$ROOT_LIB/zdotdir/.zprofile is a link"
	/bin/rm -f "$ROOT_LIB/zdotdir/.zprofile.new"
	printf 'export PATH=/usr/local/lib/derm/bin:/usr/bin:/bin:/usr/sbin:/sbin\n' >"$ROOT_LIB/zdotdir/.zprofile.new"
	/usr/sbin/chown root:wheel "$ROOT_LIB/zdotdir/.zprofile.new"
	/bin/chmod 0644 "$ROOT_LIB/zdotdir/.zprofile.new"
	/bin/mv -f "$ROOT_LIB/zdotdir/.zprofile.new" "$ROOT_LIB/zdotdir/.zprofile"
fi
run /usr/bin/install -o root -g wheel -m 0755 "$SRC/uninstall.sh" "$ROOT_UNDO"
# install(1) copies its source's ACL and extended attributes (file_cmds-479
# install/xinstall.c:1124, :1203): no ACL stays on a root copy, whatever
# the copy in $SRC carries.
run /bin/chmod -N "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO"
run /bin/rm -f "$SRC/derm" "$SRC/uninstall.sh"
run /bin/rmdir "$SRC"
echo "   sha256 of $ROOT_DERM, $ROOT_HELPER and $ROOT_UNDO, read back from the copies, into $SUMS (root's, 0644)"
if [ "$DRY" = 0 ]; then
	[ ! -L "$ROOT_DERM" ] && [ ! -L "$ROOT_HELPER" ] && [ ! -L "$ROOT_UNDO" ] || die "a root copy is a link"
	sum="$(/usr/bin/shasum -a 256 "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO")"
	[ ! -L "$SUMS" ] || die "$SUMS is a link"
	printf '%s\n' "$sum" >"$SUMS.new"
	/bin/chmod 0644 "$SUMS.new"
	/bin/mv -f "$SUMS.new" "$SUMS"
fi

say "1b. the harnesses' root copies (G2a line 4), each checked against derm's pins before it goes in"
# A stop here makes no account. In a run that made derm's root folders,
# step 1 is taken back (step1_back, review F1); on an upgrade its new copies
# stay. Either way running install.sh again finishes.
if [ "$NEW_LIB" = 1 ]; then
	STOP_1B="no account was made, and step 1's root copies are taken back; run install.sh again"
else
	STOP_1B="no account was made; derm's root copies of step 1 stay ($ROOT_LIB was there before): run install.sh again to finish"
fi
IN_1B=1
# One pins line, nine fields (`macos-harness-pins`), each shape checked
# (review N4): the program, the arch, the registry URL with the slash after
# its host and no "..", sizes as digits, sha256s as 64 lower-case hex, a
# plain member path, a plain version.
pin_ok() {
	[ "$#" = 9 ] || return 1
	case "$1" in claude|codex) ;; *) return 1 ;; esac
	case "$2" in ''|*[!A-Za-z0-9_]*) return 1 ;; esac
	case "$3" in https://registry.npmjs.org/*) ;; *) return 1 ;; esac
	case "${3#https://}" in *[!A-Za-z0-9@._/-]*|*..*) return 1 ;; esac
	for n in "$4" "$7"; do
		case "$n" in ''|*[!0-9]*) return 1 ;; esac
	done
	for h in "$5" "$8"; do
		[ "${#h}" = 64 ] || return 1
		case "$h" in *[!0-9a-f]*) return 1 ;; esac
	done
	case "$6" in ''|/*|*..*|*[!A-Za-z0-9._/-]*) return 1 ;; esac
	case "$9" in ''|*[!A-Za-z0-9._-]*) return 1 ;; esac
}
# The root copy's bounded, single-open copy (review C1, E2).
take() { /usr/bin/env -i "$ROOT_DERM" agents macos-harness-take "$@" </dev/null; }
harness_one() { # program url tgz-bytes tgz-sha256 member bin-sha256 version
	prog="$1" url="$2" tbytes="$3" tsha="$4" member="$5" bsha="$6" ver="$7"
	at="$ROOT_LIB/bin/$prog"
	new="$ROOT_LIB/bin/.$prog.new"
	if [ -L "$new" ]; then die "$new is a link: refused; $STOP_1B"; fi
	if [ -f "$new" ]; then /bin/rm -f "$new"; fi
	if [ -f "$at" ] && [ ! -L "$at" ] && take "$prog" binary "$at" "$new" 2>/dev/null; then
		echo "   $prog: the copy there is its pin; made again from its own bytes"
	else
		if [ -e "$at" ] || [ -L "$at" ]; then echo "   $prog: the copy there is not its pin; it is replaced"; fi
		tgz="$HSRC/$prog.tgz"
		if [ -n "$CACHE" ]; then
			echo "   $prog: the tarball from $CACHE"
			take "$prog" tarball "$CACHE/${url##*/}" "$tgz" || die "the cache's $prog tarball is not its pin (above); nothing of $prog was installed; $STOP_1B"
		else
			echo "   $prog: fetching $url"
			dl="$HSRC/$prog.download"
			code="$(/usr/bin/env -i /usr/bin/curl -q --proto =https --fail --silent --show-error --max-filesize "$tbytes" -o "$dl" -w '%{http_code}' "$url")" || die "fetching $url failed; $STOP_1B"
			[ "$code" = 200 ] || die "$url answered $code, not 200; $STOP_1B"
			if ! take "$prog" tarball "$dl" "$tgz"; then
				echo "   what $url sent: sha256 $(/usr/bin/shasum -a 256 "$dl" | /usr/bin/cut -d' ' -f1), $(/usr/bin/stat -f %z "$dl") bytes; the pin: sha256 $tsha, $tbytes bytes"
				die "$url did not send its pinned tarball; nothing of $prog was installed; $STOP_1B"
			fi
			/bin/rm -f "$dl"
		fi
		HMEMBERS="$HMEMBERS $member"
		/usr/bin/tar -xzf "$tgz" -C "$HSRC" --no-same-owner --no-acls --no-xattrs --no-fflags --no-mac-metadata "$member" || die "tar could not take $member from the pinned tarball; $STOP_1B"
		take "$prog" binary "$HSRC/$member" "$new" || die "$member in the pinned tarball is not its pin (above); $STOP_1B"
		/bin/rm -f "$tgz"
		member_out "$member"
	fi
	/usr/sbin/chown root:wheel "$new"
	/bin/chmod 0755 "$new"
	/bin/chmod -N "$new"
	# Read back before it goes live (review L4).
	[ "$(/usr/bin/shasum -a 256 "$new" | /usr/bin/cut -d' ' -f1)" = "$bsha" ] || die "$new is not its pin when read back; $STOP_1B"
	/bin/mv -f "$new" "$at"
	echo "   $prog $ver: $at (root:wheel 0755, its pinned sha256)"
}
if [ "$DRY" = 1 ]; then
	echo "   the pins from derm's root copy: /usr/bin/env -i $ROOT_DERM agents macos-harness-pins"
	echo "   for claude and codex: the copy there made again when it is its pin; otherwise the npm tarball,"
	echo "   from ${CACHE:-registry.npmjs.org}, checked by size and sha256 before tar reads it; the program"
	echo "   checked by size and sha256, then renamed over $ROOT_LIB/bin/<program>"
else
	/bin/chmod -N "$ROOT_LIB" "$ROOT_LIB/bin"
	if [ -n "$CACHE" ]; then root_folders "$CACHE"; fi
	pins="$(/usr/bin/env -i "$ROOT_DERM" agents macos-harness-pins </dev/null)" || pins=""
	[ -n "$pins" ] || die "derm's root copy has no harness pins for $(/usr/bin/uname -m) (G2a line 4: arm64 only); $STOP_1B"
	seen=""
	while IFS= read -r line; do
		set -f
		# shellcheck disable=SC2086 # the line's nine fields, split on purpose
		set -- $line
		set +f
		pin_ok "$@" || die "a harness pins line is not the shape derm writes: $line; $STOP_1B"
		case " $seen " in *" $1 "*) die "two pins for $1; $STOP_1B" ;; esac
		seen="$seen $1"
	done <<EOF
$pins
EOF
	/bin/mkdir -m 0700 "$HSRC"
	for want in claude codex; do
		line="$(printf '%s\n' "$pins" | /usr/bin/awk -v p="$want" '$1 == p')"
		[ -n "$line" ] || die "no pinned copy of $want for $(/usr/bin/uname -m) in this derm; $STOP_1B"
		set -f
		# shellcheck disable=SC2086 # checked above
		set -- $line
		set +f
		harness_one "$1" "$3" "$4" "$5" "$6" "$8" "$9"
	done
	harness_out
fi
IN_1B=0

say "2. SSH (contract C9): $SSHD_DROPIN"
if [ -f "$SSHD_CONFIG" ] && grep -Eq '^[[:space:]]*[Ii]nclude[[:space:]]+(/private)?/etc/ssh/sshd_config\.d/\*' "$SSHD_CONFIG"; then
	echo "   DenyGroups derm-agents"
	if [ "$DRY" = 0 ]; then
		[ ! -L "$SSHD_DROPIN" ] || die "$SSHD_DROPIN is a link"
		# Fix round 3: whether this run is the one that put it there.
		if [ ! -e "$SSHD_DROPIN" ]; then DROPIN_NEW=1; fi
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
# G2a line 6: the daemon bridges' base, root's, and the person's own folder
# in it, 0711: derm run makes each chat's bridge there, and the gate in an
# account chat trusts the folder's owner. An upgrade (code 3) gets it too.
# The last undo removes /private/var/lib/derm whole.
BRIDGES=/private/var/lib/derm/bridges
if [ "$DRY" = 1 ]; then
	say "4b. the daemon bridges' base: $BRIDGES (root's, 0755) and $BRIDGES/<uid> (the sudo user's, 0711)"
elif [ "$code" = 0 ] || [ "$code" = 3 ]; then
	PU="$(/usr/bin/id -u "$SUDO_USER")" && PG="$(/usr/bin/id -g "$SUDO_USER")" || die "no uid for $SUDO_USER"
	say "4b. the daemon bridges' base: $BRIDGES (root's) and $BRIDGES/$PU ($SUDO_USER's, 0711)"
	run /usr/bin/install -d -o root -g wheel -m 0755 "$BRIDGES" || die "$BRIDGES was not made"
	run /usr/bin/install -d -o "$PU" -g "$PG" -m 0711 "$BRIDGES/$PU" || die "$BRIDGES/$PU was not made"
fi
case "$code" in
	0) ;;
	# root_cmd.rs ALREADY_SET_UP: an upgrade of an account that is whole.
	3) die "derm's root copies are updated (step 1); $ACCOUNT was set up before and is kept as it was; no undo is needed" ;;
	*)
		# Fix round 3: no registry, so no account step ran and derm's undo
		# would refuse; this run's own steps go back (step1_back, on exit).
		if [ ! -e "$REGISTRY" ] && [ ! -L "$REGISTRY" ]; then
			BACK_4=1
			if [ "$NEW_LIB" = 1 ]; then
				die "the root copy's 'agents macos-install' stopped (above) before derm's registry, so no account was made; this run's steps 1, 1b and 2 are taken back; run install.sh again once the stop's cause is gone"
			fi
			die "the root copy's 'agents macos-install' stopped (above) before derm's registry, so no account was made; derm's root copies of step 1 stay ($ROOT_LIB was there before); run install.sh again once the stop's cause is gone"
		fi
		die "the root copy's 'agents macos-install' stopped (above); undo with: sudo $ROOT_UNDO --account $SLUG" ;;
esac
say "done"
echo "Undo: sudo $ROOT_UNDO --account $SLUG"
