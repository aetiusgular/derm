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
# changes nothing and names what is left, with the command that removes it where
# it is surely derm's. It ends with 0 only when it could read each place it looks
# at (way_out) and nothing is there. An undo older than that order left a Mac
# like that when macOS refused it.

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

# One attribute of a user's record on this Mac, on one line.
record() { dscl . -read "/Users/$1" "$2" 2>&1 | tr -s '[:space:]' ' '; }

# The sudoers rule an install writes for the person $1 (apply.rs, sudoers_rule).
sudoers_rule() {
	echo "# derm (contract C5): $1 may start derm's root helper for an agent account. Undo: the derm uninstaller."
	echo "$1 ALL=(root) NOPASSWD: $ROOT_HELPER"
}

# What an undo that cannot run again left. It only reads and prints; it ends this
# script, with 0 only when it could read each place below and nothing is there.
# A thing gets the command that removes it only where it is surely derm's;
# anything else is named, to look at. The group goes after the last account, so
# while it is there an account may be: then, and while a user may be an agent
# account, no command here takes one of its walls away.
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
	if ! users="$(dscl . -list /Users 2>&1)" || [ -z "$users" ]; then
		echo "The users of this Mac could not be read, so an agent account may be there, and nothing here"
		echo "takes one of its walls away: $users"
		exit 1
	fi
	# A name in the list, or one that a directory server answers for.
	is_user() { printf '%s\n' "$users" | grep -qxF "$1" || id -u "$1" >/dev/null 2>&1; }

	# derm's mark is the account's RealName (contract C2). One that was changed
	# still has an agent's home (C3), or the name this was asked for. Any other
	# user of such a name is someone else's.
	for name in $(printf '%s\n' "$users" | derm_names); do
		slug="${name#derm-}"
		mark="$(record "$name" RealName)"
		home="$(record "$name" NFSHomeDirectory)"
		case "${mark% }|${home% }" in
		"RealName: derm agent $slug|"*)
			left "$name, an agent account, is still a user of this Mac" "sysadminctl -deleteUser $name -secure" ;;
		*"|NFSHomeDirectory: $VAR_LIB/agents/$slug")
			left "$name may be an agent account: it has one's home, but its RealName is not \"derm agent $slug\". Look at it (dscl . -read /Users/$name)" ;;
		*RealName*"|"*NFSHomeDirectory*) ;;
		*) left "$name may be an agent account: its record could not be read (${mark% })" ;;
		esac
	done
	if [ "$LEFT" = 0 ] && is_user "derm-$SLUG"; then
		left "derm-$SLUG is a user, of this Mac or of a directory server, without derm's mark, so it may still be the agent account. Look at it (id derm-$SLUG)"
	fi
	if [ "$LEFT" = 1 ]; then
		echo "No command here takes a wall away while it is there. Once it is gone, run this again: it"
		echo "names the rest."
		exit 1
	fi

	if ! there "$CRON_TABS"; then
		:
	elif tabs="$(ls -1 "$CRON_TABS" 2>&1)"; then
		for name in $(printf '%s\n' "$tabs" | derm_names); do
			if is_user "$name"; then continue; fi
			left "$CRON_TABS/$name is the crontab of a name that is no user here now: an agent account that is gone, or a user of a directory server that does not answer. Look at it before you remove it"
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
			elif [ "$name" = "derm-$SLUG" ]; then
				left "$f names $name, which is no user here" "sed -i '' '/^$name\$/d' $f"
			else
				left "$f names $name, which is no user here now: an agent account that is gone, or a user of a directory server that does not answer. If it was derm's, run this with --account ${name#derm-}"
			fi
		done
	done
	if there "$SSHD_DROPIN"; then
		left "$SSHD_DROPIN, derm's SSH rule, is there" "rm $SSHD_DROPIN"
	fi
	if said="$(launchctl print "system/$PF_LABEL" 2>&1)"; then
		left "derm's LaunchDaemon is loaded" "launchctl bootout system/$PF_LABEL"
	else
		case "$said" in
		*"Could not find service"*) ;; # launchd's words for one that is not loaded
		*) left "launchctl could not be asked whether derm's LaunchDaemon is loaded ($said)" ;;
		esac
	fi
	if there "$PF_PLIST"; then
		left "$PF_PLIST, derm's LaunchDaemon, is there" "rm $PF_PLIST"
	fi
	# The rules, without pfctl's two lines on ALTQ. For an anchor that is not there
	# it has its own words, whatever it exits with (EINVAL, xnu pf_ioctl.c:2964).
	code=0
	said="$(pfctl -a "$PF_ANCHOR" -s rules 2>&1)" || code=$?
	said="$(printf '%s\n' "$said" | grep -v ALTQ)" || true
	case "$code:$said" in
	0: | *"pfctl: DIOCGETRULES: Invalid argument"*) ;;
	[!0]* | *pfctl:*) left "pfctl could not be asked for derm's pf rules (exit $code: $said)" ;;
	*) left "derm's pf rules are loaded" "pfctl -a $PF_ANCHOR -F all" ;;
	esac
	if there "$SUDOERS_D" && ! said="$(ls "$SUDOERS_D" 2>&1)"; then
		left "$SUDOERS_D could not be read, so derm's sudoers rule may be in it ($said)"
	fi
	for f in "$SUDOERS_D"/derm-*; do
		there "$f" || continue
		shown="$(printf %s "$f" | LC_ALL=C tr -c 'A-Za-z0-9._/-' '?')"
		if ! text="$(cat "$f")"; then
			left "$shown could not be read (above): it may be derm's sudoers rule"
			continue
		fi
		case "$text" in *"$ROOT_HELPER"*) ;; *) continue ;; esac # another program's
		# derm's own is a file for a person's plain login name, and its whole text.
		who="${f##*/derm-}"
		case "$who" in root | [!a-z_]* | *[!a-z0-9_-]*) who="" ;; esac
		if [ -n "$who" ] && [ "${#who}" -le 32 ] && [ ! -L "$f" ] && [ "$text" = "$(sudoers_rule "$who")" ]; then
			left "$f, derm's sudoers rule, is there" "rm $f"
		else
			left "$shown names derm's root helper, but it is not the rule derm writes. Look at it, and take out only what is derm's"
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
# As Linux's undo, in the same words: removing the account deletes its sign-in
# files, which signs nothing out at the vendor.
echo "Its sign-ins stay live at the vendor: removing the account only deletes their files. Sign them out first, from your own terminal: derm agents logout claude-code --account $SLUG, and derm agents logout codex --account $SLUG. Claude Code's logout asks Anthropic to revoke the sign-in but does not report a failed revoke, so look for it in claude.ai's settings (https://claude.ai/settings/account, \"Where you're logged in\"; if it is not listed there, Settings > Claude Code) too. Codex's logout asks OpenAI to revoke the sign-in but does not report a failed revoke, so look for it in ChatGPT's own settings (Security and login, Active sessions; OpenAI's list may not show a Codex sign-in) too."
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
