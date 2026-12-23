#!/bin/bash
# Undoes install.sh --account for one account (derm, lane L2). Run as root.
#
#   sudo packaging/linux/agent-user/uninstall.sh --account <slug> [--keep-home] [--dry-run] [--yes]
#
# Each step is printed first. In order: the sudoers rule (so nothing new
# starts as the account), the account's processes, its uid in the
# registered projects' access lists, its entry in
# /etc/derm/agents.json, the table (written again without the account's uid,
# or deleted with the unit, the nftables drop-in and the marker when it was
# the last), its policy files in /etc/derm/policy, the user
# and its home (the harnesses' logins in signin/ and every project's folders
# go with it unless --keep-home), the group derm-agents with the last
# account, and, with the last account, TIOCSTI as it was before the install,
# the helper, and this undo's own copy. The user is removed only if
# install.sh made it. Runs on a half-installed account too.
#
# Run the copy the install keeps where only root writes, as the install's
# undo line says: sudo /usr/local/libexec/derm/agent-user/uninstall.sh
# --account <slug>. That copy checks itself against the sha256 the install
# recorded before it changes anything (review AI-8).

set -euo pipefail
umask 022
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PY=/usr/bin/python3
NFT=/usr/sbin/nft
HELPER=/usr/local/lib/derm/agents.py
UNINSTALLER=/usr/local/libexec/derm/agent-user
ANCHOR=/etc/derm/agents.json
RULES=/etc/derm/agents.nft
UNIT=/etc/systemd/system/derm-agents-nft.service
DROPIN=/etc/systemd/system/nftables.service.d/derm-agents.conf
MARKER=/run/derm/agents-nft.loaded
GROUP=derm-agents
HOMES=/var/lib/derm/agents

SLUG=""
KEEP=0
DRY=0
YES=0

die() { echo "uninstall.sh: $*" >&2; exit 1; }
say() { echo "== $*"; }
run() {
	printf '   $'; printf ' %q' "$@"; printf '\n'
	if [ "$DRY" = 0 ]; then "$@"; fi
}

while [ $# -gt 0 ]; do
	case "$1" in
		--account) SLUG="${2-}"; shift 2 || die "--account needs a slug" ;;
		--keep-home) KEEP=1; shift ;;
		--dry-run) DRY=1; shift ;;
		--yes) YES=1; shift ;;
		-h|--help) sed -n '2,20p' "$0"; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done
[ -x "$PY" ] || die "$PY is not installed"
if [ -f "$HELPER" ]; then A=("$PY" -I "$HELPER"); else A=("$PY" -I "$HERE/accounts.py"); fi
# Root's copy runs only as the install recorded it: every folder to it
# root's alone, each file the sha256 in /etc/derm/uninstall.sha256.
if [ "$HERE" = "$UNINSTALLER" ]; then
	"${A[@]}" verify-uninstaller || die "this copy is not what the install recorded; nothing changed. Write the package out again (derm agents installer <folder>) and run its uninstall.sh"
fi
# The same rule as install.sh: 1 to 15 of a-z, 0-9 and -, and never a slug
# that would name wave 5's derm-agent user or the group (accounts.py).
"${A[@]}" valid-slug "$SLUG" || die "--account '$SLUG' refused"
if [ "$DRY" = 0 ] && [ "$(id -u)" != 0 ]; then die "run as root (or with --dry-run)"; fi

ACCOUNT="derm-$SLUG"
COMMENT="derm agent $SLUG"
SUDOERS="/etc/sudoers.d/derm-$SLUG"

echo "This removes the agent account $ACCOUNT$([ "$KEEP" = 1 ] && echo ", keeping its home") (derm)."
# Step S7 (box test Look out for 43): removing the account deletes its
# sign-in files, which signs nothing out at the vendor.
echo "Its sign-ins stay live at the vendor: removing the account only deletes their files. Sign them out first, from your own terminal: derm agents logout claude-code --account $SLUG, and derm agents logout codex --account $SLUG. Claude Code's logout asks Anthropic to revoke the sign-in but does not report a failed revoke, so look for it in claude.ai's settings (https://claude.ai/settings/account, \"Where you're logged in\"; if it is not listed there, Settings > Claude Code) too. Codex's logout asks OpenAI to revoke the sign-in but does not report a failed revoke, so look for it in ChatGPT's own settings (Security and login, Active sessions; OpenAI's list may not show a Codex sign-in) too."
[ "$DRY" = 1 ] && echo "(dry run: nothing changes)"
if [ "$DRY" = 0 ] && [ "$YES" = 0 ]; then
	read -r -p "Go ahead? [y/N] " answer
	[ "$answer" = y ] || [ "$answer" = Y ] || die "stopped; nothing changed"
fi

# SBT-6 (S box test): each person whose bridges the install made, read now
# (step 4 removes their tmpfiles file), for their project registry: a
# project folder they gave the accounts' group keeps its number after
# groupdel, and a group made later with that number would reach it.
REGS=()
for f in /etc/tmpfiles.d/derm-accounts-*.conf; do
	[ -e "$f" ] || continue
	owner="${f##*/derm-accounts-}"; owner="${owner%.conf}"
	case "$owner" in ''|*[!a-z0-9_.-]*) continue ;; esac
	ohome="$(getent passwd "$owner" | cut -d: -f6)" || continue
	[ -n "$ohome" ] && REGS+=("$ohome/.derm/projects.json")
done

OURS=0
AUID=""
if getent passwd "$ACCOUNT" >/dev/null; then
	comment="$(getent passwd "$ACCOUNT" | cut -d: -f5)"
	[ "$comment" = "$COMMENT" ] || die "$ACCOUNT was not made by install.sh (comment '$comment'); nothing removed"
	OURS=1
	# Step A4: read now, before step 5's userdel; an access-list entry keeps
	# this number after it (note CG section 4).
	AUID="$(getent passwd "$ACCOUNT" | cut -d: -f3)"
fi
# Review RA4-6: a run that stopped after step 3 or step 5 has lost the
# user and its entry in $ANCHOR, so step 2b keeps the uid, and the
# registries it reads, in a file only root writes until its take-back is
# done; a later run reads it back.
STASH="/etc/derm/uninstall-$SLUG.uid"
LIVE="$AUID"
KEPT=""
if [ -z "$AUID" ]; then AUID="$("${A[@]}" anchor-uid "$SLUG" 2>/dev/null || true)"; fi
if [ -f "$STASH" ] && [ ! -L "$STASH" ]; then
	KEPT="$(head -n 1 "$STASH")"
	while IFS= read -r r; do
		case "$r" in /*) REGS+=("$r") ;; esac
	done < <(tail -n +2 "$STASH")
fi
case "$AUID" in ''|0|*[!0-9]*) AUID="" ;; esac
# Review RA4b-1: the uids to take back. The live account's own (made by
# install.sh, checked above), and a number read back from agents.json or
# from $STASH, which was the account's but has had no user since step 5:
# useradd may have given it again since (note CG run U3), so it is taken
# back only while no user holds it. One a live account holds now, someone
# other than the one recorded, is skipped and named, and $STASH keeps it.
# A slug made again since a run that stopped has its new uid live and the
# old one in $STASH: both are taken back, and $STASH keeps what is left.
TAKE=()
HELD=()
[ -n "$LIVE" ] && TAKE+=("$LIVE")
read -r -a KEPTS <<<"$KEPT" || true
SEEN="$LIVE"
for u in "$AUID" "${KEPTS[@]}"; do
	case "$u" in ''|0|*[!0-9]*) continue ;; esac
	case " $SEEN " in *" $u "*) continue ;; esac
	SEEN="$SEEN $u"
	if [ "$u" != "$LIVE" ] && who="$(getent passwd "$u" | cut -d: -f1)" && [ -n "$who" ]; then
		HELD+=("$u:$who")
	else
		TAKE+=("$u")
	fi
done
[ -n "$AUID" ] || AUID="${TAKE[0]-}"
case " ${TAKE[*]} " in *" $AUID "*) ;; *) AUID="${TAKE[0]-}" ;; esac
UIDARG=()
[ -n "$AUID" ] && UIDARG=(--uid "$AUID")

say "1. $SUDOERS"
run rm -f "$SUDOERS"

say "2. the processes of $ACCOUNT"
if [ "$OURS" = 1 ]; then
	run pkill -KILL -u "$ACCOUNT" || true
	if [ "$DRY" = 0 ]; then
		for _ in 1 2 3 4 5 6 7 8 9 10; do pgrep -u "$ACCOUNT" >/dev/null || break; sleep 0.2; done
		! pgrep -u "$ACCOUNT" >/dev/null || die "$ACCOUNT still has processes; nothing else removed"
	fi
else
	echo "   no user $ACCOUNT"
fi

# Step A4, Tony's call C-1 (a) (review RA4-6): the account's entries in the
# registered projects' access lists are taken back here, by number, while
# the number is known and with the account's processes gone. The helper
# opens every part with no link followed and writes through the held inode
# (accounts.py acl-takeback); it takes only entries naming this uid and
# widens nothing.
# Keeps, in $STASH, the uids not yet taken back (first line) and the
# registries; removes it when none is left.
stash() {
	[ -d /etc/derm ] && [ ! -L /etc/derm ] || return 1
	if [ -z "$1" ]; then rm -f "$STASH"; return 0; fi
	(umask 077; { echo "$1"; printf '%s\n' "${REGS[@]}"; } >"$STASH.new" && mv -f "$STASH.new" "$STASH")
}
say "2b. the access lists in the registered projects that name $ACCOUNT's uid${TAKE[*]:+ ${TAKE[*]}}"
# Review F4 (A2 round 2): a uid held now by another user carries what
# $ACCOUNT was given: rwx (and its default) on each registered project and
# what it holds, and search on the folders above. Each path is named, with
# the line that takes it off; none is taken off here, as some may be the
# new user's own.
for h in "${HELD[@]}"; do
	u="${h%%:*}" who="${h#*:}"
	echo "   uid $u was $ACCOUNT's, and the user $who has it now (useradd gave it again after $ACCOUNT was removed). $who can reach what $ACCOUNT was given, by number: rwx on the registered projects and what they hold, and search on the folders above them. Not taken back, as some of these entries may be $who's own; $STASH keeps the uid."
	named="$("${A[@]}" acl-takeback "$u" --dry-run "${REGS[@]}" 2>&1)" || true
	if [ -n "$named" ]; then
		echo "   the access lists that name uid $u ($who now):"
		printf '%s\n' "$named" | while IFS= read -r l; do echo "     $l"; done
		echo "   take $ACCOUNT's entries off each once you know they are not $who's: sudo setfacl -x u:$u,d:u:$u <folder> (sudo setfacl -R -P -x u:$u <folder> for what it holds), then remove $STASH"
	else
		echo "   no registered project's list names uid $u now"
	fi
done
PEND=""
for h in "${HELD[@]}"; do PEND="${PEND:+$PEND }${h%%:*}"; done
if [ "${#TAKE[@]}" = 0 ]; then
	[ "${#HELD[@]}" -gt 0 ] || echo "   its uid is not known (no user $ACCOUNT, no entry in $ANCHOR, no $STASH): nothing taken back"
	# Review L3 (A2 round 2): a uid read from $ANCHOR that a user holds now
	# is kept even when no $STASH was there before: step 3 removes its
	# entry, and nothing else would know the number.
	if [ "${#HELD[@]}" -gt 0 ] && [ "$DRY" = 0 ]; then
		stash "$PEND" || echo "   could not keep the uid in $STASH; a later run will not know it"
	fi
elif [ "$DRY" = 1 ]; then
	for AUID in "${TAKE[@]}"; do
		tb="$("${A[@]}" acl-takeback "$AUID" --dry-run "${REGS[@]}" 2>&1)" || true
		[ -n "$tb" ] && printf '%s\n' "$tb" | while IFS= read -r l; do echo "   $l"; done
	done
	echo "   (dry run: taken off nothing)"
else
	stash "$(printf '%s ' "${TAKE[@]}" $PEND | sed 's/ $//')" ||
		echo "   could not keep the uid in $STASH; a run stopped after step 5 will not know it"
	for AUID in "${TAKE[@]}"; do
		if tb="$("${A[@]}" acl-takeback "$AUID" "${REGS[@]}" 2>&1)"; then :; else
			PEND="${PEND:+$PEND }$AUID"
			echo "   not every list was changed for uid $AUID; step 6 names what is left, and running this again tries again:"
		fi
		if [ -n "$tb" ]; then printf '%s\n' "$tb" | while IFS= read -r l; do echo "   $l"; done; else echo "   none named uid $AUID"; fi
	done
	stash "$PEND" || true
fi
AUID="${UIDARG[1]-}"

say "3. the entry for $ACCOUNT in $ANCHOR"
LEFT=0
if [ -e "$ANCHOR" ] || [ -L "$ANCHOR" ]; then
	if [ "$DRY" = 0 ]; then
		LEFT="$("${A[@]}" remove "$SLUG")" || die "fix $ANCHOR by hand first; the sudoers rule is gone, the rest stays"
	else
		LEFT="$("${A[@]}" anchor-names | grep -vxc -- "$ACCOUNT" || true)"
	fi
fi
echo "   accounts left: $LEFT"

say "4. the table inet derm_agents"
if [ "$LEFT" -gt 0 ]; then
	if [ "$DRY" = 0 ]; then
		tmp="$(mktemp /etc/derm/.agents.nft.XXXXXX)"
		"${A[@]}" render >"$tmp"
		"$NFT" -c -f "$tmp" || { rm -f "$tmp"; die "nft refused the table; the old one stays loaded"; }
		chmod 0644 "$tmp"
		mv -f "$tmp" "$RULES"
		run "$NFT" -f "$RULES"
		"${A[@]}" marker
	else
		echo "   written again without $ACCOUNT's uid, and loaded"
	fi
else
	if [ -d /run/systemd/system ] && [ -f "$UNIT" ]; then
		run systemctl disable --now derm-agents-nft.service || true
	fi
	if [ -x "$NFT" ]; then
		if [ "$DRY" = 1 ] || "$NFT" list table inet derm_agents >/dev/null 2>&1; then
			run "$NFT" delete table inet derm_agents
		fi
	fi
	# BT2-6: the drop-in on nftables.service, and its folder when nothing
	# else is in it.
	run rm -f "$RULES" "$UNIT" "$DROPIN" "$MARKER"
	# Review F6R-8: an empty folder has no effect on nftables.service, so
	# one that was there before the install goes too.
	if [ "$DRY" = 0 ]; then rmdir "${DROPIN%/*}" 2>/dev/null || true; else echo "   rmdir ${DROPIN%/*} if it is empty"; fi
	# The bridges' base (install-account.sh step 9). /run/derm-agent/<uid>
	# is left: it is empty between chats, gone at the next boot, and wave 5's
	# --owner form may use the same folder.
	for f in /etc/tmpfiles.d/derm-accounts-*.conf; do
		[ -e "$f" ] && run rm -f "$f"
	done
	if [ -d /run/systemd/system ]; then run systemctl daemon-reload; fi
fi

# Step P (lane PC's request R4): the account's own audit rules. Found by
# the account the file's header names ("## The agent account derm-<slug>
# (uid N)", derm-audit-feed rules --account), not by the uid the user has
# now: a user already gone, or a uid given again, would leave the file to
# audit a later user under derm's rules (security review PI-S7).
audit_files=()
for f in /etc/audit/rules.d/50-derm-*.rules; do
	[ -f "$f" ] && [ ! -L "$f" ] || continue
	grep -qF -- "## The agent account $ACCOUNT (uid " "$f" && audit_files+=("$f")
done
if [ "${#audit_files[@]}" -gt 0 ]; then
	say "4b. ${audit_files[*]}"
	run rm -f "${audit_files[@]}"
	if [ -x /usr/sbin/augenrules ]; then run /usr/sbin/augenrules --load || true; fi
fi

POLICY=/etc/derm/policy
ETC=/etc
say "4c. $POLICY/$SLUG$([ "$LEFT" -gt 0 ] || echo ", and the empty folders of $ETC the install made for it")"
if [ "$DRY" = 1 ]; then
	echo "   rm of the account's two policy files and their folders"
else
	# step-4c: begin
	rm -f "$POLICY/$SLUG/claude-code/managed-settings.json" "$POLICY/$SLUG/codex/requirements.toml"
	for d in "$POLICY/$SLUG/claude-code" "$POLICY/$SLUG/codex" "$POLICY/$SLUG"; do
		[ ! -d "$d" ] || rmdir "$d" || echo "   kept: $d"
	done
	if [ "$LEFT" = 0 ]; then
		for d in "$ETC/claude-code" "$ETC/codex"; do
			grep -qxF -- "$d" "$POLICY/made" 2>/dev/null || continue
			[ ! -d "$d" ] || rmdir "$d" 2>/dev/null || echo "   kept: $d is not empty"
		done
		rm -f "$POLICY/made"
		[ ! -d "$POLICY" ] || rmdir "$POLICY" || echo "   kept: $POLICY"
	fi
	# step-4c: end
fi

say "5. the user $ACCOUNT$([ "$KEEP" = 0 ] && echo ", with its home, signin/ and projects/")"
if [ "$OURS" = 1 ]; then
	if [ "$KEEP" = 1 ]; then run userdel "$ACCOUNT"; else run userdel --remove "$ACCOUNT"; fi
else
	echo "   no user $ACCOUNT"
fi

# Review F4 (A2 round 2): every uid that was the account's, the ones
# taken back and the ones another user holds now, not only the first.
ALLU=("${TAKE[@]}")
for h in "${HELD[@]}"; do ALLU+=("${h%%:*}"); done
# Runs group-folders <gid|-> once per uid (once with none when no uid is
# known) and prints the paths named, each once; fails when any run did.
folders_naming() {
	local g="$1" rc=0 out u
	shift
	if [ "${#ALLU[@]}" = 0 ]; then
		"${A[@]}" group-folders "$g" "$@" 2>&1 || return 1
		return 0
	fi
	out=""
	for u in "${ALLU[@]}"; do
		out="$out$("${A[@]}" group-folders "$g" --uid "$u" "$@" 2>&1)"$'\n' || rc=1
	done
	printf '%s' "$out" | awk 'NF && !seen[$0]++'
	return "$rc"
}
say "6. the group $GROUP$([ "${#ALLU[@]}" -gt 0 ] && echo ", and access lists that name $ACCOUNT's uid ${ALLU[*]}")"
if [ "$LEFT" -gt 0 ]; then
	echo "   kept: $LEFT account(s) use it"
	# Step A4: the account's own entries in the registered projects' access
	# lists (derm project add's grant), named by number with the line that
	# takes each back; a user made later with one of these uids gets them.
	if [ "${#ALLU[@]}" -gt 0 ]; then
		if held="$(folders_naming - "${REGS[@]}")"; then :; else
			echo "   derm could not check every folder's access list for uid ${ALLU[*]}:"
		fi
		if [ -n "$held" ]; then
			echo "   these access lists still name uid ${ALLU[*]} (taken back where step 2b could, and not where another user holds the number now); as root:"
			printf '%s\n' "$held" | while IFS= read -r p; do echo "     $p"; done
		fi
	fi
elif getent group "$GROUP" >/dev/null; then
	gid="$(getent group "$GROUP" | cut -d: -f3)"
	users="$(getent passwd | awk -F: -v g="$gid" '$4 == g { print $1 }' | grep -vx -- "$ACCOUNT" || true)"
	members="$(getent group "$GROUP" | cut -d: -f4)"
	# Review P2R-13: a helper that fails keeps the group.
	# Step A4: with the account's uid, so a list that still names either
	# number keeps the group and is named with its setfacl -x line.
	if held="$(folders_naming "$gid" "${REGS[@]}")"; then checked=1; else checked=0; fi
	if [ -n "$users$members" ]; then
		echo "   kept: $users $members still use it"
	elif [ "$checked" = 0 ]; then
		echo "   kept: derm could not check which folders still have its id ($gid):"
		printf '%s\n' "$held" | while IFS= read -r p; do echo "     $p"; done
		echo "   check your project folders (find <folder> -gid $gid), give each another group, then remove the group: sudo groupdel $GROUP"
	elif [ -n "$held" ]; then
		echo "   kept: these folders still have its id ($gid)$([ "${#ALLU[@]}" -gt 0 ] && echo " or uid ${ALLU[*]} in an access list"), which a group or user made later with that id would get:"
		printf '%s\n' "$held" | while IFS= read -r p; do echo "     $p"; done
		echo "   give each another group (sudo chgrp <your group> <path>; for a folder's entries inside, the find line it names with -exec chgrp <your group> {} +), run each setfacl -x line named, then remove the group: sudo groupdel $GROUP"
	else
		run groupdel "$GROUP"
	fi
fi
if [ "$DRY" = 0 ] && [ "$KEEP" = 0 ]; then rmdir "$HOMES" /var/lib/derm 2>/dev/null || true; fi

# Last, so a step above that stops leaves the undo in place to run again.
say "7. with the last account: TIOCSTI as before, the helper, and this undo's copy"
if [ "$LEFT" -gt 0 ]; then
	echo "   kept: $LEFT account(s) left"
elif [ "$DRY" = 1 ]; then
	echo "   dev.tty.legacy_tiocsti back to $(cat /etc/derm/tiocsti.before 2>/dev/null || echo 'what it is (nothing recorded)'); rm $HELPER; rm -r $UNINSTALLER"
else
	before="$("${A[@]}" tiocsti-restore)" || die "TIOCSTI was not put back; set dev.tty.legacy_tiocsti by hand"
	case "$before" in
		kept) echo "   dev.tty.legacy_tiocsti: nothing recorded, left as it is" ;;
		*) echo "   dev.tty.legacy_tiocsti = $before, as before the install; /etc/sysctl.d/90-derm-agents.conf removed" ;;
	esac
	# This script may be the copy being removed: bash reads it from a file
	# it holds open, so the unlink does not cut it short.
	"${A[@]}" remove-uninstaller
	echo "   removed $UNINSTALLER and /etc/derm/uninstall.sha256"
	run rm -f "$HELPER"
	rmdir /usr/local/lib/derm /run/derm /etc/derm 2>/dev/null || true
fi
say "done"
