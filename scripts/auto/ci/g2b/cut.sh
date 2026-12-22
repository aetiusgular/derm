#!/bin/bash
# G2b stage 1, B2: cuts the blocks g2b-mac.sh runs out of CI's own scripts, so
# the checks a Mac runs are the lines CI runs and not a copy of them. A block
# is what stands between "# g2b-mac: begin <name>" and "# g2b-mac: end <name>".
# Only what is named here goes into the bundle: the rest of root-macos-chat.sh
# and root-macos.sh (the mutation rounds, the device-wide managed plist, the
# planted crontab and at jobs, Codex's block, the undo) never reaches a Mac.
#
#   cut.sh <root-macos-chat.sh> <root-macos.sh> <folder that does not exist>
#
# It fails, and leaves no folder, on a block that is missing, there twice, not
# closed or empty, on a mark that is not listed here, and on a line that has no
# place on a person's Mac. Written for /bin/bash 3.2 and BSD tools.
set -u
export LC_ALL=C
CHAT_BLOCKS="chat links bridge l-d l-a-refusals l-a-zsh real-claude l-f redirects bridges-gone"
ROOT_BLOCKS="harness-copies login-folder sweep sweep-log"
# What no block may hold: writing the switch file's path, the device-wide
# plist, managed preferences by dscl, cron and at, installs, undos and the
# password policy. A block may name $SWITCH: g2b-mac.sh points it at a path
# nothing can be written at.
NEVER='walls-off|Managed Preferences|mcxset|mcxrefresh|dscl.* -(create|delete|append|merge|change|passwd)|dseditgroup|defaults (write|delete)|systemsetup|cron\.(deny|allow)|/lib/cron|/var/at|install\.sh"|uninstall|deleteUser|addUser|pwpolicy|pfctl|launchctl|visudo|csrutil'
die() {
	echo "cut.sh: $*" >&2
	[ -n "${made:-}" ] && rm -rf "$made"
	exit 1
}
made=""
[ $# = 3 ] || die "usage: cut.sh <root-macos-chat.sh> <root-macos.sh> <new folder>"
mkdir "$3" || die "could not make $3"
made="$3"
cut_from() { # $1 the script; the rest: its blocks
	local from="$1" n b e want have
	shift
	want=$#
	for n in "$@"; do
		b="$(grep -cE "^[[:space:]]*# g2b-mac: begin $n\$" "$from")"
		e="$(grep -cE "^[[:space:]]*# g2b-mac: end $n\$" "$from")"
		[ "$b" = 1 ] && [ "$e" = 1 ] || die "$from: the block $n begins $b times and ends $e times, not once each"
		# awk exits 1 when the end stands before the beginning.
		awk -v b="# g2b-mac: begin $n" -v e="# g2b-mac: end $n" '
			{ m = $0; sub(/^[[:space:]]+/, "", m) }
			m == b { on = 1; next }
			m == e { exit !on }
			on { print }' "$from" >"$made/$n.sh" || die "$from: the block $n ends before it begins"
		grep -q '[^[:space:]]' "$made/$n.sh" || die "$from: the block $n is empty"
		grep -q '# g2b-mac:' "$made/$n.sh" && die "$from: the block $n holds another block's mark"
		grep -vE '^[[:space:]]*#' "$made/$n.sh" | grep -nE "$NEVER" >&2 && die "$from: the block $n holds a line that never runs on a person's Mac"
		/bin/bash -n "$made/$n.sh" || die "$from: the block $n does not parse alone"
	done
	have="$(grep -cE '# g2b-mac: (begin|end) ' "$from")"
	[ "$have" = $((want * 2)) ] || die "$from: $have marks, not the $((want * 2)) of its listed blocks"
}
# shellcheck disable=SC2086 # the names, one word each, on purpose
cut_from "$1" $CHAT_BLOCKS
# shellcheck disable=SC2086
cut_from "$2" $ROOT_BLOCKS
