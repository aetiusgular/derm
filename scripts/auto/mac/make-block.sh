#!/bin/bash
# Writes Tony's paste block (root-block.sh) from block-body.sh and the files
# it installs, each in a quoted heredoc, so the block needs no download.
# The block's own text must not hold the line DERM_RUNNER_BLOCK.
# test_mac_runner.py holds root-block.sh equal to a fresh run of this.
set -euo pipefail
cd "$(dirname "$0")"
emit() { # <name in the block's temp folder> <file>
	if grep -q '^DERM_EOF$' "$2"; then
		echo "$2 holds the heredoc's end word" >&2
		exit 1
	fi
	printf "cat >\"\$t/%s\" <<'DERM_EOF'\n" "$1"
	cat "$2"
	printf 'DERM_EOF\n'
}
{
	# Pasted into Tony's Terminal: a shell function holds the body in a
	# quoted heredoc, and root's bash gets the body as one argument. No file
	# of Tony's is ever run as root (review M-1), and no heredoc sits inside
	# $( ), which bash 3.2 cannot parse (review C-1). A paste cut off before
	# the function's closing brace defines nothing and runs nothing.
	if grep -q '^DERM_RUNNER_BLOCK$' block-body.sh mac-run steps.list steps/versions steps/undo steps/macinfo steps/g2a-bridge \
		steps/g2a-bridge-result g2a-bridge.pin lib/inventory.sh; then
		echo "a source holds the block's end word" >&2
		exit 1
	fi
	echo "derm_runner_block() {"
	# Full paths, so an interactive shell's aliases change nothing (review R-6).
	echo "/bin/cat <<'DERM_RUNNER_BLOCK'"
	while IFS= read -r line; do
		case $line in
		'#@INVENTORY@') cat lib/inventory.sh ;;
		# The pin's commit, so the block can stop on a placeholder before step 1.
		'#@PINCOMMIT@') printf "PIN_COMMIT='%s'\n" "$(sed -n 's/^commit \([0-9a-f]\{40\}\)$/\1/p' g2a-bridge.pin)" ;;
		'#@FILES@')
			emit mac-run mac-run
			emit steps.list steps.list
			emit versions steps/versions
			emit undo steps/undo
			emit macinfo steps/macinfo
			emit g2a-bridge steps/g2a-bridge
			emit g2a-bridge-result steps/g2a-bridge-result
			emit g2a-bridge.pin g2a-bridge.pin
			emit inventory.sh lib/inventory.sh
			;;
		*) printf '%s\n' "$line" ;;
		esac
	done <block-body.sh
	echo "DERM_RUNNER_BLOCK"
	echo "}"
	echo 'b=$(derm_runner_block) && [ -n "$b" ] && /usr/bin/sudo /bin/bash -c "$b" </dev/null; unset -f derm_runner_block; unset b'
} >root-block.sh
