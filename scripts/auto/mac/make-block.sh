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
	# Pasted into Tony's Terminal: the body goes to root's bash as one
	# argument, made by the shell from the quoted heredoc; no file of
	# Tony's is ever run as root (review M-1).
	if grep -q '^DERM_RUNNER_BLOCK$' block-body.sh mac-run steps.list steps/versions steps/undo steps/macinfo lib/inventory.sh; then
		echo "a source holds the block's end word" >&2
		exit 1
	fi
	echo "sudo /bin/bash -c \"\$(cat <<'DERM_RUNNER_BLOCK'"
	while IFS= read -r line; do
		case $line in
		'#@INVENTORY@') cat lib/inventory.sh ;;
		'#@FILES@')
			emit mac-run mac-run
			emit steps.list steps.list
			emit versions steps/versions
			emit undo steps/undo
			emit macinfo steps/macinfo
			emit inventory.sh lib/inventory.sh
			;;
		*) printf '%s\n' "$line" ;;
		esac
	done <block-body.sh
	echo "DERM_RUNNER_BLOCK"
	echo ')" </dev/null'
} >root-block.sh
