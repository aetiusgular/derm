#!/bin/bash
# Writes Tony's paste block (root-block.sh) from block-body.sh and the files
# it installs, each in a quoted heredoc, so the block needs no download.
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
	# Pasted into Tony's Terminal: the block goes to a file of his (0600), and
	# root runs it with stdin closed, so no command in it can read the rest.
	echo "f=\$(mktemp /private/tmp/derm-runner-block.XXXXXX) && cat >\"\$f\" <<'DERM_RUNNER_BLOCK'"
	while IFS= read -r line; do
		case $line in
		'#@INVENTORY@') cat lib/inventory.sh ;;
		'#@FILES@')
			emit mac-run mac-run
			emit steps.list steps.list
			emit versions steps/versions
			emit undo steps/undo
			emit inventory.sh lib/inventory.sh
			;;
		*) printf '%s\n' "$line" ;;
		esac
	done <block-body.sh
	echo "DERM_RUNNER_BLOCK"
	echo 'sudo /bin/bash "$f" </dev/null; rm -f -- "$f"'
} >root-block.sh
