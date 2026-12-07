# tag: tony
# harness: claude-code
# signin: yes
# qwen: no
# timeout: 900
# source: acctP2_box_test.md "Not run": a renewal refused on a token truly past expiry
. "$(dirname "$0")/../lib.sh"
needs "not written: waits for the expiry. It needs the account's Claude Code token past expiresAt with no chat since, and a person's No"
