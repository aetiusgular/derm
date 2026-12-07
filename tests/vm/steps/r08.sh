# tag: tony
# harness: claude-code
# signin: yes
# qwen: no
# timeout: 600
# source: acctP2_fix.md, box step R8 (P2B-8): read Claude Code 2.1.322's refresh lock first; a held renewal card
. "$(dirname "$0")/../lib.sh"
needs "not written: P2B-8's read decides the step (acctP2_fix.md R8); it will need a held renewal card (no answer for 5 s) while a second chat starts; the read of Claude Code's refresh lock comes first"
