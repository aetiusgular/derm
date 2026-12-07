# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 600
# source: auto_A3_r7.md R7-F1: r12 in a project Codex does not trust yet, with a scripted model
#
# The first chat: the server is off by derm's line and root sees no probe.
# Codex trusts the project by itself in that turn. The second chat, by that
# trust: the server runs routed and is refused the store. Red on 624b7a7,
# which let it read the store (r-20261206-1746).
. "$(dirname "$0")/../lib.sh"
scripted r12u
