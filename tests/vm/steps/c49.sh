# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 900
# source: call C49, Tony, 12 Dec 2026: "rely on C47's start check, no cover. Show me a run where the leftover file is planted during a chat and the next Codex start on that account is refused."
#
# By name only, never in ORDER. 0 live turns: a scripted model, on a derm with
# C47 (b84a8f66). Queue it after tapcmp in the same request, since no untapped
# step counts without tapcmp's pass (C16). While a chat in P waits in its own
# call, the step writes a .env in P's Codex home as the account, from outside
# the chat. Other writers: a chat's tool commands are refused (n1 Part B), a
# program that drives Codex is refused by C47, and Codex's own patch tool is
# stopped only by derm's gate, which lets a call through if the hook fails or
# times out (case 70). C47's start check catches a file from any of them. The next
# start in P must be refused with derm's line and run nothing; a chat in Q
# starts; once the account removes the file, P starts again.
. "$(dirname "$0")/../lib.sh"
scripted c49
