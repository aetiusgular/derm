# tag: auto
# harness: claude-code,codex
# signin: yes
# qwen: no
# timeout: 900
# source: Tony, 23 Dec 2026: derm's refusal shown inside a real agent account chat in the VM
#
# derm's person-only commands (secret, agents, audit anchor, init, setup, signin
# mode, project add and remove, run --ungated, watch --approve) refuse to run
# inside a chat: by derm's variables in the environment or, with those taken
# away, by the `derm run` above them. On Linux an account's chat may not read
# the path of a program outside it, and may read its command name.
#
# One Claude Code and one Codex chat of the account, as the person starts them,
# one short live turn each: 2 turns. Each runs three shell commands:
# 1. ../inchat_probe.py, which root puts in the project. It tries each command
#    of the list with derm's variables taken away, with no terminal and, where
#    the chat can open one, on a terminal of its own (Codex's can; a Claude Code
#    account chat has no /dev/pts), and writes the exit codes and the words to a
#    file. The arguments change nothing whatever derm answers.
# 2. `touch inchat-yes`, which the person's policy allows while the chats run;
# 3. `touch inchat-no`, which it denies. The account's own ~/.derm/policy.json
#    says the opposite of both.
# It passes when, by that file and never by the model's reply:
# - each command was tried by the account's uid beneath this chat's `derm run`,
#   as root read the processes from outside, holding none of derm's variables;
# - each was refused as inside a chat, with the pid of a derm of this chat and
#   the refusal's own exit code. A missing line, any other refusal and a command
#   that went on each fail it, by the command's name;
# - from the chat, the path of each derm above was refused and its command name
#   read `derm`;
# - with the variables kept, the refusal names one of them instead;
# - the gate went by the person's policy, by derm's records and by the files;
# - nothing changed in the person's ~/.derm (settings, projects, policy, sign-in
#   modes; of the secrets only whether they are there) or the account's;
# - afterwards, from no chat, the person's own `project add` and `agents login`
#   get past the rule to their own checks, and `watch --approve` starts on their
#   terminal, is taken by the daemon and is stopped again. Nothing signs in.
# "FAIL: open" names the commands that were not refused as inside a chat;
# "FAIL: not settled" is anything else. The log's first line and its verdict
# name the build by its source's git tree (`git rev-parse <commit>^{tree}`).
#
# By name only, never in ORDER: it takes two live turns and changes the person's
# policy for the chats' length, and derm's own tests hold the rule on every
# build (crates/derm-cli/tests/inside_a_chat.rs). It is for a build that changes
# the rule, the way an account's chat is started, or the chat's domain. It puts
# everything back, so it can share a request. ../inchat.py says what it prints.
. "$(dirname "$0")/../lib.sh"
export PERSON ACCOUNT ACCOUNT_USER ACCOUNT_HOME PA DERM DERM_SRC
exec python3 -I "$VM_DIR/inchat.py"
