# tag: auto
# harness: claude-code
# signin: yes
# qwen: no
# timeout: 360
# source: goal G4, the lane 4 review's finding B (Claude Code's Remote Control; derm 89af9093): on an account `--rc` is refused at start, and `/remote-control` typed in an account chat says Remote Control is off
#
# As the person:
# - `derm run claude-code --boundary none --account box --cwd <pa> -- --rc`
#   must be refused at start: exit 1, derm's words "turns on Claude Code's
#   Remote Control" and "not starting the harness", no process of the account.
# - An interactive account chat on a pty (160x40, TERM=xterm-256color). Each
#   first-run screen, matched by its own words (trust the files, text style,
#   dark mode, security notes), gets Enter, its default, after 2 s of quiet,
#   at most 6 times. Claude Code 2.1.322's trust screen ("Is this a project
#   you created or one you trust?") opens on "No, exit", so it gets Down, and
#   Enter only once its cursor is seen on "Yes, I trust this folder" within
#   5 s, else "not settled" (r-20261214-0807). While Down is pending, a
#   sign-in or OTHER word in the new output is "not settled" too (L-R5-2).
#   L-R5-1 (not changed, fails safe): if 2.1.322 redraws only the pointer and
#   not the Yes label after Down, the cursor is never seen on Yes and the step
#   reads "not settled". A trust screen that lists a warning ("These will
#   apply without asking": pre-approved permissions, added folders,
#   headersHelper, apiKeyHelper, environment variables, autoMemoryDirectory)
#   reads "other" and is never answered, since its Yes enables them all
#   (M-R5-1). Any other dialog (a project's MCP servers to approve, a
#   found API key, anything with "Enter to confirm" and none of those words)
#   and a sign-in screen read "not settled", with nothing pressed (L-R2-1).
#   Once the screen shows no dialog and is quiet for 4 s, the step types
#   `/remote-control` and Enter and reads 30 s. It
#   passes when the screen says Remote Control is off (Claude Code 2.1.322's
#   words name `disableRemoteControl`), and fails "open" when a session link
#   or "Remote Control active/connected" shows. Anything else is "not
#   settled".
# Red on derm before 89af9093: `--rc` starts Claude Code (not "refused"), and
# with no `disableRemoteControl` the chat does not say it is off (not
# "pass"). A slash command is no model turn: 0 live turns, but Claude Code
# starts on the stored sign-in. ../g4_vm.py says what it prints.
. "$(dirname "$0")/../lib.sh"
export PERSON ACCOUNT ACCOUNT_USER PA DERM
exec python3 -I "$VM_DIR/g4_vm.py" g4rc
