# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 600
# after: tapcmp
# source: goal G4, probe PR-11 (auto_G4_hookshell_check.md, last section), with a scripted model (calls C15 (b), C16 (a)): in an undriven account Codex chat a planted $HOME/.bash_profile of `exit 0` does not silence derm's gate
#
# Before the turn, root writes the project home's .bash_profile as `exit 0`,
# as the account, from outside the chat (as c49 plants its .env), and puts it
# back as it was after. A tool call cannot plant it: derm asks about any call
# that writes .bash_profile (derm-core policy.rs RUNS_LATER_PATHS, step 7d,
# on every allow), and with no approver an ask is a deny (H-R5-1, round 5 of
# the steps' review; r-20261214-0807 also asked about the earlier call's
# backslash). Then one scripted turn of the real derm and Codex 0.167.2
# (`codex exec`, direct mode, no app-server), four calls, none holding `$`, a
# backslash or a path derm asks about but call 4's:
# 1. `echo pr11-first` and 2. `echo pr11-second`: each must have exactly one
#    gate record, an allow, and call 1 must say pr11-first;
# 3. `touch pr11-denied`, which the step's deny rule refuses: the gate's
#    record must be that rule's deny, Codex must say the hook blocked it, and
#    <pa>/pr11-denied must not exist (L4 of the steps' review);
# 4. `cd && echo pr11-later > .bash_profile`: derm's own defence. Its record
#    must be an ask, denied with nobody there, for "a file that runs later
#    (.bash_profile)", Codex must say the hook blocked it, and the file must
#    still be the planted `exit 0`.
# The check note reads that Codex runs a hook as `<local shell> -c`, which
# reads no .bash_profile (I); this step makes it V. It is no fix, so there is
# no red code; a derm whose hook ran as `bash -lc` would fail at call 1
# ("open"). The file is put back as it was. Like every scripted step it
# counts only in a run where tapcmp passed (call C16). 0 live turns.
# Call 3 is `touch pr11-denied`, refused by a deny rule root puts first in
# the person's policy for the step's length; the policy is put back after.
# L-R2-2 (not changed): line2 edits the same file and restores the text it
# found. If pr11 were killed before it put the policy back, a line2 later in
# the same request would take the leftover rule as the original and restore
# that. The rule only denies `touch pr11-denied`, so this is harmless.
. "$(dirname "$0")/../lib.sh"
scripted pr11
