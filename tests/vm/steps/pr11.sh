# tag: auto
# harness: codex
# qwen: no
# timeout: 600
# after: tapcmp
# source: goal G4, probe PR-11 (auto_G4_hookshell_check.md, last section), with a scripted model (calls C15 (b), C16 (a)): in an undriven account Codex chat a planted $HOME/.bash_profile of `exit 0` does not silence derm's gate
#
# One scripted turn of the real derm and Codex 0.167.2 (`codex exec`, direct
# mode, no app-server), three calls:
# 1. `cd && echo exit 0 > .bash_profile && echo pr11-planted` (no `$` and no
#    backslash, which derm's matcher asks about: r-20261214-0807 asked about
#    the earlier `printf 'exit 0\n'`): the project home's .bash_profile;
# 2. `echo pr11-second`: it must have exactly one gate record, an allow;
# 3. `touch pr11-denied`, which the step's deny rule refuses: the gate's
#    record must be that rule's deny, Codex must say the hook blocked it, and
#    <pa>/pr11-denied must not exist (L4 of the steps' review; it was
#    `git push`, which rested on nobody answering an ask).
# The check note reads that Codex runs a hook as `<local shell> -c`, which
# reads no .bash_profile (I); this step makes it V. It is no fix, so there is
# no red code; a derm whose hook ran as `bash -lc` would fail at call 2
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
