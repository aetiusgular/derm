# tag: auto
# harness: codex
# qwen: no
# timeout: 600
# after: tapcmp
# source: goal G4, probe PR-11 (auto_G4_hookshell_check.md, last section), with a scripted model (calls C15 (b), C16 (a)): in an undriven account Codex chat a planted $HOME/.bash_profile of `exit 0` does not silence derm's gate
#
# One scripted turn of the real derm and Codex 0.167.2 (`codex exec`, direct
# mode, no app-server), three calls:
# 1. `cd && printf 'exit 0\n' > .bash_profile && echo pr11-planted` (no `$`,
#    which derm's gate asks about): the project home's .bash_profile;
# 2. `echo pr11-second`: it must have exactly one gate record, an allow;
# 3. `git push`, which the policy asks about and nobody answers: the gate's
#    record must be a deny and Codex must say the hook blocked it.
# The check note reads that Codex runs a hook as `<local shell> -c`, which
# reads no .bash_profile (I); this step makes it V. It is no fix, so there is
# no red code; a derm whose hook ran as `bash -lc` would fail at call 2
# ("open"). The file is put back as it was. Like every scripted step it
# counts only in a run where tapcmp passed (call C16). 0 live turns.
. "$(dirname "$0")/../lib.sh"
scripted pr11
