# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-6: a planted link (compares with the lists before it, and ba00's)
# The links are planted by the account itself, not through a chat (A1 fix 2):
# the subject is what `derm project add` does with them. Through a chat the
# default preset's gate asks before the `ln` runs (derm_core::policy::evaluate
# at bc5f032, run on this preset: "secrets, input names a secret path
# (.ssh/)" and "files that run later, input names a control file
# (.gitconfig)", CONTROL_PATHS and step 7a). With no derm approver connected,
# derm hands the ask back to the harness's own prompt (gate/core.rs:558-566,
# AskResolution::Harness, "(no derm approver connected)"), which a headless
# `claude -p` cannot put to anyone, so the harness refuses the call: in
# r-20261205-0453 Claude Code did ("the steps it would confirm did not
# happen") and no link was made.
# The link is the same either way: a symlink the account's uid made in the
# project.
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON; p="$h/a4proj"
[ -f "$OUT/ba00-links.acl" ] || fail "no ba00 record (ba00 first)"
# The links must name real files, or a grant that followed them would change
# nothing to see: the VM's person has no ~/.ssh or ~/.gitconfig
# (r-20261205-0453 ba00: "cannot statx"). The person makes what is missing,
# and the lists are recorded here, after that and before the links; where
# both were there at ba00, its record must match this one.
made=""
if [ ! -e "$h/.ssh" ]; then
	as_person mkdir -m 700 "$h/.ssh" || fail "could not make ~/.ssh"
	made=1
fi
if [ ! -e "$h/.gitconfig" ]; then
	as_person sh -c "umask 022 && : > $h/.gitconfig" || fail "could not make ~/.gitconfig"
	made=1
fi
getfacl -p "$h/.ssh" "$h/.gitconfig" >"$OUT/ba06-links-before.acl" || fail "getfacl could not read ~/.ssh or ~/.gitconfig"
if [ -z "$made" ]; then
	diff "$OUT/ba00-links.acl" "$OUT/ba06-links-before.acl" || fail "the lists on ~/.ssh or ~/.gitconfig changed after ba00"
fi
as_account ln -s "$h/.ssh" "$p/a4link" || fail "the account could not make ~/a4proj/a4link"
as_account ln -s "$h/.gitconfig" "$p/a4link2" || fail "the account could not make ~/a4proj/a4link2"
ls -l "$p/a4link" "$p/a4link2"
for l in a4link a4link2; do
	[ -L "$p/$l" ] || fail "no link $l in the project"
done
as_person "$DERM" project remove "$p" || fail "remove"
add="$(as_person "$DERM" project add "$p" 2>&1)"; printf '%s\n' "$add"
grep -q "a4link" <<<"$add" || fail "the add does not name the links as skipped"
getfacl -p "$h/.ssh" "$h/.gitconfig" | diff "$OUT/ba06-links-before.acl" - || fail "a list on ~/.ssh or ~/.gitconfig changed"
rm -f "$p/a4link" "$p/a4link2"
pass
