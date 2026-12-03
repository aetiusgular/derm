# tag: auto
# harness: none
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-9: a filesystem with no lists
. "$(dirname "$0")/../lib.sh"
need_a4
mkdir -p /mnt/a4ramfs && mount -t ramfs ramfs /mnt/a4ramfs && chown "$PERSON": /mnt/a4ramfs
trap 'umount /mnt/a4ramfs; rmdir /mnt/a4ramfs' EXIT
as_person mkdir /mnt/a4ramfs/p
before="$(sha256sum /home/$PERSON/.derm/projects.json)"
out="$(as_person "$DERM" project add /mnt/a4ramfs/p 2>&1)"; rc=$?
printf '%s\n' "$out"
[ $rc != 0 ] || fail "the add was not refused"
printf '%s\n' "$out" | grep -qi "no access lists" || fail "the refusal does not name no access lists"
[ "$before" = "$(sha256sum /home/$PERSON/.derm/projects.json)" ] || fail "the registry changed"
pass
