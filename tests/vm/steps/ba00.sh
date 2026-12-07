# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-0: read first, no change (settles P18 to P20)
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
findmnt -no FSTYPE,OPTIONS -T "$h"
stat -c '%a %U:%G %n' / /home "$h"
ls -ld "$h"; getfacl -p "$h" | tee "$OUT/ba00-home.acl"
grep -E 'CONFIG_(EXT4_FS|BTRFS_FS|TMPFS)_POSIX_ACL' "/boot/config-$(uname -r)" || true
dpkg -l acl | tail -1; readlink -f "$(command -v setfacl)"
for f in .claude .claude.json .codex .config .gitconfig .npmrc .netrc .aws .docker .kube .git-credentials .gnupg .ssh; do
	stat -c '%a %n' "$h/$f" 2>&1
done
find "$h" -maxdepth 2 -type f -perm -o+r | wc -l
getfacl -p "$h/.ssh" "$h/.gitconfig" 2>/dev/null >"$OUT/ba00-links.acl" || true
pass "read only"
