# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 600
# needs: acct-A4
# source: acctA4_review2.md RA4b-3 (RA4-10's fix, grant.rs:503-518 at c9197fd): `derm project add` where ext4 takes derm's access list and refuses its default list; derm puts the access list back and refuses the add
# ext4 keeps an inode's xattrs in its one block (and the inode's own small
# area): a `user.pad` attribute that fills the block leaves room for derm's
# access list and not for its default list after it, so the add's second
# write gets ENOSPC (the review's run: 44 and 52 bytes, a pad of 4036-4040 on
# e205f98 and bc5f032). derm writes the project's access list, then its
# default list, and on that failure puts the access list back before it
# refuses, before any folder above is changed (grant.rs:470-518 at c9197fd).
# No stand-in: the real derm, the real kernel. derm's own two lists come from
# a control add on a plain folder; the pad is the one at which the kernel,
# on a scratch folder, takes those exact access bytes and refuses those exact
# default bytes. A filesystem where no pad does that (another block size,
# ea_inode, not ext4) is said, not passed (78); the probe says so by its exit
# 3. A control add that wrote no default list, or a probe that stopped any
# other way, fails (A2 suite round 2, the review of 5c3d2d9).
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
uid="$(id -u "$ACCOUNT_USER")" || fail "no account $ACCOUNT_USER"
ctl="$h/a4pad-ctl"; dir="$h/a4pad"
rm -rf "$ctl" "$dir" "$h"/a4pad-probe*
as_person mkdir "$ctl" "$dir" || fail "could not make $ctl and $dir"
# 1. derm's lists, from a control add.
as_person "$DERM" project add "$ctl" || fail "the control add on $ctl"
pad="$(python3 -I - "$ctl" "$h/a4pad-probe" <<'PY'
import errno, os, sys
ctl, probe = sys.argv[1:3]
A, D = "system.posix_acl_access", "system.posix_acl_default"
lists = {}
for name in (A, D):
    try:
        lists[name] = os.getxattr(ctl, name)
    except OSError as e:
        if e.errno != errno.ENODATA:
            raise
        print("the control add wrote no %s list" % name.rsplit("_", 1)[1], file=sys.stderr)
        sys.exit(4)
a, d = lists[A], lists[D]
print("derm's lists on the control: access %d bytes, default %d" % (len(a), len(d)), file=sys.stderr)
bs = os.statvfs(ctl).f_bsize
hits = []
for n in range(max(0, bs - 1024), bs + 1, 4):
    p = "%s-%d" % (probe, n)
    os.mkdir(p, 0o700)
    try:
        os.setxattr(p, "user.pad", b"x" * n)
        os.setxattr(p, A, a)
    except OSError:
        os.rmdir(p)
        continue
    # The pad and the access list are in: does the default list fit?
    try:
        os.setxattr(p, D, d)
    except OSError as e:
        if e.errno == errno.ENOSPC:
            hits.append(n)
    os.rmdir(p)
print("pads at which the kernel takes the access list and refuses the default: %s" % (hits or "none"), file=sys.stderr)
if not hits:
    sys.exit(3)
print(hits[len(hits) // 2])
PY
)"; prc=$?
as_person "$DERM" project remove "$ctl" >/dev/null || fail "the control remove on $ctl"
rm -rf "$ctl"
case "$prc:$pad" in
0:[0-9]*) ;;
3:) rm -rf "$dir"; needs "no pad on this filesystem ($(findmnt -no FSTYPE -T "$h")) refuses derm's default list after its access list" ;;
4:) fail "the control add wrote no default list on $ctl (or no access list): derm's lists are not there to test" ;;
*) fail "the pad probe failed (exit $prc); its output: ${pad:-none}" ;;
esac
log "pad $pad"
# 2. The add on a folder with that pad.
python3 -I -c 'import os,sys;os.setxattr(sys.argv[1],"user.pad",b"x"*int(sys.argv[2]))' "$dir" "$pad" || fail "could not pad $dir"
home_before="$(getfacl -n -p "$h")"
reg_before="$(sha256sum "$h/.derm/projects.json" 2>&1)"
# The folder's ctime moves on each xattr write the kernel takes, and not on
# one it refuses (setxattr(2), inode change time): with the list as it began
# after the add, a moved ctime shows derm's access write went in and was put
# back, not refused at the access write. The clock behind ctime is coarse
# (a jiffy), hence the pause.
ctime="$(stat -c %Z.%z "$dir")"; sleep 0.2
out="$(as_person "$DERM" project add "$dir" 2>&1)"; rc=$?
printf '%s\n' "$out"
[ $rc != 0 ] || fail "the add went through at pad $pad, where the kernel refused derm's default list after its access list"
grep -q "could not be put back" <<<"$out" && fail "derm could not put the access list back"
acl="$(getfacl -n -p "$dir")"
printf '%s\n' "$acl"
grep -qE "^user:$uid:" <<<"$acl" && fail "the account's entry is left on $dir after the refused add (RA4-10)"
grep -q "^default:" <<<"$acl" && fail "a default list is left on $dir after the refused add"
[ "$home_before" = "$(getfacl -n -p "$h")" ] || fail "the home's list changed on a refused add"
[ "$reg_before" = "$(sha256sum "$h/.derm/projects.json" 2>&1)" ] || fail "the registry changed on a refused add"
[ "$ctime" != "$(stat -c %Z.%z "$dir")" ] || fail "no write to $dir before the refusal: derm refused before its access list, so the rollback was not reached"
rm -rf "$dir"
pass "refused at pad $pad with the access list put back"
