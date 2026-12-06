//! POSIX access lists for agent accounts on the person's projects (plan step
//! A4; lane A4; `research-notes/CG_project_acls.md` sections 2 and 5;
//! `contracts/projects.md` section 1.6).
//!
//! The lists are read and written as the kernel stores them, in the extended
//! attributes `system.posix_acl_access` and `system.posix_acl_default`:
//! version 2, then entries of le16 tag, le16 perm and le32 id, sorted by tag
//! then id (Linux v7.0 `include/uapi/linux/posix_acl_xattr.h`,
//! `include/uapi/linux/posix_acl.h:21-38`, `fs/posix_acl.c:236-298`). No
//! `setfacl` runs: `setfacl` on a path follows a link an agent planted there
//! (note CG run S2: an entry landed on `~/.gitconfig`).
//!
//! Every path is reached from `/` one part at a time with
//! `openat(..., O_PATH | O_NOFOLLOW)`, a link at any part refused, and the
//! attribute read and written through `/proc/self/fd/<n>` of the descriptor
//! held (`fgetxattr` and `fsetxattr` on an `O_PATH` descriptor give EBADF,
//! note CG section 2.9, run on 6.18; the `/proc` link reaches the opened
//! inode, never a name again).

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

pub const ACCESS: &str = "system.posix_acl_access";
pub const DEFAULT: &str = "system.posix_acl_default";

const VERSION: u32 = 2;
pub const USER_OBJ: u16 = 0x01;
pub const USER: u16 = 0x02;
pub const GROUP_OBJ: u16 = 0x04;
pub const GROUP: u16 = 0x08;
pub const MASK: u16 = 0x10;
pub const OTHER: u16 = 0x20;
const UNDEFINED: u32 = u32::MAX;
/// A list read here with more entries is refused rather than trusted. The
/// kernel's bound is the attribute's size, not a count:
/// `posix_acl_xattr_count` only divides the size
/// (`include/linux/posix_acl_xattr.h:25-32` at v7.0), and an attribute
/// value is at most `XATTR_SIZE_MAX`, 65536 bytes (`fs/xattr.c:616`,
/// `include/uapi/linux/limits.h`), so a list holds at most
/// (65536 - 4) / 8 = 8191 entries. 8192 is above that.
const MAX_ENTRIES: usize = 8192;

/// One entry: tag, perm (`rwx` as 4, 2, 1) and the id for named entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub tag: u16,
    pub perm: u16,
    pub id: u32,
}

/// Why a list could not be read or written.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The filesystem keeps no access lists (ENOTSUP, EOPNOTSUPP).
    NoLists(String),
    /// The person may not change this list (EPERM: not the owner).
    NotYours(String),
    /// A link at some part of the path, or a part that is not a folder.
    Link(String),
    /// Anything else.
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoLists(s) | Error::NotYours(s) | Error::Link(s) | Error::Other(s) => {
                f.write_str(s)
            }
        }
    }
}

/// The text derm records for one entry: `user:<uid>:rwx`,
/// `default:user:<uid>:--x`, `group:<gid>:rwx`, by number.
pub fn entry_text(default: bool, e: &Entry) -> String {
    let kind = if e.tag == GROUP { "group" } else { "user" };
    let p = |b: u16, c: char| if e.perm & b != 0 { c } else { '-' };
    format!(
        "{}{kind}:{}:{}{}{}",
        if default { "default:" } else { "" },
        e.id,
        p(4, 'r'),
        p(2, 'w'),
        p(1, 'x')
    )
}

/// Reads [`entry_text`] back: `(default, entry)`. Only named user and group
/// entries are ever recorded.
pub fn parse_entry(s: &str) -> Option<(bool, Entry)> {
    let (default, rest) = match s.strip_prefix("default:") {
        Some(r) => (true, r),
        None => (false, s),
    };
    let mut parts = rest.split(':');
    let tag = match parts.next()? {
        "user" => USER,
        "group" => GROUP,
        _ => return None,
    };
    let id: u32 = parts.next()?.parse().ok()?;
    let perm_text = parts.next()?;
    if parts.next().is_some() || id == UNDEFINED || perm_text.len() != 3 {
        return None;
    }
    let mut perm = 0;
    for (c, (want, bit)) in perm_text.chars().zip([('r', 4), ('w', 2), ('x', 1)]) {
        if c == want {
            perm |= bit;
        } else if c != '-' && !(want == 'x' && c == 'X') {
            return None;
        }
    }
    Some((default, Entry { tag, perm, id }))
}

/// The stored form (version 2; entries sorted by tag then id).
pub fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|e| (e.tag, e.id));
    let mut v = VERSION.to_le_bytes().to_vec();
    for e in &sorted {
        v.extend(e.tag.to_le_bytes());
        v.extend(e.perm.to_le_bytes());
        v.extend(e.id.to_le_bytes());
    }
    v
}

/// The stored form read back, checked as the kernel checks it
/// (`posix_acl_valid`): version 2, whole entries, one each of the base
/// entries, a mask when any named entry is there, ids unique per tag.
pub fn decode(raw: &[u8]) -> Result<Vec<Entry>, String> {
    if raw.len() < 4 || !(raw.len() - 4).is_multiple_of(8) {
        return Err(format!(
            "an access list of {} bytes is not whole",
            raw.len()
        ));
    }
    if u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != VERSION {
        return Err("an access list that is not version 2".into());
    }
    let out: Vec<Entry> = raw[4..]
        .chunks(8)
        .map(|c| Entry {
            tag: u16::from_le_bytes([c[0], c[1]]),
            perm: u16::from_le_bytes([c[2], c[3]]),
            id: u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
        })
        .collect();
    if out.len() > MAX_ENTRIES {
        return Err(format!("an access list of {} entries", out.len()));
    }
    valid(&out)?;
    Ok(out)
}

fn valid(entries: &[Entry]) -> Result<(), String> {
    let count = |t: u16| entries.iter().filter(|e| e.tag == t).count();
    for t in [USER_OBJ, GROUP_OBJ, OTHER] {
        if count(t) != 1 {
            return Err(format!(
                "an access list with {} entries of tag {t:#x}",
                count(t)
            ));
        }
    }
    if count(MASK) > 1 || (count(MASK) == 0 && count(USER) + count(GROUP) > 0) {
        return Err("an access list with named entries and no single mask".into());
    }
    let mut named: Vec<(u16, u32)> = entries
        .iter()
        .filter(|e| matches!(e.tag, USER | GROUP))
        .map(|e| (e.tag, e.id))
        .collect();
    let n = named.len();
    named.sort();
    named.dedup();
    if named.len() != n {
        return Err("an access list names one id twice".into());
    }
    if entries.iter().any(|e| {
        e.perm & !7 != 0 || !matches!(e.tag, USER_OBJ | USER | GROUP_OBJ | GROUP | MASK | OTHER)
    }) {
        return Err("an access list with an unknown tag or permission".into());
    }
    Ok(())
}

/// The three base entries a mode stands for (acl(5): a file with no list).
pub fn from_mode(mode: u32) -> Vec<Entry> {
    let b = |shift: u32| ((mode >> shift) & 7) as u16;
    vec![
        Entry {
            tag: USER_OBJ,
            perm: b(6),
            id: UNDEFINED,
        },
        Entry {
            tag: GROUP_OBJ,
            perm: b(3),
            id: UNDEFINED,
        },
        Entry {
            tag: OTHER,
            perm: b(0),
            id: UNDEFINED,
        },
    ]
}

/// Whether only the base entries, and perhaps a mask, are left.
pub fn only_base(entries: &[Entry]) -> bool {
    entries.iter().all(|e| !matches!(e.tag, USER | GROUP))
}

/// The union of the group class (the owning group and every named entry).
fn group_class(entries: &[Entry]) -> u16 {
    entries
        .iter()
        .filter(|e| matches!(e.tag, USER | GROUP | GROUP_OBJ))
        .fold(0, |a, e| a | e.perm)
}

pub fn mask_of(entries: &[Entry]) -> Option<u16> {
    entries.iter().find(|e| e.tag == MASK).map(|e| e.perm)
}

fn set_mask(entries: &mut Vec<Entry>, perm: u16) {
    match entries.iter_mut().find(|e| e.tag == MASK) {
        Some(m) => m.perm = perm,
        None => entries.push(Entry {
            tag: MASK,
            perm,
            id: UNDEFINED,
        }),
    }
    entries.sort_by_key(|e| (e.tag, e.id));
}

/// `entries` with `add` set (an entry of the same tag and id replaced).
///
/// The mask: with none before, the union of the group class, as setfacl
/// computes it (setfacl(1), acl 2.3.2 `tools/do_set.c:392-402`
/// `acl_calc_mask`). With a mask before, the old mask widened only by the
/// bits of `add` (review RA4-4), and every other entry of the group class
/// (the owning group and each named entry not in `add`) cut to what it got
/// through the old mask, `perm & old_mask`, so the wider mask gives no one
/// else anything (Tony's call C6 (b), review RA4b-2: a third party the
/// person shut out with `chmod` does not read again). The kernel grants a
/// group-class entry `perm & mask` (acl(5); `fs/posix_acl.c:374-434`), so
/// each keeps exactly its old rights. setfacl recomputes the whole union
/// and cuts nothing, which gives back to every other entry what a `chmod`
/// or a narrowed mask took (run with setfacl 2.3.2: `chmod 700` then
/// `setfacl -m u:X:rwx` gave a named `r--` entry its `r` again). [`Was`]
/// holds what the undo needs to put the list back.
#[cfg(test)]
pub fn with(entries: Vec<Entry>, add: &[Entry]) -> Vec<Entry> {
    with_was(entries, add).0
}

/// [`with`], and what it changed besides `add`: the old mask and the old
/// entries it cut.
pub fn with_was(mut entries: Vec<Entry>, add: &[Entry]) -> (Vec<Entry>, Was) {
    let old = mask_of(&entries);
    let mut was = Was {
        mask: old,
        cut: vec![],
    };
    for a in add {
        entries.retain(|e| !(e.tag == a.tag && e.id == a.id));
        entries.push(*a);
    }
    if !only_base(&entries) {
        let m = match old {
            Some(m) => {
                for e in entries.iter_mut() {
                    let added = add.iter().any(|a| a.tag == e.tag && a.id == e.id);
                    if matches!(e.tag, USER | GROUP | GROUP_OBJ) && !added && e.perm & !m != 0 {
                        was.cut.push(*e);
                        e.perm &= m;
                    }
                }
                m | add.iter().fold(0, |a, e| a | e.perm)
            }
            None => group_class(&entries),
        };
        set_mask(&mut entries, m);
    }
    entries.sort_by_key(|e| (e.tag, e.id));
    (entries, was)
}

/// What a grant changed on a list besides the entries it added: the mask
/// before it (`None`: the list had no mask, a default list of the base
/// entries alone) and the entries it cut, with their perms before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Was {
    pub mask: Option<u16>,
    pub cut: Vec<Entry>,
}

impl Was {
    /// Whether the undo needs this stored to put `before` (the list as it
    /// was before the grant) back: when the grant cut an entry, or when the
    /// old mask was not the union of the group class. Otherwise the undo's
    /// fallback, the old mask cut to the union of what is left
    /// ([`narrow`]), gives the list [`Was::restore`] would (review N1, A2
    /// round 3: the grant stored every old mask, about 130 bytes a file in
    /// the registry, most of them the union and of no use to the undo). A
    /// list with no mask (a default list of the base entries alone) is
    /// stored, as before.
    pub fn needed(&self, before: &[Entry]) -> bool {
        !self.cut.is_empty() || self.mask != Some(group_class(before))
    }

    /// Puts back, in `left` (the list with this grant's own entries taken
    /// out), the mask and the cut entries, never widening anyone past what
    /// they had before the grant or past what the list gives now:
    ///
    /// - the mask: the old one, widened only by `need` (the bits other
    ///   registered projects' entries still on the list need), and cut to
    ///   the mask now, so a `chmod` that narrowed the mask since stays. One
    ///   that widened it does not: derm cannot tell it from the grant's own
    ///   widening, and the old mask comes back (review L2);
    /// - each cut entry, when it still holds the perm the grant cut it to
    ///   (else the person changed it since, and it is left): its old perm,
    ///   less any bit the mask now gives that the old mask did not;
    /// - an old list with no mask and only the base entries left: no mask.
    ///
    /// With `need` empty and no change since, the list is as it was.
    pub fn restore(&self, left: &mut Vec<Entry>, need: u16) {
        let now = mask_of(left);
        let Some(old) = self.mask else {
            if only_base(left) {
                left.retain(|e| e.tag != MASK);
            } else {
                narrow(left);
            }
            return;
        };
        // Never past the mask now, `need` included: a `chmod` that narrowed
        // the mask since the grant stays; one that widened it is taken back
        // to the old mask (review L2).
        let m = (old | need) & now.unwrap_or(7);
        for c in &self.cut {
            if let Some(e) = left
                .iter_mut()
                .find(|e| e.tag == c.tag && e.id == c.id && e.perm == c.perm & old)
            {
                e.perm = c.perm & (old | !m) & 7;
            }
        }
        set_mask(left, m);
    }
}

/// A cut entry, or the owning group's, as text: `user:<uid>:rwx`,
/// `group:<gid>:rwx`, `group::rwx` (the owning group).
pub fn cut_text(e: &Entry) -> String {
    if e.tag == GROUP_OBJ {
        let p = |b: u16, c: char| if e.perm & b != 0 { c } else { '-' };
        return format!("group::{}{}{}", p(4, 'r'), p(2, 'w'), p(1, 'x'));
    }
    entry_text(false, e)
}

/// [`cut_text`] read back.
pub fn parse_cut(s: &str) -> Option<Entry> {
    if let Some(rest) = s.strip_prefix("group::") {
        let (_, e) = parse_entry(&format!("group:0:{rest}"))?;
        return Some(Entry {
            tag: GROUP_OBJ,
            perm: e.perm,
            id: UNDEFINED,
        });
    }
    match parse_entry(s)? {
        (false, e) => Some(e),
        (true, _) => None,
    }
}

/// A mask as text (`rwx`, `r--`), and read back.
pub fn perm_text(p: u16) -> String {
    entry_text(
        false,
        &Entry {
            tag: USER,
            perm: p,
            id: 0,
        },
    )[7..]
        .to_string()
}

pub fn parse_perm(s: &str) -> Option<u16> {
    parse_entry(&format!("user:0:{s}")).map(|(_, e)| e.perm)
}

/// `entries` without the named entries of `drop` (by tag and id). The mask
/// never widens (review RA4-4): the old mask intersected with the union of
/// what is left, so a `chmod` that narrowed the mask after the grant stays
/// (one that widened it is cut to the union too). With
/// no mask before, the union. (The undo cuts in place with [`narrow`].)
#[cfg(test)]
pub fn without(mut entries: Vec<Entry>, drop: &[Entry]) -> Vec<Entry> {
    entries.retain(|e| !drop.iter().any(|d| d.tag == e.tag && d.id == e.id));
    narrow(&mut entries);
    entries
}

/// The mask after a named entry was taken away or cut: the old mask
/// intersected with the union of the group class left.
pub fn narrow(entries: &mut Vec<Entry>) {
    let union = group_class(entries);
    match mask_of(entries) {
        Some(m) => set_mask(entries, m & union),
        None if !only_base(entries) => set_mask(entries, union),
        None => {}
    }
}

/// The base entries alone, the mask taken out, and the owning group's entry
/// cut to the mask so it gets nothing it did not have: setfacl's own rule
/// when it strips a list (acl 2.3.2 `tools/do_set.c:199-247`,
/// `remove_extended_entries`; run: `chmod 600` after a grant, then
/// `setfacl -b`, leaves 0600). Written as the access list, the kernel
/// keeps it as the mode and drops the attribute.
pub fn strip(entries: &[Entry]) -> Vec<Entry> {
    let m = mask_of(entries).unwrap_or(7);
    entries
        .iter()
        .filter(|e| matches!(e.tag, USER_OBJ | GROUP_OBJ | OTHER))
        .map(|e| {
            let mut e = *e;
            if e.tag == GROUP_OBJ {
                e.perm &= m;
            }
            e
        })
        .collect()
}

/// The base a new default list starts from: the access list's owner, owning
/// group and other entries when it has one (not the mode's group bits,
/// which are then the mask), else the mode's. setfacl(1), "Automatically
/// created entries"; acl 2.3.2 `tools/do_set.c:367-390` clones them from the
/// access list (review RA4-5).
pub fn base_of(access: Option<&[Entry]>, mode: u32) -> Vec<Entry> {
    match access {
        Some(l) => l
            .iter()
            .filter(|e| matches!(e.tag, USER_OBJ | GROUP_OBJ | OTHER))
            .copied()
            .collect(),
        None => from_mode(mode),
    }
}

/// A folder's device, inode number and identity ([`Held::identity`]).
pub type Key = (libc::dev_t, libc::ino_t, Option<String>);

/// A file reached from `/` with no link followed at any part, held open as
/// an `O_PATH` descriptor.
pub struct Held {
    fd: OwnedFd,
    pub path: PathBuf,
    pub st: libc::stat,
}

fn cstr(s: &[u8]) -> Result<CString, Error> {
    CString::new(s).map_err(|_| Error::Other("a path with a NUL byte".into()))
}

fn openat_path(dir: i32, name: &[u8], show: &Path) -> Result<OwnedFd, Error> {
    let c = cstr(name)?;
    // SAFETY: `dir` is an open descriptor or AT_FDCWD's absolute use below;
    // `c` is a valid C string.
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(Error::Other(format!(
            "{}: {}",
            show.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: a descriptor just returned to us, owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: i32, show: &Path) -> Result<libc::stat, Error> {
    // SAFETY: an all-zero stat is a valid out buffer; fd is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(Error::Other(format!(
            "{}: {}",
            show.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(st)
}

fn is_link(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFLNK
}

pub fn is_dir(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFDIR
}

/// Opens `path` (absolute, no `.` or `..` part) from `/`, one part at a
/// time, refusing a link at any part. Calls `each` with every folder above
/// the last part, in order from `/`.
pub fn open_from_root(
    path: &Path,
    mut each: impl FnMut(&Held) -> Result<(), Error>,
) -> Result<Held, Error> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() {
        return Err(Error::Other(format!(
            "{} is not an absolute path",
            path.display()
        )));
    }
    let mut at = PathBuf::from("/");
    let root = openat_path(libc::AT_FDCWD, b"/", &at)?;
    let mut held = Held {
        st: fstat(root.as_raw_fd(), &at)?,
        fd: root,
        path: at.clone(),
    };
    for c in path.components() {
        let name = match c {
            Component::RootDir => continue,
            Component::Normal(n) => n,
            _ => {
                return Err(Error::Other(format!(
                    "{} has a `.` or `..` part",
                    path.display()
                )))
            }
        };
        if !is_dir(&held.st) {
            return Err(Error::Link(format!(
                "{} is not a folder",
                held.path.display()
            )));
        }
        each(&held)?;
        at.push(name);
        let fd = openat_path(held.fd.as_raw_fd(), name.as_bytes(), &at)?;
        let st = fstat(fd.as_raw_fd(), &at)?;
        if is_link(&st) {
            return Err(Error::Link(format!(
                "{} is a link; derm changes no access list through a link",
                at.display()
            )));
        }
        held = Held {
            fd,
            path: at.clone(),
            st,
        };
    }
    Ok(held)
}

/// `struct statx` as the kernel writes it (`include/uapi/linux/stat.h`, the
/// same on every architecture), with the fields [`Held::identity`] reads
/// named. Finding M-6: libc 0.2.189 has `statx` for musl only under its
/// unstable `musl_v1_2_3` cfg (`src/unix/linux_like/mod.rs:257-262`), which
/// also changes other types, so derm's release target did not compile. The
/// system call is asked directly on every target, as rustix's backend does
/// (`via SYS_statx`, `src/backend/libc/fs/syscalls.rs` at v1.1.4). A kernel
/// without it answers ENOSYS, so `None`, as glibc's fallback gave (it has
/// no birth time).
#[repr(C)]
struct Statx {
    mask: u32,
    _to_ino: [u32; 7],
    ino: u64,
    _to_btime: [u64; 5],
    btime: StatxTime,
    _to_dev: [u64; 5],
    dev_major: u32,
    dev_minor: u32,
    _rest: [u64; 14],
}

#[repr(C)]
struct StatxTime {
    sec: i64,
    nsec: u32,
    _pad: i32,
}

const STATX_INO: u32 = 0x100;
const STATX_BTIME: u32 = 0x800;

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<StatxTime>() == 16 && offset_of!(StatxTime, nsec) == 8);
    assert!(offset_of!(Statx, mask) == 0 && offset_of!(Statx, ino) == 0x20);
    assert!(offset_of!(Statx, btime) == 0x50);
    assert!(offset_of!(Statx, dev_major) == 0x88 && offset_of!(Statx, dev_minor) == 0x8c);
    assert!(size_of::<Statx>() == 0x100);
};

impl Held {
    fn proc_path(&self) -> Result<CString, Error> {
        cstr(format!("/proc/self/fd/{}", self.fd.as_raw_fd()).as_bytes())
    }

    /// A child of this folder by name, not followed when it is a link (the
    /// caller sees the link and skips it).
    pub fn child(&self, name: &std::ffi::OsStr) -> Result<Held, Error> {
        use std::os::unix::ffi::OsStrExt;
        let path = self.path.join(name);
        let fd = openat_path(self.fd.as_raw_fd(), name.as_bytes(), &path)?;
        let st = fstat(fd.as_raw_fd(), &path)?;
        Ok(Held { fd, path, st })
    }

    pub fn is_link(&self) -> bool {
        is_link(&self.st)
    }

    /// What tells this file from any other across a rename (review RA4b-5):
    /// its device, inode number and birth time, read through the held
    /// descriptor (statx(2) with `AT_EMPTY_PATH`, which takes an `O_PATH`
    /// descriptor), as `<major>:<minor>:<ino>:<sec>.<nsec>`. The inode
    /// number alone is not enough: a file made after one is removed can be
    /// given the same number, and would then pass for the old one. `None`
    /// where the filesystem keeps no birth time (statx leaves
    /// `STATX_BTIME` out of the mask it answers): the caller then keys by
    /// path, as before.
    pub fn identity(&self) -> Option<String> {
        // SAFETY: integers only, so all-zero is a valid value.
        let mut sx: Statx = unsafe { std::mem::zeroed() };
        let want = STATX_INO | STATX_BTIME;
        // SAFETY: the descriptor is open, the path an empty C string, and
        // the kernel writes at most the 256 bytes `Statx` is.
        let r = unsafe {
            libc::syscall(
                libc::SYS_statx,
                libc::c_long::from(self.fd.as_raw_fd()),
                c"".as_ptr(),
                libc::c_long::from(libc::AT_EMPTY_PATH),
                want as libc::c_ulong,
                &mut sx as *mut Statx,
            )
        };
        if r != 0 || sx.mask & want != want {
            return None;
        }
        Some(format!(
            "{}:{}:{}:{}.{}",
            sx.dev_major, sx.dev_minor, sx.ino, sx.btime.sec, sx.btime.nsec
        ))
    }

    /// The names in this folder, read through the held descriptor, and an
    /// error for each entry that could not be read (review D4, A2 round 4:
    /// they were dropped in silence; the walks name them as not walked).
    pub fn names(&self) -> Result<(Vec<std::ffi::OsString>, Vec<Error>), Error> {
        let p = format!("/proc/self/fd/{}", self.fd.as_raw_fd());
        let rd = std::fs::read_dir(&p)
            .map_err(|e| Error::Other(format!("{}: {e}", self.path.display())))?;
        Ok(split_names(
            rd.map(|e| e.map(|e| e.file_name())),
            &self.path,
        ))
    }

    /// The folder that holds this one, reached by `..` from the held
    /// descriptor, when it is still `want` (device and inode, and the
    /// birth time where the filesystem keeps one): the walk's way back up
    /// without a descriptor held for every level (review D1, A2 round 4;
    /// gnulib's `fts_safe_changedir` checks `..` the same way). `path` is
    /// the name it is shown by. A folder moved while walked is an error.
    pub fn parent(&self, path: PathBuf, want: &Key) -> Result<Held, Error> {
        let fd = openat_path(self.fd.as_raw_fd(), b"..", &path)?;
        let st = fstat(fd.as_raw_fd(), &path)?;
        let up = Held { fd, path, st };
        if up.key() != *want {
            return Err(Error::Other(format!(
                "{}: moved while derm walked it (its folder {} is not the one it was)",
                self.path.display(),
                up.path.display()
            )));
        }
        Ok(up)
    }

    /// What [`Held::parent`] checks: device, inode number and, where kept,
    /// the birth time.
    pub fn key(&self) -> Key {
        (self.st.st_dev, self.st.st_ino, self.identity())
    }

    /// The list stored under `name`, or `None` when there is none.
    pub fn get(&self, name: &str) -> Result<Option<Vec<Entry>>, Error> {
        let p = self.proc_path()?;
        let n = cstr(name.as_bytes())?;
        let mut buf = vec![0u8; 4 + 8 * 64];
        loop {
            // SAFETY: valid C strings and a buffer of the given length.
            let r = unsafe {
                libc::getxattr(p.as_ptr(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
            };
            if r >= 0 {
                buf.truncate(r as usize);
                return decode(&buf)
                    .map(Some)
                    .map_err(|why| Error::Other(format!("{}: {why}", self.path.display())));
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::ENODATA) => return Ok(None),
                Some(libc::ERANGE) if buf.len() < 4 + 8 * MAX_ENTRIES => {
                    let len = buf.len() * 4;
                    buf.resize(len, 0);
                }
                _ => return Err(self.os_error(e)),
            }
        }
    }

    /// Writes `entries` under `name`; for the access list a list of only the
    /// base entries is stored as the mode (the kernel drops the attribute,
    /// `posix_acl_update_mode`); for the default list `None` removes it.
    pub fn set(&self, name: &str, entries: Option<&[Entry]>) -> Result<(), Error> {
        let p = self.proc_path()?;
        let n = cstr(name.as_bytes())?;
        let r = match entries {
            Some(e) => {
                let v = encode(e);
                // SAFETY: valid C strings and a buffer of the given length.
                unsafe { libc::setxattr(p.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) }
            }
            None => {
                // SAFETY: valid C strings.
                let r = unsafe { libc::removexattr(p.as_ptr(), n.as_ptr()) };
                if r != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA) {
                    0
                } else {
                    r
                }
            }
        };
        if r != 0 {
            return Err(self.os_error(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn os_error(&self, e: std::io::Error) -> Error {
        let p = self.path.display();
        match e.raw_os_error() {
            Some(libc::ENOTSUP) => {
                Error::NoLists(format!("{p}: this filesystem keeps no access lists ({e})"))
            }
            Some(libc::EPERM) => Error::NotYours(format!("{p}: {e}")),
            _ => Error::Other(format!("{p}: {e}")),
        }
    }

    /// The access list, or the base entries the mode stands for.
    #[cfg(test)]
    pub fn access_or_mode(&self) -> Result<Vec<Entry>, Error> {
        Ok(self
            .get(ACCESS)?
            .unwrap_or_else(|| from_mode(self.st.st_mode)))
    }
}

/// A folder's entries as names, and an error for each entry that could not
/// be read (review D4, A2 round 4), shown under `dir`.
fn split_names(
    entries: impl Iterator<Item = std::io::Result<std::ffi::OsString>>,
    dir: &Path,
) -> (Vec<std::ffi::OsString>, Vec<Error>) {
    let mut names = Vec::new();
    let mut errors = Vec::new();
    for e in entries {
        match e {
            Ok(n) => names.push(n),
            Err(e) => errors.push(Error::Other(format!(
                "{}: an entry could not be read ({e})",
                dir.display()
            ))),
        }
    }
    (names, errors)
}

/// Whether a user `uid` in groups `gids` may search (`x`) a folder with this
/// owner, mode and list, by the kernel's order (`posix_acl_permission`,
/// `fs/posix_acl.c:374-434`): owner, named user, the group class, other.
pub fn may_search(st: &libc::stat, list: Option<&[Entry]>, uid: u32, gids: &[u32]) -> bool {
    if st.st_uid == uid {
        return st.st_mode & 0o100 != 0;
    }
    let Some(list) = list else {
        if gids.contains(&st.st_gid) {
            return st.st_mode & 0o010 != 0;
        }
        return st.st_mode & 0o001 != 0;
    };
    let mask = list.iter().find(|e| e.tag == MASK).map_or(7, |e| e.perm);
    if let Some(e) = list.iter().find(|e| e.tag == USER && e.id == uid) {
        return e.perm & mask & 1 != 0;
    }
    let mut in_group = false;
    for e in list {
        let hit = (e.tag == GROUP_OBJ && gids.contains(&st.st_gid))
            || (e.tag == GROUP && gids.contains(&e.id));
        if hit {
            in_group = true;
            if e.perm & mask & 1 != 0 {
                return true;
            }
        }
    }
    if in_group {
        return false;
    }
    list.iter().any(|e| e.tag == OTHER && e.perm & 1 != 0)
}

/// `rwX` for a file (`x` only when some execute bit is set, setfacl(1)'s
/// `X`), `rwx` for a folder.
pub fn rw_cap_x(st: &libc::stat) -> u16 {
    if is_dir(st) || st.st_mode & 0o111 != 0 {
        7
    } else {
        6
    }
}

/// A path as given, made absolute and plain for [`open_from_root`].
pub fn plain(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("derm-acl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Finding M-6: the identity read through the system call is what libc's
    /// own `statx` (glibc's; libc has none for musl) and stat(2) say of the
    /// same file, for a file, a folder and a link held unfollowed.
    #[test]
    fn m6_an_identity_is_what_statx_and_stat_say() {
        use std::os::unix::fs::MetadataExt;
        let d = tmp("m6").canonicalize().unwrap();
        std::fs::write(d.join("f"), b"x").unwrap();
        std::fs::create_dir(d.join("d")).unwrap();
        std::os::unix::fs::symlink("f", d.join("l")).unwrap();
        let dir = open_from_root(&d, |_| Ok(())).unwrap();
        for n in ["f", "d", "l"] {
            let h = dir.child(n.as_ref()).unwrap();
            let got = h.identity();
            #[cfg(target_env = "gnu")]
            {
                let p = CString::new(d.join(n).to_str().unwrap()).unwrap();
                // SAFETY: a zeroed out buffer and a C string.
                let mut sx: libc::statx = unsafe { std::mem::zeroed() };
                let r = unsafe {
                    libc::statx(
                        libc::AT_FDCWD,
                        p.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                        libc::STATX_INO | libc::STATX_BTIME,
                        &mut sx,
                    )
                };
                assert_eq!(r, 0);
                let want = (sx.stx_mask & libc::STATX_BTIME != 0).then(|| {
                    format!(
                        "{}:{}:{}:{}.{}",
                        sx.stx_dev_major,
                        sx.stx_dev_minor,
                        sx.stx_ino,
                        sx.stx_btime.tv_sec,
                        sx.stx_btime.tv_nsec
                    )
                });
                assert_eq!(got, want, "{n}");
            }
            let m = std::fs::symlink_metadata(d.join(n)).unwrap();
            if let Some(got) = got {
                let (maj, min) = (libc::major(m.dev()), libc::minor(m.dev()));
                assert!(
                    got.starts_with(&format!("{maj}:{min}:{}:", m.ino())),
                    "{n}: {got}"
                );
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_stored_form_round_trips_and_is_sorted_by_tag_then_id() {
        let e = vec![
            Entry {
                tag: OTHER,
                perm: 5,
                id: UNDEFINED,
            },
            Entry {
                tag: USER,
                perm: 7,
                id: 900,
            },
            Entry {
                tag: USER_OBJ,
                perm: 7,
                id: UNDEFINED,
            },
            Entry {
                tag: USER,
                perm: 1,
                id: 20,
            },
            Entry {
                tag: GROUP_OBJ,
                perm: 5,
                id: UNDEFINED,
            },
            Entry {
                tag: MASK,
                perm: 7,
                id: UNDEFINED,
            },
        ];
        let raw = encode(&e);
        assert_eq!(&raw[..4], &2u32.to_le_bytes());
        let back = decode(&raw).unwrap();
        let ids: Vec<(u16, u32)> = back.iter().map(|e| (e.tag, e.id)).collect();
        assert_eq!(
            ids,
            vec![
                (USER_OBJ, UNDEFINED),
                (USER, 20),
                (USER, 900),
                (GROUP_OBJ, UNDEFINED),
                (MASK, UNDEFINED),
                (OTHER, UNDEFINED)
            ]
        );
        assert!(decode(&raw[..raw.len() - 1]).is_err());
        assert!(decode(&encode(&e[..2])).is_err(), "no base entries");
    }

    #[test]
    fn the_mask_follows_setfacl_and_an_undo_leaves_only_base_and_mask() {
        let base = from_mode(0o750);
        let granted = with(
            base.clone(),
            &[Entry {
                tag: USER,
                perm: 1,
                id: 996,
            }],
        );
        let mask = granted.iter().find(|e| e.tag == MASK).unwrap();
        assert_eq!(mask.perm, 5, "group r-x | user --x");
        let undone = without(
            granted,
            &[Entry {
                tag: USER,
                perm: 0,
                id: 996,
            }],
        );
        assert!(only_base(&undone));
    }

    #[test]
    fn entry_text_round_trips() {
        for s in ["user:996:--x", "default:user:1000:rwx", "group:995:rw-"] {
            let (d, e) = parse_entry(s).unwrap();
            assert_eq!(entry_text(d, &e), s);
        }
        assert!(parse_entry("mask::rwx").is_none());
        assert!(parse_entry("user:4294967295:rwx").is_none());
        assert!(parse_entry("user:1:rwxx").is_none());
    }

    /// The kernel takes the list as written here and gives it back (the
    /// format checked against `posix_acl_valid` by the kernel itself).
    #[test]
    fn the_kernel_takes_the_list_and_gives_it_back() {
        let d = tmp("kernel");
        let held = open_from_root(&d, |_| Ok(())).unwrap();
        let list = with(
            held.access_or_mode().unwrap(),
            &[Entry {
                tag: USER,
                perm: 7,
                id: 54322,
            }],
        );
        held.set(ACCESS, Some(&list)).unwrap();
        held.set(DEFAULT, Some(&list)).unwrap();
        assert_eq!(held.get(ACCESS).unwrap().unwrap(), list);
        assert_eq!(held.get(DEFAULT).unwrap().unwrap(), list);
        // A file made inside inherits the default list (fs/posix_acl.c
        // posix_acl_create).
        std::fs::write(d.join("f"), "x").unwrap();
        let f = open_from_root(&d.join("f"), |_| Ok(())).unwrap();
        let fl = f.get(ACCESS).unwrap().unwrap();
        assert!(fl.iter().any(|e| e.tag == USER && e.id == 54322));
        // Only the base: the kernel drops the attribute.
        let base: Vec<Entry> = without(
            list,
            &[Entry {
                tag: USER,
                perm: 0,
                id: 54322,
            }],
        )
        .into_iter()
        .filter(|e| e.tag != MASK)
        .collect();
        held.set(ACCESS, Some(&base)).unwrap();
        held.set(DEFAULT, None).unwrap();
        assert_eq!(held.get(ACCESS).unwrap(), None);
        assert_eq!(held.get(DEFAULT).unwrap(), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A link at the leaf or in the middle is refused, and its target's
    /// list is never touched (note CG runs S2, S3).
    #[test]
    fn a_link_at_the_leaf_or_in_the_middle_is_refused() {
        let d = tmp("link");
        std::fs::create_dir_all(d.join("real/inner")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("mid")).unwrap();
        std::os::unix::fs::symlink(d.join("real/inner"), d.join("leaf")).unwrap();
        for p in [d.join("leaf"), d.join("mid/inner")] {
            match open_from_root(&p, |_| Ok(())) {
                Err(Error::Link(why)) => assert!(why.contains("link"), "{why}"),
                Err(e) => panic!("{}: {e}", p.display()),
                Ok(_) => panic!("{} was opened through a link", p.display()),
            }
        }
        let inner = open_from_root(&d.join("real/inner"), |_| Ok(())).unwrap();
        assert_eq!(inner.get(ACCESS).unwrap(), None);
        // A child that is a link is seen as one, not followed.
        let top = open_from_root(&d, |_| Ok(())).unwrap();
        assert!(top.child(std::ffi::OsStr::new("leaf")).unwrap().is_link());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn search_follows_the_kernels_order() {
        // SAFETY: zeroed stat is valid plain data.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_uid = 1000;
        st.st_gid = 1000;
        st.st_mode = libc::S_IFDIR | 0o750;
        assert!(!may_search(&st, None, 996, &[995]));
        let l = with(
            from_mode(0o750),
            &[Entry {
                tag: USER,
                perm: 1,
                id: 996,
            }],
        );
        assert!(may_search(&st, Some(&l), 996, &[995]));
        st.st_mode = libc::S_IFDIR | 0o755;
        assert!(may_search(&st, None, 996, &[995]));
        st.st_gid = 995;
        st.st_mode = libc::S_IFDIR | 0o705;
        assert!(
            !may_search(&st, None, 996, &[995]),
            "the group class decides"
        );
    }

    /// ramfs keeps no lists: ENOTSUP is named as such (note CG run F1).
    /// Needs root to mount; skipped with a line when not root.
    #[test]
    fn a_filesystem_with_no_lists_is_named() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("not run: mounting ramfs needs root");
            return;
        }
        let d = tmp("ramfs");
        let src = CString::new("ramfs").unwrap();
        let tgt = CString::new(d.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid C strings; no data.
        let r = unsafe {
            libc::mount(
                src.as_ptr(),
                tgt.as_ptr(),
                src.as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if r != 0 {
            eprintln!("not run: mount ramfs: {}", std::io::Error::last_os_error());
            return;
        }
        let held = open_from_root(&d, |_| Ok(())).unwrap();
        let list = with(
            from_mode(0o755),
            &[Entry {
                tag: USER,
                perm: 7,
                id: 54322,
            }],
        );
        let got = held.set(ACCESS, Some(&list));
        // SAFETY: valid C string.
        unsafe { libc::umount(tgt.as_ptr()) };
        let _ = std::fs::remove_dir_all(&d);
        match got {
            Err(Error::NoLists(why)) => assert!(why.contains("no access lists"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// Review D4 (A2 round 4): an entry of a folder that could not be read
    /// was dropped in silence (`filter_map(e.ok())`), so the walks could
    /// not name it as not walked. It now comes back as an error, beside
    /// the names that could be read.
    #[test]
    fn an_entry_that_cannot_be_read_comes_back_as_an_error() {
        let entries = vec![
            Ok(std::ffi::OsString::from("a")),
            Err(std::io::Error::from_raw_os_error(libc::EIO)),
            Ok(std::ffi::OsString::from("b")),
        ];
        let (names, errors) = split_names(entries.into_iter(), Path::new("/p/dir"));
        assert_eq!(names, vec!["a", "b"]);
        assert_eq!(errors.len(), 1, "{errors:?}");
        let e = errors[0].to_string();
        assert!(
            e.contains("/p/dir") && e.contains("could not be read"),
            "{e}"
        );
    }
}
