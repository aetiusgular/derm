//! macOS ACLs, read for G2a line 4's checks (`harness_pins`; research note
//! section 5 step 4; reviews R2, C2, E1). A file or folder passes when its
//! extended ACL holds deny entries only; any other entry (an allow, or a tag
//! this does not know) refuses, so the rule fails closed.
//!
//! `libc` 0.2.189 declares no `acl_*` function or constant (V, its source),
//! and no ACL crate is in derm's tree, so this is derm's own FFI: five
//! functions and five constants, macOS only. `acl_get_fd_np` and
//! `acl_get_link_np` are as Apple's `acl_get_fd_np(3)` gives them (V by
//! read); the other three have the POSIX.1e form (I). The constants are
//! checked against the SDK's `sys/acl.h` by a test that compiles C with
//! `cc` (review E1), and the walk by tests that set real ACL entries.
//!
//! Off macOS there is nothing to read: both checks pass.

use std::path::Path;

#[cfg(target_os = "macos")]
mod ffi {
    use std::ffi::{c_char, c_int, c_void};

    /// `acl_t` and `acl_entry_t`: opaque pointers.
    pub type Acl = *mut c_void;
    pub type Entry = *mut c_void;

    /// `acl_type_t`'s `ACL_TYPE_EXTENDED` (V: 0x00000100, `sys/acl.h` as
    /// quoted on Apple's darwin-dev list; and the SDK test).
    pub const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    /// `acl_entry_id_t`'s first and next (I; the SDK test).
    pub const ACL_FIRST_ENTRY: c_int = 0;
    pub const ACL_NEXT_ENTRY: c_int = -1;
    /// `acl_tag_t` (I; the SDK test).
    pub const ACL_EXTENDED_ALLOW: c_int = 1;
    pub const ACL_EXTENDED_DENY: c_int = 2;

    extern "C" {
        pub fn acl_get_fd_np(fd: c_int, ty: c_int) -> Acl;
        pub fn acl_get_link_np(path: *const c_char, ty: c_int) -> Acl;
        pub fn acl_get_entry(acl: Acl, id: c_int, entry: *mut Entry) -> c_int;
        pub fn acl_get_tag_type(entry: Entry, tag: *mut c_int) -> c_int;
        pub fn acl_free(obj: *mut c_void) -> c_int;
    }
}

/// Owns one `acl_t` and frees it once. The entries `acl_get_entry` hands
/// out point into it and are never freed on their own (libarchive's
/// Darwin reader frees only the ACL; review E1).
#[cfg(target_os = "macos")]
struct Owned(ffi::Acl);

#[cfg(target_os = "macos")]
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: a non-null `acl_t` from `acl_get_*_np`, freed only here.
        unsafe { ffi::acl_free(self.0) };
    }
}

/// `Ok` when every entry of `acl` is a deny entry.
#[cfg(target_os = "macos")]
fn deny_only(acl: Owned, what: &Path) -> Result<(), String> {
    let mut id = ffi::ACL_FIRST_ENTRY;
    loop {
        let mut entry: ffi::Entry = std::ptr::null_mut();
        // macOS's convention: `acl_get_entry` returns 0 when it found an
        // entry and -1 past the last (Linux and FreeBSD return 1 for
        // found). A loop written for 1 would visit nothing here and pass
        // every ACL (review E1; exacl `util_common.rs`, libarchive
        // `archive_disk_acl_darwin.c`, V by read).
        // SAFETY: `acl.0` is a live `acl_t`; `entry` is written by the call.
        if unsafe { ffi::acl_get_entry(acl.0, id, &mut entry) } != 0 {
            // Review F4: only the end of the list ends the walk. Apple's
            // `acl_get_entry` sets EINVAL past the last entry (I; CI's "a
            // deny entry alone" start shows it), and any other error
            // refuses, so a failure partway never passes the entries after
            // it.
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINVAL) {
                return Ok(());
            }
            return Err(format!(
                "{}: its ACL's entries cannot be read: {e}",
                what.display()
            ));
        }
        let mut tag: std::ffi::c_int = 0;
        // SAFETY: `entry` was just handed out by `acl_get_entry` for `acl`.
        if unsafe { ffi::acl_get_tag_type(entry, &mut tag) } != 0 {
            return Err(format!(
                "{}: an ACL entry's kind cannot be read: {}",
                what.display(),
                std::io::Error::last_os_error()
            ));
        }
        if tag != ffi::ACL_EXTENDED_DENY {
            let kind = if tag == ffi::ACL_EXTENDED_ALLOW {
                "an allow entry".to_string()
            } else {
                format!("an entry of kind {tag}")
            };
            return Err(format!(
                "{} has an ACL with {kind}: only deny entries may be on derm's root copies and \
                 their folders",
                what.display()
            ));
        }
        id = ffi::ACL_NEXT_ENTRY;
    }
}

/// A null from `acl_get_*_np`: `ENOENT` on an object that exists means it
/// has no ACL (exacl's rule; review C2); anything else refuses.
#[cfg(target_os = "macos")]
fn none_or_refuse(what: &Path, exists: bool) -> Result<(), String> {
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ENOENT) && exists {
        Ok(())
    } else {
        Err(format!("{}: its ACL cannot be read: {e}", what.display()))
    }
}

/// The ACL of the open file `fd` (the descriptor that is hashed), deny
/// entries only.
#[cfg(target_os = "macos")]
pub(crate) fn fd_only_denies(fd: std::os::fd::RawFd, what: &Path) -> Result<(), String> {
    // SAFETY: `fd` is open for the call's length; the call does not take it.
    let acl = unsafe { ffi::acl_get_fd_np(fd, ffi::ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        return none_or_refuse(what, true);
    }
    deny_only(Owned(acl), what)
}

/// The ACL of `path` itself, no link followed (`acl_get_link_np`), deny
/// entries only. `path` must exist (the caller's walk `lstat`s it first).
#[cfg(target_os = "macos")]
pub(crate) fn link_only_denies(path: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{} holds a NUL", path.display()))?;
    // SAFETY: `c` is NUL-terminated and lives for the call.
    let acl = unsafe { ffi::acl_get_link_np(c.as_ptr(), ffi::ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let exists = std::fs::symlink_metadata(path).is_ok();
        return none_or_refuse(path, exists);
    }
    deny_only(Owned(acl), path)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn fd_only_denies(_fd: std::os::fd::RawFd, _what: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn link_only_denies(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::process::Command;

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("derm-acl-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&d).unwrap();
        d
    }
    fn chmod_a(entry: &str, p: &Path) {
        let s = Command::new("/bin/chmod")
            .arg("+a")
            .arg(entry)
            .arg(p)
            .status()
            .unwrap();
        assert!(s.success(), "chmod +a {entry:?}");
    }
    fn me() -> String {
        let out = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// E1: the five constants are the SDK's, by a C program compiled here.
    #[test]
    fn g2a4_e1_the_acl_constants_are_the_sdks() {
        let d = dir();
        let c = d.join("k.c");
        std::fs::write(
            &c,
            "#include <sys/acl.h>\n#include <stdio.h>\nint main(void){printf(\"%d %d %d %d %d\\n\",\
             (int)ACL_TYPE_EXTENDED,(int)ACL_FIRST_ENTRY,(int)ACL_NEXT_ENTRY,\
             (int)ACL_EXTENDED_ALLOW,(int)ACL_EXTENDED_DENY);return 0;}\n",
        )
        .unwrap();
        let bin = d.join("k");
        let s = Command::new("cc")
            .arg(&c)
            .arg("-o")
            .arg(&bin)
            .status()
            .unwrap();
        assert!(s.success(), "cc");
        let out = Command::new(&bin).output().unwrap();
        let said = String::from_utf8(out.stdout).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(
            said.trim(),
            format!(
                "{} {} {} {} {}",
                ffi::ACL_TYPE_EXTENDED,
                ffi::ACL_FIRST_ENTRY,
                ffi::ACL_NEXT_ENTRY,
                ffi::ACL_EXTENDED_ALLOW,
                ffi::ACL_EXTENDED_DENY
            )
        );
    }

    /// No ACL and deny entries pass; an allow entry refuses, also when a
    /// deny entry comes first (E1: the walk goes past the first entry).
    #[test]
    fn g2a4_e1_deny_entries_pass_and_an_allow_entry_refuses_first_or_second() {
        let d = dir();
        let who = me();
        let f = d.join("f");
        std::fs::write(&f, b"x").unwrap();
        let open = |p: &Path| std::fs::File::open(p).unwrap();
        assert_eq!(fd_only_denies(open(&f).as_raw_fd(), &f), Ok(()));
        assert_eq!(link_only_denies(&f), Ok(()));
        chmod_a(&format!("user:{who} deny delete"), &f);
        assert_eq!(fd_only_denies(open(&f).as_raw_fd(), &f), Ok(()));
        assert_eq!(link_only_denies(&f), Ok(()));
        chmod_a(&format!("user:{who} allow write"), &f);
        let listed = Command::new("/bin/ls").arg("-le").arg(&f).output().unwrap();
        let listed = String::from_utf8_lossy(&listed.stdout).to_string();
        assert!(
            listed.contains(" 0: ") && listed.contains(" 1: "),
            "two entries: {listed}"
        );
        let why = fd_only_denies(open(&f).as_raw_fd(), &f).unwrap_err();
        assert!(why.contains("allow entry"), "{why}");
        assert!(link_only_denies(&f).unwrap_err().contains("allow entry"));
        // A folder.
        let sub = d.join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(link_only_denies(&sub), Ok(()));
        chmod_a(&format!("user:{who} allow add_file"), &sub);
        assert!(link_only_denies(&sub).is_err());
        let _ = Command::new("/bin/chmod")
            .arg("-R")
            .arg("-N")
            .arg(&d)
            .status();
        let _ = std::fs::remove_dir_all(&d);
    }
}
