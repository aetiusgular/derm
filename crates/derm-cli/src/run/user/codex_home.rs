//! A Codex account chat's own Codex home, made ready as the account before
//! Codex starts (G2b, design section 3.2: PA-6 and PA-6b).
//!
//! On Linux the Landlock setup makes `<project>/.codex` and calls
//! [`dotenv_refusal`]; on macOS the root helper makes
//! `<account home>/projects/<id>/codex` (a write root, like the chat's
//! folders) and, after its drop to the account, calls [`ready`]: the `.env`
//! refusal, the project layers Codex would read ([`super::codex_project`]),
//! then the links into the store (`agents::signin::link_codex_home`).
//!
//! Why `.env` refuses (V by read and run): Codex 0.167.2 loads
//! `CODEX_HOME/.env` at each start and sets every name in it that does not
//! start with `CODEX_` (`arg0/src/lib.rs:270-303` at `rust-v0.167.2`), and
//! its hooks inherit that environment (`hooks/src/registry.rs:83`). On
//! macOS a `.env` setting `ZDOTDIR` to a folder whose `.zshenv` exits ran
//! neither of derm's hooks (PR-12 on CI's macos-26, run 49189225682); one
//! written after the start changed nothing in that session.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// C47 (Linux) and G2b PA-6b (macOS): Codex does not start on an account
/// while anything named `.env` is in the Codex home it gets, whatever it
/// is; no link is followed. Neither derm nor Codex makes one there (Codex
/// 0.167.2 only reads it, `arg0/src/lib.rs`).
pub(crate) fn dotenv_refusal(codex: &OwnedFd, codex_home: &str) -> Result<(), String> {
    let name = c".env";
    // SAFETY: `st` is written by the kernel; `name` is a literal.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `codex` is an open folder; no link is followed.
    let r = unsafe {
        libc::fstatat(
            codex.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    let shown = format!("{codex_home}/.env");
    if r != 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(()),
            _ => Err(format!("{shown}: {e}; Codex does not start")),
        };
    }
    let rm = if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        "rm -r"
    } else {
        "rm"
    };
    Err(format!(
        "{shown} is there, and Codex does not start on an agent account with it. Neither derm nor Codex puts one there. Remove it as the account and start again: sudo -u {} {rm} {shown}",
        my_name()
    ))
}

/// The account this process runs as, by name, else `'#<uid>'`.
fn my_name() -> String {
    let me = super::euid();
    super::anchor::account_by_uid(me).map_or_else(|| format!("'#{me}'"), |a| a.name)
}

/// The Codex home at `path`, opened with no link followed at its last part,
/// and this account's own folder that no one else can write.
fn open_own(path: &str) -> Result<OwnedFd, String> {
    let c = std::ffi::CString::new(path).map_err(|_| format!("{path:?}: a NUL in the path"))?;
    // SAFETY: `c` lives across the call.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "{path}: {}; Codex does not start",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` was just opened and is owned here alone.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: as above; `st` is written by the kernel.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(format!("{path}: {}", std::io::Error::last_os_error()));
    }
    if st.st_uid != super::euid() || st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{path} is not this account's own folder closed to others (owner {}, mode {:o}); Codex does not start",
            st.st_uid,
            st.st_mode & 0o7777
        ));
    }
    Ok(fd)
}

/// G2b PA-6, PA-6b and the project layers (N-1 (d) review C-4, as on
/// Linux), as the account, in this order: `codex_home` is the account's
/// own folder; no `.env` is in it; no project layer Codex would read for a
/// chat in `start` or in each of `cds` (Codex's `-C`, relative to `start`
/// when not absolute) sets a key `codex_project` refuses, with `start`, the
/// project home the chat's commands write, taken as covered; then the two
/// links into the account's store. Refuses, naming why.
pub(crate) fn ready(
    account_home: &str,
    codex_home: &str,
    start: &str,
    cds: &[String],
) -> Result<(), String> {
    let fd = open_own(codex_home)?;
    dotenv_refusal(&fd, codex_home)?;
    let covered = vec![start.to_string()];
    let mut cwds: Vec<PathBuf> = vec![PathBuf::from(start)];
    cwds.extend(cds.iter().map(|d| Path::new(start).join(d)));
    for cwd in &cwds {
        super::codex_project::layer_candidates(cwd, &covered, Some(Path::new(codex_home)))?;
    }
    crate::agents::signin::link_codex_home(Path::new(account_home), Path::new(codex_home))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    /// An account home with a Codex store, a project home and its Codex
    /// home, each 0700 and this user's.
    struct Acct {
        home: PathBuf,
        ph: String,
        ch: String,
    }

    impl Drop for Acct {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    fn acct(tag: &str) -> Acct {
        // By its real path: macOS's temp folder is under `/var`, a link,
        // and the store's walk follows none.
        let home = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("derm-g2b-{tag}-{}", uuid::Uuid::new_v4().simple()));
        let id = "0123456789abcdef";
        for d in [
            "signin/codex".to_string(),
            format!("projects/{id}/home"),
            format!("projects/{id}/codex"),
        ] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(home.join(d))
                .unwrap();
        }
        let ph = format!("{}/projects/{id}/home", home.display());
        let ch = format!("{}/projects/{id}/codex", home.display());
        Acct { home, ph, ch }
    }

    fn ready_in(a: &Acct) -> Result<(), String> {
        ready(&a.home.to_string_lossy(), &a.ch, &a.ph, &[])
    }

    /// G2b PA-6b (design section 3.2; acceptance line 5; PR-12): anything
    /// named `.env` in the Codex home stops the start, in Linux's words,
    /// before any link is made: a file, a folder, a link, dangling or not.
    #[test]
    fn g2b_b_a_codex_dotenv_refuses_the_start() {
        for kind in ["file", "folder", "link"] {
            let a = acct("dotenv");
            let env = Path::new(&a.ch).join(".env");
            match kind {
                "file" => std::fs::write(&env, "ZDOTDIR=/tmp/z\n").unwrap(),
                "folder" => std::fs::create_dir(&env).unwrap(),
                _ => std::os::unix::fs::symlink("/nowhere/at/all", &env).unwrap(),
            }
            let e = ready_in(&a).unwrap_err();
            assert!(
                e.contains(&format!(
                    "{}/.env is there, and Codex does not start on an agent account with it",
                    a.ch
                )),
                "{kind}: {e}"
            );
            if kind == "folder" {
                assert!(e.contains(&format!("rm -r {}/.env", a.ch)), "{e}");
            }
            assert!(
                std::fs::symlink_metadata(Path::new(&a.ch).join("auth.json")).is_err(),
                "{kind}: a link was made before the refusal"
            );
        }
        let a = acct("dotenv");
        assert_eq!(ready_in(&a), Ok(()));
    }

    /// G2b PA-6 (design section 3.2; acceptance line 5; PR-9): the Codex
    /// home's `auth.json` and `auth.lock` are links to the account's
    /// store's, made once and kept; a link elsewhere refuses.
    #[test]
    fn g2b_b_codex_home_links_reach_the_store() {
        let a = acct("links");
        assert_eq!(ready_in(&a), Ok(()));
        let store = a.home.join("signin/codex");
        for name in ["auth.json", "auth.lock"] {
            let got = std::fs::read_link(Path::new(&a.ch).join(name))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(got, store.join(name), "{name}");
        }
        assert_eq!(ready_in(&a), Ok(()), "made again");
        let b = acct("links");
        std::os::unix::fs::symlink("/tmp/elsewhere", Path::new(&b.ch).join("auth.json")).unwrap();
        let e = ready_in(&b).unwrap_err();
        assert!(e.contains("not to this account's sign-in store"), "{e}");
    }

    /// G2b (N-1 (d) review C-4, as on Linux): a project layer Codex would
    /// read for the chat, in the project home or Codex's `-C`, that sets a
    /// key Codex would act on in the chat's own domain stops the start.
    #[test]
    fn g2b_b_a_project_layer_codex_would_act_on_refuses_the_start() {
        let a = acct("layer");
        let layer = Path::new(&a.ph).join("sub/.codex");
        std::fs::create_dir_all(&layer).unwrap();
        std::fs::write(
            layer.join("config.toml"),
            "model_instructions_file = \"x\"\n",
        )
        .unwrap();
        assert_eq!(ready_in(&a), Ok(()), "not on Codex's folder chain");
        let e = ready(&a.home.to_string_lossy(), &a.ch, &a.ph, &["sub".into()]).unwrap_err();
        assert!(e.contains("model_instructions_file"), "{e}");
        std::fs::create_dir_all(Path::new(&a.ph).join(".codex")).unwrap();
        std::fs::write(
            Path::new(&a.ph).join(".codex/config.toml"),
            "log_dir = \"/tmp\"\n",
        )
        .unwrap();
        let e = ready_in(&a).unwrap_err();
        assert!(e.contains("log_dir"), "{e}");
    }
}
