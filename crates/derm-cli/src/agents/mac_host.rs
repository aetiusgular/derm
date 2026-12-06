//! The real [`macos::cli::Host`](super::macos::cli::Host) of `derm agents`
//! on macOS (integration B3-R2). Built on every unix so its tests run on
//! Linux too; only macOS calls it (`super::run`).

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::macos::cli::Host;
use super::macos::install::Os;
use super::registry::Account;

/// Where `derm agents` reads and writes on macOS.
pub(crate) struct MacHost {
    /// C1's file (`/private/etc/derm/agents.json`).
    pub registry: PathBuf,
    /// The folder the registry's trust starts at (`/` outside tests).
    pub registry_root: PathBuf,
    /// The owner every part of the registry's path must have (root).
    pub registry_owner: u32,
    /// The person's `~/.derm/settings.json` (`agents.default`).
    pub settings: PathBuf,
    /// derm's root folder (`/usr/local/lib/derm`, contract C6); harness
    /// programs are its `bin/<program>`.
    pub lib: PathBuf,
    pub lib_root: PathBuf,
    pub lib_owner: u32,
    /// The person's folder for sign-in plan files (0700, theirs).
    pub plans: PathBuf,
}

impl MacHost {
    /// The paths outside tests, for the person whose home is `home`.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn real(settings: &Path, home: &Path) -> MacHost {
        MacHost {
            registry: PathBuf::from(super::macos::install::agents_path(Os::MacOs)),
            registry_root: PathBuf::from("/"),
            registry_owner: 0,
            settings: settings.to_path_buf(),
            lib: PathBuf::from(super::macos::install::apply::ROOT_LIB),
            lib_root: PathBuf::from("/"),
            lib_owner: 0,
            plans: home.join(".derm").join("plans"),
        }
    }

    /// The plans folder, made 0700 when missing; refused when it is a link,
    /// not the caller's, or open to group or others.
    fn plans_dir(&self) -> Result<&Path, String> {
        let d = &self.plans;
        if let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)
        {
            return Err(format!("{}: {e}", d.display()));
        }
        let m = std::fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if !m.file_type().is_dir() {
            return Err(format!("{} is not a folder", d.display()));
        }
        if m.uid() != derm_core::platform::effective_user() || m.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} must be yours and 0700 (it holds the sign-in's plan)",
                d.display()
            ));
        }
        Ok(d)
    }
}

/// A program's file name: `[A-Za-z0-9._-]`, not starting with a dot.
fn plain_program(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('.')
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl Host for MacHost {
    fn accounts(&mut self) -> Result<Vec<Account>, String> {
        match std::fs::symlink_metadata(&self.registry) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            _ => {}
        }
        let r = crate::run::user::accounts::load_registry(
            &self.registry,
            &self.registry_root,
            self.registry_owner,
            Os::MacOs,
        )?;
        Ok(r.accounts.into_iter().map(super::registry::ours).collect())
    }

    fn default_slug(&mut self) -> Option<String> {
        crate::run::user::accounts::default_from(&self.settings).0
    }

    fn harness_path(&self, program: &str) -> Result<String, String> {
        if !plain_program(program) {
            return Err(format!("{program:?} is not a plain program name"));
        }
        let p = self.lib.join("bin").join(program);
        let install = || {
            format!(
                "install {program} as root at {} (root:wheel, 0755; contract C6)",
                p.display()
            )
        };
        let m = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("{}: {e}; {}", p.display(), install()))?;
        crate::run::user::anchor::trusted_path(&p, &self.lib_root, self.lib_owner)
            .map_err(|why| format!("{why}; {}", install()))?;
        let mode = m.permissions().mode();
        if !m.file_type().is_file() || mode & 0o111 == 0 || mode & 0o022 != 0 {
            return Err(format!(
                "{} is not a program only its owner can change; {}",
                p.display(),
                install()
            ));
        }
        Ok(p.display().to_string())
    }

    fn write_plan(&mut self, env: &[(String, String)]) -> Result<String, String> {
        let text = crate::run::user::macos::launch::encode_plan(env)?;
        let d = self.plans_dir()?;
        let f = d.join(format!("login-{}", uuid::Uuid::new_v4().simple()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&f)
            .map_err(|e| format!("{}: {e}", f.display()))?;
        if let Err(e) = file.write_all(text.as_bytes()) {
            let _ = std::fs::remove_file(&f);
            return Err(format!("{}: {e}", f.display()));
        }
        Ok(f.display().to_string())
    }

    fn remove_plan(&mut self, path: &str) {
        let p = Path::new(path);
        if p.parent() == Some(self.plans.as_path())
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("login-"))
        {
            let _ = std::fs::remove_file(p);
        }
    }

    fn run(&mut self, argv: &[String], interactive: bool) -> Result<Option<i32>, String> {
        let (prog, rest) = argv.split_first().ok_or("nothing to run")?;
        let io = || {
            if interactive {
                Stdio::inherit()
            } else {
                Stdio::null()
            }
        };
        Command::new(prog)
            .args(rest)
            .env_clear()
            .stdin(io())
            .stdout(io())
            .stderr(io())
            .status()
            .map(|s| s.code())
            .map_err(|e| format!("{prog}: {e}"))
    }

    fn install(&mut self, slug: &str, label: &str) -> Result<i32, String> {
        // Lane B2's installer is a root step the person runs (its account
        // steps wait on `derm agents macos-install`, B2's request 2):
        // derm does not run it from here yet.
        Err(format!(
            "derm does not run the installer on macOS yet; run it yourself: {}",
            super::macos::install::installer_line(
                &format!(
                    "--account {} --subscription {}",
                    crate::agents::quote(slug),
                    crate::agents::quote(label)
                ),
                false
            )
        ))
    }
}

#[cfg(test)]
#[path = "mac_host_tests.rs"]
mod tests;
