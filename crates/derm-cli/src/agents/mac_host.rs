//! The real [`macos::cli::Host`](super::macos::cli::Host) of `derm agents`
//! on macOS (integration B3-R2). Built on every unix so its tests run on
//! Linux too; only macOS calls it (`super::run`).
//!
//! [`MacHost`] reads, plans and runs; on its own it runs no installer.
//! [`Installing`] is the host `derm agents add` gets outside tests: the
//! same, plus lane B2's installer run on the person's yes through a
//! root-owned copy whose sha256s root checks first ([`ROOT_STEP`]; request
//! P3A-R2, as Linux's `add` runs lane L2's package, `super::ROOT_STEP`).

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

/// Lane B2's installer as derm carries it (`packaging/macos/agent-user/`):
/// `install.sh` and the undo it copies to root's folder from beside itself
/// (`install.sh` `HERE`, step 1); nothing else is read from its folder.
/// derm's own program goes with it as the file `derm` (`--derm`), so the
/// root copy C6 names is the derm the person said yes in.
pub(crate) const PACKAGE: &[(&str, &str)] = &[
    (
        "install.sh",
        include_str!("../../../../packaging/macos/agent-user/install.sh"),
    ),
    (
        "uninstall.sh",
        include_str!("../../../../packaging/macos/agent-user/uninstall.sh"),
    ),
];

/// The name derm's own program has in the root copy (`--derm`).
pub(crate) const DERM_FILE: &str = "derm";

/// The script `add` runs as root on macOS (P3A-R2): copy the package and
/// derm into a fresh root-owned folder under `$2` (`mktemp -d`, 0700),
/// check each file's sha256 there against the list derm read (`$3`) with
/// `shasum -a 256` (`sha256sum` is not on macOS, B3-R2), run `install.sh`
/// with the interpreter its first line names (`$4`) and `--derm` the
/// checked copy, remove the copy. Fixed text, every program by its
/// absolute path (case 37); every value an argument (`$1` the person's
/// folder). A name in the list is one plain word, a hash 64 of `0-9a-f`.
pub(crate) const ROOT_STEP: &str = r#"set -u
src=$1; parent=$2; sums=$3; i=$4; shift 4
d=$(/usr/bin/mktemp -d "$parent/derm-agents-install.XXXXXX") || exit 96
out() { /bin/rm -rf -- "$d"; exit "$1"; }
printf '%s' "$sums" > "$d/SHA256SUMS" || out 96
while read -r h n; do
  case "$n" in ''|*/*|.*|SHA256SUMS) out 96 ;; esac
  case "$h" in *[!0-9a-f]*) out 96 ;; esac
  [ "${#h}" -eq 64 ] || out 96
  /bin/cp -- "$src/$n" "$d/$n" || out 96
  got=$(/usr/bin/shasum -a 256 "$d/$n") || out 97
  if [ "${got%% *}" != "$h" ]; then
    echo "derm agents: the installer changed after derm read it; nothing ran" >&2
    out 97
  fi
done < "$d/SHA256SUMS"
[ -f "$d/install.sh" ] && [ -f "$d/derm" ] || out 96
"$i" "$d/install.sh" "$@" --derm "$d/derm"
out $?"#;

/// What [`Installing`] needs to run the installer as root.
pub(crate) struct Installer<'a> {
    pub sudo: PathBuf,
    pub sh: PathBuf,
    /// The root-owned folder root's copy goes in (`/private/var/lib`, root's
    /// 0755 on stock macOS: contract C3, B0-2).
    pub root_tmp: PathBuf,
    /// The `PATH` derm hands `sudo`.
    pub path_env: String,
    /// Whether `sudo`, `sh` and `root_tmp` must be root's alone (always,
    /// outside tests).
    pub check_tools: bool,
    pub package: &'a [(&'a str, &'a str)],
    /// This derm's program file, read once and carried as [`DERM_FILE`].
    pub derm: Result<PathBuf, String>,
}

impl Installer<'static> {
    /// The paths outside tests.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn real() -> Installer<'static> {
        Installer {
            sudo: PathBuf::from("/usr/bin/sudo"),
            sh: PathBuf::from("/bin/sh"),
            root_tmp: PathBuf::from("/private/var/lib"),
            path_env: "/usr/bin:/bin".into(),
            check_tools: true,
            package: PACKAGE,
            derm: std::env::current_exe().map_err(|e| format!("this derm's program: {e}")),
        }
    }
}

/// [`MacHost`] with lane B2's installer: what `derm agents` runs on macOS.
pub(crate) struct Installing<'a> {
    pub host: MacHost,
    pub installer: Installer<'a>,
}

impl Installing<'static> {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn real(settings: &Path, home: &Path) -> Installing<'static> {
        Installing {
            host: MacHost::real(settings, home),
            installer: Installer::real(),
        }
    }
}

impl Host for Installing<'_> {
    fn accounts(&mut self) -> Result<Vec<Account>, String> {
        self.host.accounts()
    }
    fn default_slug(&mut self) -> Option<String> {
        self.host.default_slug()
    }
    fn harness_path(&self, program: &str) -> Result<String, String> {
        self.host.harness_path(program)
    }
    fn write_plan(&mut self, env: &[(String, String)]) -> Result<String, String> {
        self.host.write_plan(env)
    }
    fn remove_plan(&mut self, path: &str) {
        self.host.remove_plan(path)
    }
    fn run(&mut self, argv: &[String], interactive: bool) -> Result<Option<i32>, String> {
        self.host.run(argv, interactive)
    }
    fn install(&mut self, slug: &str, label: &str) -> Result<i32, String> {
        run_installer(&self.installer, slug, label).map_err(|why| {
            format!(
                "{why}; run it yourself: {}",
                super::macos::install::installer_line(&install_args(slug, label), false)
            )
        })
    }
}

/// The installer's own words for `slug` and `label`, quoted to paste.
fn install_args(slug: &str, label: &str) -> String {
    format!(
        "--account {} --subscription {}",
        crate::agents::quote(slug),
        crate::agents::quote(label)
    )
}

/// Runs the installer as root through [`ROOT_STEP`]: the exit code of
/// `sudo` (the installer's, or 96/97 when root's copy failed or did not
/// match), or why it did not start.
pub(crate) fn run_installer(i: &Installer<'_>, slug: &str, label: &str) -> Result<i32, String> {
    let _ = (i, slug, label);
    Err("not built: P3A-R2".into())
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
        // A bare host (tests, `derm init`'s own test) runs nothing as root.
        Err(format!(
            "this host runs no installer; run it yourself: {}",
            super::macos::install::installer_line(&install_args(slug, label), false)
        ))
    }
}

#[cfg(test)]
#[path = "mac_host_tests.rs"]
mod tests;
