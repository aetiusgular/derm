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
    /// G2a line 4: the pins a harness's bytes must match (this build's
    /// arch), and in a test build the stand-ins (`harness_pins`).
    pub pins: Vec<&'static super::macos::harness_pins::Pin>,
    pub standins: &'static [(&'static str, &'static [u8])],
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
            pins: super::macos::harness_pins::pins_for(std::env::consts::ARCH),
            standins: super::macos::harness_pins::STANDINS,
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
/// derm's own program goes with it as the file `derm` (`--derm`): the bytes
/// of this derm's program file as `add` read them before the person's yes
/// (the file at `current_exe()` then, which is not proven to be the
/// running image), hash-checked as root.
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
/// checked copy, remove the copy, on a signal too (review 1 P4C-3; the
/// traps are set before the folder is made, review 3 I2). Fixed
/// text, every program by its absolute path (case 37); every value an
/// argument (`$1` the person's folder). A list line is `<hash>  <name>
/// <size>` ([`super::root_list`]): a name one plain word, a hash 64 of
/// `0-9a-f`, a size decimal digits. Root reads only a regular file there,
/// never through a link, and at most its size plus one byte, into a file
/// the shell makes (P4C-1: `cp` follows a link and reads a device or FIFO
/// without bound, file_cmds-479 `cp/cp.c:224`; P4C-2: so no extended
/// attribute or ACL rides along, `cp/utils.c:467`, `:491`).
pub(crate) const ROOT_STEP: &str = r#"set -u
src=$1; parent=$2; sums=$3; i=$4; shift 4
d=''
out() { [ -z "$d" ] || /bin/rm -rf -- "$d"; exit "$1"; }
trap 'out 130' INT
trap 'out 143' TERM
trap 'out 129' HUP
d=$(/usr/bin/mktemp -d "$parent/derm-agents-install.XXXXXX") || out 96
changed() { echo "derm agents: the installer changed after derm read it; nothing ran" >&2; out 97; }
printf '%s' "$sums" > "$d/SHA256SUMS" || out 96
while read -r h n s; do
  case "$n" in ''|*/*|.*|SHA256SUMS) out 96 ;; esac
  case "$h" in *[!0-9a-f]*) out 96 ;; esac
  [ "${#h}" -eq 64 ] || out 96
  case "$s" in ''|*[!0-9]*|0?*) out 96 ;; esac
  [ -f "$src/$n" ] && [ ! -L "$src/$n" ] || changed
  /usr/bin/head -c "$((s + 1))" < "$src/$n" > "$d/$n" || out 96
  got=$(/usr/bin/shasum -a 256 "$d/$n") || out 97
  [ "${got%% *}" = "$h" ] || changed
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
    /// This derm's program file, read once before the yes ([`prepare`]) and
    /// carried as [`DERM_FILE`].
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
    /// This derm's program, read before the yes.
    pub derm: Option<Vec<u8>>,
}

impl Installing<'static> {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn real(settings: &Path, home: &Path) -> Installing<'static> {
        Installing {
            host: MacHost::real(settings, home),
            installer: Installer::real(),
            derm: None,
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
    fn prepare_install(&mut self) -> Result<Option<String>, String> {
        let (path, bytes) = prepare(&self.installer)?;
        let shown = format!(
            "this derm, read now: {} (sha256 {}); root installs these bytes, not what is at that path after your yes",
            path.display(),
            super::sha256_hex(&bytes)
        );
        self.derm = Some(bytes);
        Ok(Some(shown))
    }
    fn install(&mut self, slug: &str, label: &str) -> Result<i32, String> {
        // `add` read it before the yes; any other caller reads it now.
        let derm = match self.derm.take() {
            Some(d) => Ok(d),
            None => prepare(&self.installer).map(|(_, d)| d),
        };
        derm.and_then(|d| run_prepared(&self.installer, &d, slug, label))
            .map_err(|why| {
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

/// Every check root's run needs, before sudo: the package derm would run,
/// root's folder by its absolute path, and (outside tests) `sudo`, `sh` and
/// that folder root's alone. The installer's interpreter.
fn checks(i: &Installer<'_>) -> Result<&'static str, String> {
    let (interp, _) = super::package_check(i.package)?;
    if i.package.iter().any(|(n, _)| *n == DERM_FILE) {
        return Err(format!("the installer package names a file {DERM_FILE:?}"));
    }
    if !i.root_tmp.is_absolute() {
        return Err(format!(
            "{} is not an absolute folder",
            i.root_tmp.display()
        ));
    }
    if i.check_tools {
        super::trusted(&i.sudo)?;
        super::trusted(&i.sh)?;
        crate::run::user::anchor::trusted_path(&i.root_tmp, Path::new("/"), 0)
            .map_err(|why| format!("{why}: root's copy goes only in a folder of root's alone"))?;
    }
    Ok(interp)
}

/// [`checks`], then this derm's program file read once (review 1 P4C-4:
/// `add` calls this before the person's yes, so root gets the bytes read
/// then, not whatever is at that path after): its path and bytes.
pub(crate) fn prepare(i: &Installer<'_>) -> Result<(PathBuf, Vec<u8>), String> {
    checks(i)?;
    let path = i.derm.as_ref().map_err(|e| e.clone())?;
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((path.clone(), bytes))
}

/// Runs the installer as root through [`ROOT_STEP`], reading this derm now
/// ([`prepare`]): the exit code of `sudo` (the installer's, or 96/97 when
/// root's copy failed or did not match), or why it did not start. Tests
/// only: `add` goes through [`Installing`], which reads before the yes.
#[cfg(test)]
pub(crate) fn run_installer(i: &Installer<'_>, slug: &str, label: &str) -> Result<i32, String> {
    let (_, derm) = prepare(i)?;
    run_prepared(i, &derm, slug, label)
}

/// Runs the installer as root through [`ROOT_STEP`] with `derm`, the bytes
/// [`prepare`] read; the checks run again first.
fn run_prepared(i: &Installer<'_>, derm: &[u8], slug: &str, label: &str) -> Result<i32, String> {
    let interp = checks(i)?;
    let files: Vec<(&str, &[u8])> = i
        .package
        .iter()
        .map(|(n, t)| (*n, t.as_bytes()))
        .chain([(DERM_FILE, derm)])
        .collect();
    let list = super::root_list(&files);
    let dir = super::private_dir()?;
    let wrote = files
        .iter()
        .try_for_each(|(n, b)| super::write_new(&dir.join(n), b));
    let ran = wrote.and_then(|()| {
        let mut c = Command::new(&i.sudo);
        c.env_clear().env("PATH", &i.path_env);
        for k in ["TERM", "COLORTERM", "LANG", "LC_ALL"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.arg("--")
            .arg(&i.sh)
            .arg("-c")
            .arg(ROOT_STEP)
            .arg("derm-agents-install")
            .arg(&dir)
            .arg(&i.root_tmp)
            .arg(&list)
            .arg(interp)
            .args(["--account", slug, "--subscription", label])
            .status()
            .map_err(|e| format!("{}: {e}", i.sudo.display()))
    });
    let _ = std::fs::remove_dir_all(&dir);
    // Killed by a signal: no code, so not 0.
    ran.map(|s| s.code().unwrap_or(128))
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
        // G2a line 4: the same pin check the root helper makes, before sudo.
        let trust = super::macos::harness_pins::Trust {
            from: &self.lib_root,
            owner: self.lib_owner,
            pins: self.pins.clone(),
            standins: self.standins,
        };
        super::macos::harness_pins::check_installed(&p, &trust)
            .map_err(|why| format!("{why}; {}", install()))?;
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

    fn prepare_install(&mut self) -> Result<Option<String>, String> {
        Ok(None)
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
