//! The root copy's account steps on macOS (integration p3a, lane B2's
//! request 2): `derm agents macos-install`, `macos-uninstall` and `check`,
//! wired to [`super::apply`]'s runners on a [`Host`].
//!
//! Each runs only as root (euid 0) and only from derm's root copy (contract
//! C6: `/usr/local/lib/derm/bin/derm`, every folder from `/` root's alone,
//! [`apply::root_copy_ok`]); the person is `SUDO_USER`, checked to be a
//! plain login name (not root) whose uid is the audit session's user the
//! kernel names (`getauid`, as the root helper reads it,
//! `run/user/macos/helper.rs`; that `sudo` keeps the audit user is I, M1).
//!
//! The registry (contract C1, `/private/etc/derm/agents.json`) is read and
//! written through the host: read only when it and every folder from `/`
//! are root's alone and none a link, and parsed whole by the one parser
//! (`run::user::accounts::parse_os`); written whole, checked by the same
//! parser before it goes to disk.
//!
//! **The account steps run through [`apply::SessionDrop`]** (contract C5:
//! as the account, in a new `SessionCreate` session). There is no real
//! drop yet (the root helper's new modes are being designed), so the real
//! host carries [`apply::NoSession`], which refuses: an install stops at
//! the keychain, after the account exists. So the install writes the
//! account into the registry **before** its first system change, and the
//! undo (`uninstall.sh --account <slug>`, i.e. `macos-uninstall`) finds
//! it there and removes what was made (contract C2 (3)); a second install
//! of the same slug refuses until then.

use super::apply::{self, Host, InstallSpec};
use super::{agent_home, agents_path, Os, Probes, Verdict};
use crate::run::user::accounts::{parse_os, Account, Registry};
use crate::run::user::slug::{plain_slug, GROUP, PREFIX};

/// derm's root copy (contract C6).
pub(crate) fn root_derm() -> String {
    format!("{}/bin/derm", apply::ROOT_LIB)
}

/// The undo the person runs, from where only root writes (B2's
/// `install.sh`).
pub(crate) fn undo_line(slug: &str) -> String {
    format!(
        "sudo {}/agent-user/uninstall.sh --account {slug}",
        apply::ROOT_LIB
    )
}

/// The registry's lock (fix 1a, review 1 L2): root's, 0600, beside C1 in
/// the folder `install.sh` makes (step 1), held from the registry's read to
/// its write and every step between, by install and uninstall alike.
pub(crate) const REGISTRY_LOCK: &str = "/private/etc/derm/agents.lock";

/// The harnesses whose `signin/<harness>/` folders an account gets (C10;
/// Linux's layout makes the same three, `packaging/linux/agent-user/
/// install-account.sh` step 5).
pub(crate) const HARNESSES: &[&str] = &["claude-code", "codex", "pi"];

/// What the root steps read from the process and the kernel.
pub(crate) trait RootEnv {
    /// The effective uid.
    fn euid(&self) -> u32;
    /// This program's path (`std::env::current_exe`).
    fn current_exe(&self) -> Result<String, String>;
    /// `SUDO_USER`, as sudo set it.
    fn sudo_user(&self) -> Option<String>;
    /// The uid of the login `name` (`getpwnam`), `None` when there is none.
    fn uid_of(&self, name: &str) -> Option<u32>;
    /// The audit session's user (`getauid`).
    fn audit_uid(&self) -> Result<u32, String>;
}

/// The person, checked: `SUDO_USER` a plain login name that is not root,
/// whose uid is the audit session's user (so a `SUDO_USER` set by hand in
/// a root shell names nobody else).
pub(crate) fn person(env: &dyn RootEnv) -> Result<(String, u32), String> {
    let name = env
        .sudo_user()
        .filter(|n| !n.is_empty())
        .ok_or("SUDO_USER is not set: run it with sudo, as the person the accounts are for")?;
    // The sudoers rule's own check of a plain login name, and not root.
    apply::sudoers_rule(&name)?;
    let uid = env
        .uid_of(&name)
        .ok_or_else(|| format!("SUDO_USER {name:?} is not a user on this Mac"))?;
    if uid == 0 {
        return Err(format!("SUDO_USER {name:?} is root"));
    }
    let auid = env.audit_uid()?;
    if auid == 0 || auid == u32::MAX {
        return Err(
            "the audit session's user is root or unset: run it with sudo from the person's own sign-in"
                .into(),
        );
    }
    if auid != uid {
        return Err(format!(
            "SUDO_USER {name:?} (uid {uid}) is not the audit session's user (uid {auid})"
        ));
    }
    Ok((name, uid))
}

/// Root, from the root copy.
pub(crate) fn root_copy_and_root(env: &dyn RootEnv, host: &dyn Host) -> Result<(), String> {
    if env.euid() != 0 {
        return Err("run as root, by the installer (sudo)".into());
    }
    let exe = env.current_exe()?;
    let want = root_derm();
    if exe != want {
        return Err(format!(
            "this derm is {exe}, not derm's root copy {want} (contract C6)"
        ));
    }
    apply::root_copy_ok(host, &want)
}

/// The registry as the host finds it: `None` when it is not there; `Err`
/// when it is there and not root's alone, a link, or not C1's shape.
pub(crate) fn read_registry(host: &dyn Host) -> Result<Option<Registry>, String> {
    let path = agents_path(Os::MacOs);
    match host.lstat(path) {
        None => return Ok(None),
        Some(s) if s.link || s.dir || s.uid != 0 || s.mode & 0o022 != 0 => {
            return Err(format!(
                "{path} is not a file of root's only root can change"
            ))
        }
        Some(_) => {}
    }
    apply::parents_root_owned(host, path)?;
    let text = host
        .read(path)
        .ok_or_else(|| format!("{path}: could not be read"))?;
    parse_os(&text, Os::MacOs)
        .map(Some)
        .map_err(|e| format!("{path}: {e}"))
}

/// C1's text for `accounts` and `gid`, checked by the reader's own parser
/// before it is written.
pub(crate) fn registry_text(accounts: &[Account], gid: u32) -> Result<String, String> {
    let list: Vec<serde_json::Value> = accounts
        .iter()
        .map(|a| {
            serde_json::json!({
                "name": a.name,
                "uid": a.uid,
                "subscription": a.subscription,
                "home": a.home,
            })
        })
        .collect();
    let v = serde_json::json!({
        "version": 1,
        "group": GROUP,
        "gid": gid,
        "accounts": list,
    });
    let mut text = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
    text.push('\n');
    parse_os(&text, Os::MacOs).map_err(|e| format!("not written: {e}"))?;
    Ok(text)
}

fn write_registry(host: &mut dyn Host, accounts: &[Account], gid: u32) -> Result<(), String> {
    let text = registry_text(accounts, gid)?;
    apply::write_checked(host, agents_path(Os::MacOs), &text, 0o644)
}

fn dscl_list(host: &mut dyn Host, what: &str, key: &str) -> Result<String, String> {
    let r = host.run(
        &[
            apply::DSCL.to_string(),
            ".".into(),
            "-list".into(),
            what.into(),
            key.into(),
        ],
        None,
    );
    if r.code != 0 {
        return Err(format!(
            "`dscl . -list {what} {key}` failed ({}): {}",
            r.code,
            r.out.trim()
        ));
    }
    Ok(r.out)
}

/// The words after `--account` and `--subscription` (each once), nothing
/// else.
fn flags(args: &[String], allowed: &[&str]) -> Result<Vec<(String, String)>, String> {
    let mut got: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let f = args[i].as_str();
        if !allowed.contains(&f) {
            return Err(format!("unknown argument {f:?}"));
        }
        let v = args.get(i + 1).ok_or(format!("{f} needs a value"))?;
        if got.iter().any(|(k, _)| k == f) {
            return Err(format!("{f} given twice"));
        }
        got.push((f.to_string(), v.clone()));
        i += 2;
    }
    Ok(got)
}

fn flag<'a>(got: &'a [(String, String)], f: &str) -> Option<&'a str> {
    got.iter().find(|(k, _)| k == f).map(|(_, v)| v.as_str())
}

/// What a root step printed and its exit.
#[derive(Debug, Default)]
pub(crate) struct Said {
    pub out: Vec<String>,
    pub err: Vec<String>,
    pub code: u8,
}

impl Said {
    fn fail(mut self, code: u8, why: impl Into<String>) -> Self {
        self.err.push(format!("derm agents: {}", why.into()));
        self.code = code;
        self
    }
}

/// `derm agents macos-install --account <slug> --subscription <label>`.
pub(crate) fn install(env: &dyn RootEnv, host: &mut dyn Host, args: &[String]) -> Said {
    let said = Said::default();
    let got = match flags(args, &["--account", "--subscription"]) {
        Ok(g) => g,
        Err(e) => {
            return said.fail(
                2,
                format!(
                    "{e}; usage: derm agents macos-install --account <slug> --subscription <label>"
                ),
            )
        }
    };
    let (Some(slug), Some(label)) = (flag(&got, "--account"), flag(&got, "--subscription")) else {
        return said.fail(
            2,
            "usage: derm agents macos-install --account <slug> --subscription <label>",
        );
    };
    if !plain_slug(slug) {
        return said.fail(2, format!("--account {slug:?} is not a plain slug"));
    }
    // Fix 1a (review 1 L1): the label lane B3's `add` takes, no other.
    // Exit 1, as C1's own parser's refusal of a label (below) was.
    if !crate::agents::registry::label_ok(label) {
        return said.fail(
            1,
            format!(
                "--subscription {:?}: a subscription label is 1 to {} characters with no control or format characters and no space at either end",
                crate::agents::registry::shown(label),
                crate::agents::registry::LABEL_MAX
            ),
        );
    }
    if let Err(e) = root_copy_and_root(env, host) {
        return said.fail(1, e);
    }
    let (person, _) = match person(env) {
        Ok(p) => p,
        Err(e) => return said.fail(1, e),
    };
    let _held = match host.lock(REGISTRY_LOCK) {
        Ok(g) => g,
        Err(e) => return said.fail(1, format!("{e}; nothing changed")),
    };
    install_checked(host, slug, label, &person)
}

fn install_checked(host: &mut dyn Host, slug: &str, label: &str, person: &str) -> Said {
    let mut said = Said::default();
    let name = format!("{PREFIX}{slug}");
    let registry = match read_registry(host) {
        Ok(r) => r,
        Err(e) => return said.fail(1, format!("{e}; nothing changed")),
    };
    let group = apply::read_group(host, GROUP);
    let (mut accounts, gid, group_exists) = match (&registry, &group) {
        (_, apply::Existing::NotOurs(why)) => {
            return said.fail(1, format!("{why}; nothing changed"))
        }
        (Some(r), g) => {
            let Some(gid) = r.gid else {
                return said.fail(1, "the registry names no gid; nothing changed");
            };
            if *g == apply::Existing::Gone {
                // Fix 1a (review 2 low 6): C1 is written before the group
                // is made, so "registry, no group" is reachable; the group
                // is made again with C1's gid only while no other group
                // holds it.
                let listing = match dscl_list(host, "/Groups", "PrimaryGroupID") {
                    Ok(l) => l,
                    Err(e) => return said.fail(1, format!("{e}; nothing changed")),
                };
                match apply::id_holder(&listing, gid) {
                    Ok(None) => {}
                    Ok(Some(other)) => {
                        return said.fail(
                            1,
                            format!(
                                "the registry's gid {gid} is {other:?}'s now, and the group {GROUP} is not there: undo derm's accounts first; nothing changed"
                            ),
                        )
                    }
                    Err(e) => return said.fail(1, format!("{e}; nothing changed")),
                }
            }
            (r.accounts.clone(), gid, *g == apply::Existing::Ours)
        }
        (None, apply::Existing::Ours) => {
            return said.fail(
                1,
                format!(
                    "the group {GROUP} is there but derm's registry is not: remove the group (or what made it) first; nothing changed"
                ),
            )
        }
        (None, _) => {
            let listing = match dscl_list(host, "/Groups", "PrimaryGroupID") {
                Ok(l) => l,
                Err(e) => return said.fail(1, format!("{e}; nothing changed")),
            };
            match apply::free_id(&listing) {
                Ok(g) => (Vec::new(), g, false),
                Err(e) => return said.fail(1, format!("{e}; nothing changed")),
            }
        }
    };
    if accounts.iter().any(|a| a.name == name) {
        return said.fail(
            1,
            format!(
                "{name} is in the registry already; to start again, undo it first: {}",
                undo_line(slug)
            ),
        );
    }
    let mut listing = match dscl_list(host, "/Users", "UniqueID") {
        Ok(l) => l,
        Err(e) => return said.fail(1, format!("{e}; nothing changed")),
    };
    for a in &accounts {
        listing.push_str(&format!("\n{} {}", a.name, a.uid));
    }
    let uid = match apply::free_id(&listing) {
        Ok(u) => u,
        Err(e) => return said.fail(1, format!("{e}; nothing changed")),
    };
    accounts.push(Account {
        name: name.clone(),
        uid,
        subscription: label.to_string(),
        home: agent_home(Os::MacOs, slug),
    });
    // C1 first: the undo reads the account from here (module doc).
    if let Err(e) = write_registry(host, &accounts, gid) {
        return said.fail(1, format!("the registry: {e}; nothing changed"));
    }
    said.out.push(format!(
        "{}: {name} (uid {uid}, group {GROUP} gid {gid})",
        agents_path(Os::MacOs)
    ));
    let all_uids: Vec<u32> = accounts.iter().map(|a| a.uid).collect();
    let spec = InstallSpec {
        account: apply::AccountSpec {
            name: &name,
            uid,
            gid,
            harnesses: HARNESSES,
        },
        all_uids: &all_uids,
        group_exists,
        person,
        person_home_acl: None,
    };
    match apply::run_install(host, &spec) {
        Ok(done) => {
            said.out.extend(done);
            said.out.push(format!("{name} is set up"));
            said
        }
        Err(e) => said.fail(
            1,
            format!(
                "the install stopped: {e}. {name} stays in the registry so the undo finds what was made: {}",
                undo_line(slug)
            ),
        ),
    }
}

/// `derm agents macos-uninstall --account <slug>`.
pub(crate) fn uninstall(env: &dyn RootEnv, host: &mut dyn Host, args: &[String]) -> Said {
    let said = Said::default();
    let got = match flags(args, &["--account"]) {
        Ok(g) => g,
        Err(e) => {
            return said.fail(
                2,
                format!("{e}; usage: derm agents macos-uninstall --account <slug>"),
            )
        }
    };
    let Some(slug) = flag(&got, "--account") else {
        return said.fail(2, "usage: derm agents macos-uninstall --account <slug>");
    };
    if !plain_slug(slug) {
        return said.fail(2, format!("--account {slug:?} is not a plain slug"));
    }
    if let Err(e) = root_copy_and_root(env, host) {
        return said.fail(1, e);
    }
    let (person, _) = match person(env) {
        Ok(p) => p,
        Err(e) => return said.fail(1, e),
    };
    let _held = match host.lock(REGISTRY_LOCK) {
        Ok(g) => g,
        Err(e) => return said.fail(1, format!("{e}; nothing removed")),
    };
    uninstall_checked(host, slug, &person)
}

fn uninstall_checked(host: &mut dyn Host, slug: &str, person: &str) -> Said {
    let mut said = Said::default();
    let name = format!("{PREFIX}{slug}");
    let registry = match read_registry(host) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return said.fail(
                1,
                format!(
                    "no registry at {}: derm knows no account to remove",
                    agents_path(Os::MacOs)
                ),
            )
        }
        Err(e) => return said.fail(1, format!("{e}; nothing removed")),
    };
    let Some(gid) = registry.gid else {
        return said.fail(1, "the registry names no gid; nothing removed");
    };
    if !registry.accounts.iter().any(|a| a.name == name) {
        return said.fail(1, format!("{name} is not in the registry; nothing removed"));
    }
    let (sudoers_file, _) = match apply::sudoers_rule(person) {
        Ok(r) => r,
        Err(e) => return said.fail(1, e),
    };
    // C2 (4): exactly the entry the installer recorded, on the home it
    // recorded; a record that is not two lines refuses.
    let record = host.read(apply::HOME_ACL_RECORD);
    let (acl_home, acl) = match record.as_deref().map(|t| t.lines().collect::<Vec<_>>()) {
        None => (format!("/Users/{person}"), None),
        Some(l) if l.len() == 2 => (l[0].to_string(), Some(l[1].to_string())),
        Some(_) => {
            return said.fail(
                1,
                format!(
                    "{} is not two lines (home, entry); nothing removed",
                    apply::HOME_ACL_RECORD
                ),
            )
        }
    };
    let token = host
        .read(super::PF_TOKEN_FILE)
        .and_then(|t| super::pf_token(&t));
    let accounts: Vec<(&str, u32, &str)> = registry
        .accounts
        .iter()
        .map(|a| (a.name.as_str(), a.uid, a.home.as_str()))
        .collect();
    let roots = [
        apply::ROOT_LIB,
        "/private/etc/derm",
        "/private/var/lib/derm",
        "/private/var/db/derm",
    ];
    let spec = super::UninstallSpec {
        accounts: &accounts,
        group: GROUP,
        person_home: &acl_home,
        home_acl: acl.as_deref(),
        sudoers_file: &sudoers_file,
        pf_anchor: super::PF_ANCHOR,
        launch_daemon: super::PF_DAEMON_LABEL,
        launch_daemon_plist: super::PF_DAEMON_PLIST,
        pf_token: token.as_deref(),
        pf_token_file: super::PF_TOKEN_FILE,
        root_dirs: &roots,
    };
    let done = apply::run_uninstall_account(host, &spec, &name, gid);
    said.out.extend(done.notes.iter().cloned());
    if !done.failures.is_empty() {
        let n = done.failures.len();
        said.err
            .extend(done.failures.iter().map(|f| format!("derm agents: {f}")));
        return said.fail(
            1,
            format!("{n} step(s) failed; {name} stays in the registry: run the undo again"),
        );
    }
    if accounts.len() > 1 {
        let left: Vec<Account> = registry
            .accounts
            .iter()
            .filter(|a| a.name != name)
            .cloned()
            .collect();
        if let Err(e) = write_registry(host, &left, gid) {
            return said.fail(
                1,
                format!("{name} is removed, but the registry was not rewritten: {e}"),
            );
        }
    }
    said.out.push(format!("{name} is removed"));
    said
}

/// `derm agents check` on macOS (contract C4): for each registry account,
/// its probes as the account (through the drop, [`apply::agents_check`])
/// read against `control`, the same probes run by the caller. The
/// caller is root here (the root copy); root is never in derm's anchor
/// (`pf_anchor` refuses a uid or gid below 601), so its probes are a
/// control for "the target answers from this Mac". Exit 0 only when every
/// account's verdict is a start.
pub(crate) fn check(
    env: &dyn RootEnv,
    host: &mut dyn Host,
    args: &[String],
    control: &dyn Fn() -> Probes,
) -> Said {
    let mut said = Said::default();
    if !args.is_empty() {
        return said.fail(2, "usage: derm agents check");
    }
    if let Err(e) = root_copy_and_root(env, host) {
        return said.fail(
            1,
            format!(
                "{e}. On macOS the account's probes run as the account, so `derm agents check` runs as root from derm's root copy: sudo {} agents check",
                root_derm()
            ),
        );
    }
    let registry = match read_registry(host) {
        Ok(Some(r)) => r,
        Ok(None) => {
            said.out.push("no agent accounts".into());
            return said;
        }
        Err(e) => return said.fail(1, e),
    };
    let person = control();
    let derm = root_derm();
    let mut refused = 0;
    for a in &registry.accounts {
        match apply::agents_check(host, a.uid, &derm, &person) {
            Verdict::Start { notes } => {
                said.out
                    .push(format!("{}: blocked ({})", a.name, notes.join("; ")));
            }
            Verdict::Refuse(why) => {
                refused += 1;
                said.out.push(format!("{}: REFUSED: {why}", a.name));
            }
        }
    }
    if refused > 0 {
        said.code = 1;
    }
    said
}

/// The real process and kernel.
#[cfg(unix)]
pub(crate) struct RealEnv;

#[cfg(unix)]
impl RootEnv for RealEnv {
    fn euid(&self) -> u32 {
        // SAFETY: geteuid takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }
    fn current_exe(&self) -> Result<String, String> {
        std::env::current_exe()
            .map_err(|e| format!("this derm's path: {e}"))
            .and_then(|p| {
                p.to_str()
                    .map(str::to_string)
                    .ok_or_else(|| "this derm's path is not UTF-8".to_string())
            })
    }
    fn sudo_user(&self) -> Option<String> {
        std::env::var("SUDO_USER").ok()
    }
    fn uid_of(&self, name: &str) -> Option<u32> {
        let c = std::ffi::CString::new(name).ok()?;
        // SAFETY: getpwnam reads a NUL-terminated name and returns a
        // pointer into static storage or null; the uid is copied out
        // before any other call.
        let pw = unsafe { libc::getpwnam(c.as_ptr()) };
        if pw.is_null() {
            return None;
        }
        // SAFETY: pw is non-null and points to a passwd record.
        Some(unsafe { (*pw).pw_uid })
    }
    #[cfg(target_os = "macos")]
    fn audit_uid(&self) -> Result<u32, String> {
        extern "C" {
            // bsm/audit.h: int getauid(au_id_t *); au_id_t is a uid_t.
            fn getauid(auid: *mut u32) -> libc::c_int;
        }
        let mut auid: u32 = u32::MAX;
        // SAFETY: getauid writes one au_id_t into auid.
        if unsafe { getauid(&mut auid) } != 0 {
            return Err(format!("getauid: {}", std::io::Error::last_os_error()));
        }
        Ok(auid)
    }
    #[cfg(not(target_os = "macos"))]
    fn audit_uid(&self) -> Result<u32, String> {
        Err("the audit user id is read on macOS only".into())
    }
}

#[cfg(test)]
#[path = "root_cmd_tests.rs"]
mod tests;
