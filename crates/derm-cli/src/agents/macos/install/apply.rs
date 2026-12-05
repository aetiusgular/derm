//! The macOS installer's and uninstaller's runners (lane B2, part 2;
//! contracts C2 (2) and (3), C3, C6, C9 and C10). They act through a
//! [`Host`], so the cloud tests drive them with a stand-in that records
//! every command (rules 9.12: the stand-in's replies are the exits and
//! messages B0 saw on the Mac, each test names the run it copies); the
//! real host, which runs each argv as root or, for the keychain, as the
//! account in a `SessionCreate` session, is C5's root helper's (not built
//! here; `plans/parallel/acctB_B2.md`, part 2).

use super::{
    account_name, agent_home, deny_file_text, keychain_recipe, plain_path, uninstall_steps, Os,
    UninstallSpec, CHMOD, LAUNCHCTL, RM, TEST,
};

/// What a command did: its exit code and what it printed (stdout and
/// stderr together).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ran {
    pub code: i32,
    pub out: String,
}

/// What `lstat` says about a path (never followed through a link).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stat {
    pub uid: u32,
    /// The permission bits (`st_mode & 0o7777`).
    pub mode: u32,
    pub dir: bool,
    pub link: bool,
}

/// The system the runners act on.
pub(crate) trait Host {
    /// Runs `argv` (an absolute program and its arguments) as root, with
    /// `stdin` when given.
    fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran;
    /// Runs `argv` as the account `uid` in a new `SessionCreate` session
    /// (contract C5), with `stdin` when given. The password of the
    /// keychain recipe only ever goes here (contract C10).
    fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran;
    /// `lstat(path)`; `None` when nothing is there.
    fn lstat(&self, path: &str) -> Option<Stat>;
    /// The whole file, `None` when it is not there.
    fn read(&self, path: &str) -> Option<String>;
    /// Writes `text` to `path` in place of what is there (root's, `mode`).
    fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String>;
}

/// The cron and `at` deny files (contract C2 (2); V by run, B0 steps 15 and
/// 15b).
pub(crate) const CRON_DENY: &str = "/usr/lib/cron/cron.deny";
pub(crate) const AT_DENY: &str = "/usr/lib/cron/at.deny";

/// What an uninstall did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Undone {
    /// Lines for the person: what was already gone, what was skipped.
    pub notes: Vec<String>,
    /// What failed; the uninstall failed when this is not empty, and the
    /// person runs it again.
    pub failures: Vec<String>,
}

/// True when every folder from `/` to `path`'s parent is a real folder of
/// root's that only root can change (contract C1's rule, rules case 37), so
/// nothing but root can swap the path for a link between the check and
/// the removal.
fn parents_root_owned(host: &dyn Host, path: &str) -> Result<(), String> {
    let mut at = String::new();
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    for (i, part) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            break;
        }
        at.push('/');
        at.push_str(part);
        match host.lstat(&at) {
            Some(s) if s.dir && !s.link && s.uid == 0 && s.mode & 0o022 == 0 => {}
            Some(s) if s.link => return Err(format!("{at} is a link")),
            Some(_) => {
                return Err(format!(
                    "{at} is not a folder of root's that only root can change"
                ))
            }
            None => return Err(format!("{at} is not there")),
        }
    }
    match host.lstat("/") {
        Some(s) if s.dir && !s.link && s.uid == 0 && s.mode & 0o022 == 0 => Ok(()),
        _ => Err("/ is not a folder of root's that only root can change".into()),
    }
}

/// Runs the uninstaller (`uninstall_steps`) on `host`, then takes the
/// accounts' lines out of the cron and `at` deny files.
///
/// - A `launchctl bootout` that fails reads as "already gone": it fails
///   with "No such process" when nothing is loaded (V by run, B0 step 19's
///   cleanup). The `test ! -e` after each removal decides.
/// - Before each `rm`, the path is read with `lstat`: nothing there skips
///   the `rm`; a link, or a `-rf` path that is not a folder, or a parent
///   that is not root's alone, is not removed and fails the uninstall
///   (`rm -rf` as root through a link is the risk; part 1's Look out 8).
/// - A `test ! -e` that fails (the path is still there) fails the
///   uninstall, naming it. Any other step that fails is named too; the
///   steps after it still run, so one run removes all it can, and running
///   it again finishes.
/// - The deny files: `deny_file_text(existing, accounts, false)` written
///   back, every other line kept; a file not there is left alone.
pub(crate) fn run_uninstall(host: &mut dyn Host, spec: &UninstallSpec<'_>) -> Undone {
    let mut done = Undone::default();
    let steps = match uninstall_steps(spec) {
        Ok(s) => s,
        Err(e) => {
            done.failures.push(format!("nothing removed: {e}"));
            return done;
        }
    };
    for step in &steps {
        let shown = step.join(" ");
        if step[0] == RM {
            let dir = step[1] == "-rf";
            let path = &step[2];
            match host.lstat(path) {
                None => {
                    done.notes.push(format!("{path}: already gone"));
                    continue;
                }
                Some(s) if s.link => {
                    done.failures.push(format!(
                        "{path} is a link: not removed (remove what it is by hand)"
                    ));
                    continue;
                }
                Some(s) if dir && !s.dir => {
                    done.failures
                        .push(format!("{path} is not a folder: not removed"));
                    continue;
                }
                Some(s) if !dir && s.dir => {
                    done.failures
                        .push(format!("{path} is a folder: not removed"));
                    continue;
                }
                Some(_) => {}
            }
            if let Err(e) = parents_root_owned(host, path) {
                done.failures.push(format!("{path}: not removed: {e}"));
                continue;
            }
        }
        let r = host.run(step, None);
        if r.code == 0 {
            continue;
        }
        if step[0] == LAUNCHCTL && step[1] == "bootout" {
            done.notes.push(format!(
                "{}: not loaded, already gone ({})",
                step[2],
                r.out.trim()
            ));
        } else if step[0] == TEST {
            done.failures.push(format!("{} is still there", step[3]));
        } else {
            done.failures
                .push(format!("`{shown}` failed ({}): {}", r.code, r.out.trim()));
        }
    }
    let names: Vec<&str> = spec.accounts.iter().map(|(n, _, _)| *n).collect();
    for file in [CRON_DENY, AT_DENY] {
        let Some(old) = host.read(file) else {
            done.notes.push(format!("{file}: not there"));
            continue;
        };
        match deny_file_text(&old, &names, false) {
            Ok(new) if new == old => {}
            Ok(new) => {
                if let Err(e) = host.write(file, &new, 0o644) {
                    done.failures.push(format!("{file}: {e}"));
                }
            }
            Err(e) => done.failures.push(format!("{file}: {e}")),
        }
    }
    done
}

/// Names the accounts in the cron and `at` deny files (contract C2 (2)),
/// keeping every other line; a file not there is made with only them.
pub(crate) fn write_deny_lines(host: &mut dyn Host, accounts: &[&str]) -> Result<(), String> {
    for file in [CRON_DENY, AT_DENY] {
        if let Some(s) = host.lstat(file) {
            if s.link || s.dir || s.uid != 0 {
                return Err(format!("{file} is not a file of root's"));
            }
        }
        let old = host.read(file).unwrap_or_default();
        let new = deny_file_text(&old, accounts, true)?;
        if new != old {
            host.write(file, &new, 0o644)?;
        }
    }
    Ok(())
}

/// The account's keychain (contract C10): `<home>/Library/Keychains/derm.keychain-db`.
/// B0 R4c's read-back named the file `<name>.keychain-db`; that
/// `create-keychain` given this full path makes exactly this file is I
/// (M1 step 2), and [`make_keychain`] checks the file after the session.
pub(crate) fn keychain_path(home: &str) -> String {
    format!("{home}/Library/Keychains/derm.keychain-db")
}

/// Makes store B′'s keychain for the account `uid` (contract C10's install
/// half): the recipe (`keychain_recipe`) on stdin to one `security -i`, as
/// the account in a `SessionCreate` session, then `chmod 0600` the file
/// (made 0644, B0 R4c), then the check. `security -i` goes on after a line
/// that fails (Security-61901.120.67 `security.c:1190-1205`), so its exit
/// code decides nothing: the check after the session does (part 1's Look
/// out 5): `security default-keychain -d user` names `keychain`,
/// `security show-keychain-info <keychain>` exits 36 (locked, interaction
/// not allowed; V by run, B0 R4c), and the file is the account's, 0600,
/// not a link.
pub(crate) fn make_keychain(host: &mut dyn Host, uid: u32, keychain: &str) -> Result<(), String> {
    let lines = keychain_recipe(keychain)?;
    let mut stdin = lines.join("\n");
    stdin.push('\n');
    let security = |args: &[&str]| -> Vec<String> {
        std::iter::once(SECURITY)
            .chain(args.iter().copied())
            .map(String::from)
            .collect()
    };
    host.run_as_account(uid, &security(&["-i"]), Some(&stdin));
    drop(stdin);
    let chmod = host.run_as_account(
        uid,
        &[CHMOD.to_string(), "0600".into(), keychain.to_string()],
        None,
    );
    let default = host.run_as_account(uid, &security(&["default-keychain", "-d", "user"]), None);
    let info = host.run_as_account(uid, &security(&["show-keychain-info", keychain]), None);
    keychain_made_verdict(
        keychain,
        uid,
        chmod.code,
        &default.out,
        info.code,
        host.lstat(keychain),
    )
}

const SECURITY: &str = "/usr/bin/security";

/// The check after the keychain session (see [`make_keychain`]).
pub(crate) fn keychain_made_verdict(
    keychain: &str,
    uid: u32,
    chmod_code: i32,
    default_out: &str,
    show_info_code: i32,
    file: Option<Stat>,
) -> Result<(), String> {
    // `default-keychain` prints the path in double quotes, indented
    // (B0 R0: `login.keychain-db`, paths only).
    let named = default_out.trim().trim_matches('"');
    if named != keychain {
        return Err(format!(
            "the account's default keychain is {named:?}, not {keychain:?} (contract C10)"
        ));
    }
    if show_info_code != 36 {
        return Err(format!(
            "`security show-keychain-info {keychain}` exited {show_info_code}, not 36: \
             the keychain is not locked with interaction refused (contract C10)"
        ));
    }
    if chmod_code != 0 {
        return Err(format!("`chmod 0600 {keychain}` exited {chmod_code}"));
    }
    match file {
        Some(s) if !s.link && !s.dir && s.uid == uid && s.mode == 0o600 => Ok(()),
        Some(s) => Err(format!(
            "{keychain} is not the account's file at 0600 (uid {}, mode {:o}{})",
            s.uid,
            s.mode,
            if s.link { ", a link" } else { "" }
        )),
        None => Err(format!("{keychain} is not there")),
    }
}

/// What the installer makes for one account (contracts C2, C3, C10).
pub(crate) struct AccountSpec<'a> {
    pub name: &'a str,
    pub uid: u32,
    pub gid: u32,
    /// The harnesses whose `signin/<harness>/` folders are made.
    pub harnesses: &'a [&'a str],
}

/// The folders the installer makes for an account, in order, each the
/// account's at 0700 (contract C3: the home 0700 and the account's, not
/// `createhomedir`'s 0750; C10: `signin/` and `signin/<harness>/`, and
/// the keychain's folder).
pub(crate) fn account_folders(spec: &AccountSpec<'_>) -> Result<Vec<String>, String> {
    if !account_name(spec.name) {
        return Err(format!("{:?} is not an agent account's name", spec.name));
    }
    let slug = &spec.name[crate::run::user::slug::PREFIX.len()..];
    let home = agent_home(Os::MacOs, slug);
    let mut out = vec![
        home.clone(),
        format!("{home}/signin"),
        format!("{home}/Library"),
        format!("{home}/Library/Keychains"),
    ];
    for h in spec.harnesses {
        if h.is_empty()
            || !h
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("harness {h:?}: not a plain name"));
        }
        out.push(format!("{home}/signin/{h}"));
    }
    Ok(out)
}

/// Makes the account's folders (see [`account_folders`]) as root: each
/// made 0700 (`mkdir -m 0700`, never through a link: an entry there
/// already that is a link or not a folder refuses), then given to the
/// account, then read back with `lstat` (the account's, 0700, a folder).
pub(crate) fn make_account_folders(
    host: &mut dyn Host,
    spec: &AccountSpec<'_>,
) -> Result<(), String> {
    let folders = account_folders(spec)?;
    parents_root_owned(host, &folders[0])?;
    for f in &folders {
        match host.lstat(f) {
            Some(s) if s.link || !s.dir => {
                return Err(format!("{f} is there and is not a folder: nothing made"))
            }
            Some(_) => {}
            None => {
                let r = host.run(
                    &[MKDIR.to_string(), "-m".into(), "0700".into(), f.clone()],
                    None,
                );
                if r.code != 0 {
                    return Err(format!("mkdir {f}: {}", r.out.trim()));
                }
            }
        }
        for argv in [
            vec![
                CHOWN.to_string(),
                "-h".into(),
                format!("{}:{}", spec.uid, spec.gid),
                f.clone(),
            ],
            vec![CHMOD.to_string(), "-h".into(), "0700".into(), f.clone()],
        ] {
            let r = host.run(&argv, None);
            if r.code != 0 {
                return Err(format!("`{}`: {}", argv.join(" "), r.out.trim()));
            }
        }
        match host.lstat(f) {
            Some(s) if s.dir && !s.link && s.uid == spec.uid && s.mode == 0o700 => {}
            _ => {
                return Err(format!(
                    "{f} is not the account's folder at 0700 after the install"
                ))
            }
        }
    }
    Ok(())
}

const MKDIR: &str = "/bin/mkdir";
const CHOWN: &str = "/usr/sbin/chown";

/// C9: the `sshd_config.d` file that keeps the agents' group out of SSH.
pub(crate) const SSHD_DROPIN: &str = "/private/etc/ssh/sshd_config.d/100-derm.conf";

/// C9's file's text, when `sshd_config` (its text) reads the drop-in
/// folder: an uncommented `Include` naming `/etc/ssh/sshd_config.d/*`
/// (macOS ships it, V by run on Tony's Mac, B0-15). `Err` names why the
/// file would not be read, so the installer says so and does not write it.
pub(crate) fn sshd_dropin(sshd_config: &str) -> Result<String, String> {
    let includes = sshd_config.lines().any(|l| {
        let mut words = l.split_whitespace();
        words
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case("include"))
            && words
                .any(|w| w == "/etc/ssh/sshd_config.d/*" || w == "/private/etc/ssh/sshd_config.d/*")
    });
    if !includes {
        return Err(
            "sshd_config has no `Include /etc/ssh/sshd_config.d/*`: the SSH deny (contract C9) \
             is not installed; add `DenyGroups derm-agents` to sshd_config by hand"
                .into(),
        );
    }
    Ok(format!(
        "# derm agent accounts (contract C9): no SSH sign-in. Undo: the derm uninstaller.\n\
         DenyGroups {}\n",
        crate::run::user::slug::GROUP
    ))
}

/// C6: where the root copies live, and the check every folder on the way
/// to one passes (root's, not a link, only root can change it).
pub(crate) const ROOT_LIB: &str = "/usr/local/lib/derm";

/// Checks that `path` (a root copy, contract C6) and every folder from `/`
/// to it are root's alone, not links, and `path` is a file at 0755 or
/// 0555 (rules case 37).
pub(crate) fn root_copy_ok(host: &dyn Host, path: &str) -> Result<(), String> {
    if !plain_path(path) || !path.starts_with(&format!("{ROOT_LIB}/")) {
        return Err(format!("{path:?} is not under {ROOT_LIB} (contract C6)"));
    }
    parents_root_owned(host, path)?;
    match host.lstat(path) {
        Some(s) if !s.link && !s.dir && s.uid == 0 && s.mode & 0o022 == 0 => Ok(()),
        Some(_) => Err(format!(
            "{path} is not a file of root's only root can change"
        )),
        None => Err(format!("{path} is not there")),
    }
}

/// The lowest free id at or above 601 (contract C2: "from 601 up, chosen
/// free") in a `dscl . -list /Users UniqueID` or `dscl . -list /Groups
/// PrimaryGroupID` listing: one `name id` pair a line (the listing's shape
/// is I, not read in a source here; M1 step 1). A line that does not end
/// in a number refuses, so a listing derm cannot read never gives an id.
pub(crate) fn free_id(listing: &str) -> Result<u32, String> {
    let mut used = std::collections::BTreeSet::new();
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let id = line
            .split_whitespace()
            .last()
            .and_then(|w| w.parse::<i64>().ok())
            .ok_or_else(|| format!("dscl listing line {line:?}: no id"))?;
        used.insert(id);
    }
    (i64::from(super::FIRST_ID)..i64::from(u32::MAX))
        .find(|i| !used.contains(i))
        .and_then(|i| u32::try_from(i).ok())
        .ok_or_else(|| "no free id".to_string())
}

/// The sudoers rule (contract C5): the person may run derm's root helper,
/// and only it, as root, with no `SETENV` (V by run, B0 step 14: a `SETENV`
/// root rule hands the caller's environment to root).
pub(crate) const HELPER: &str = "/usr/local/lib/derm/bin/derm-macos-account";

/// `/private/etc/sudoers.d/derm-<person>`'s path and text for `person`, a
/// plain login name (`[a-z_][a-z0-9_-]{0,31}`, as Linux's installer).
pub(crate) fn sudoers_rule(person: &str) -> Result<(String, String), String> {
    let mut b = person.bytes();
    let plain = person.len() <= 32
        && b.next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-');
    if !plain || person == "root" {
        return Err(format!("{person:?} is not a person's plain login name"));
    }
    Ok((
        format!("/private/etc/sudoers.d/derm-{person}"),
        format!(
            "# derm (contract C5): {person} may start derm's root helper for an agent account. \
             Undo: the derm uninstaller.\n{person} ALL=(root) NOPASSWD: {HELPER}\n"
        ),
    ))
}

/// The optional second layer on the person's home (contract C2 (4); V by
/// run, B0 step 16: `chmod +a` of this entry, and `chmod -a` of the same
/// text restores the ACL).
pub(crate) fn home_acl_entry() -> String {
    format!(
        "group:{} deny list,search,readattr,readextattr,readsecurity",
        crate::run::user::slug::GROUP
    )
}

/// Where the installer records the ACL entry it put on the person's home,
/// so the uninstaller removes exactly that (contract C2 (4)): two lines,
/// the home and the entry.
pub(crate) const HOME_ACL_RECORD: &str = "/private/etc/derm/home-acl";

/// What `run_install` sets up.
pub(crate) struct InstallSpec<'a> {
    pub account: AccountSpec<'a>,
    /// Every agent account's uid, this one's among them, for the anchor.
    pub all_uids: &'a [u32],
    /// The agents' group is there already (an earlier account made it).
    pub group_exists: bool,
    /// The person who may start the accounts' chats (contract C5).
    pub person: &'a str,
    /// The person's home, when the optional ACL goes on it (C2 (4)).
    pub person_home_acl: Option<&'a str>,
}

/// Runs the installer's account steps on `host`, in an order that never
/// lets the account run anything unwalled: the pf anchor first (it blocks
/// the uid before the uid exists) and its LaunchDaemon, then the group and
/// the account (disabled), its folders (0700, the account's), its locked
/// keychain, the cron and `at` lines, the optional ACL (recorded), and
/// the sudoers rule last (checked with `visudo -cf` before it is put in
/// place). The first step that fails stops the install, naming it; the
/// uninstaller undoes what was done. Each command is V by run on the Mac
/// (B0) except where its line says I or NF (`acctB_B2.md`, part 2).
pub(crate) fn run_install(
    host: &mut dyn Host,
    spec: &InstallSpec<'_>,
) -> Result<Vec<String>, String> {
    let a = &spec.account;
    if !spec.all_uids.contains(&a.uid) {
        return Err(format!(
            "the anchor's uids do not name {} ({})",
            a.name, a.uid
        ));
    }
    let (sudoers, rule) = sudoers_rule(spec.person)?;
    let folders = account_folders(a)?;
    let home = folders[0].clone();
    let done = std::cell::RefCell::new(Vec::new());
    let step = |host: &mut dyn Host, argv: &[&str], stdin: Option<&str>| -> Result<(), String> {
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let r = host.run(&argv, stdin);
        if r.code != 0 {
            return Err(format!(
                "`{}` failed ({}): {}",
                argv.join(" "),
                r.code,
                r.out.trim()
            ));
        }
        done.borrow_mut().push(argv.join(" "));
        Ok(())
    };
    let write = |host: &mut dyn Host, path: &str, text: &str, mode: u32| -> Result<(), String> {
        parents_root_owned(host, path)?;
        if host.lstat(path).is_some_and(|s| s.link || s.dir) {
            return Err(format!("{path} is a link or a folder: not written"));
        }
        host.write(path, text, mode)
    };

    // C4: the anchor, loaded now and at every boot.
    write(
        host,
        super::PF_ANCHOR_FILE,
        &super::pf_anchor(spec.all_uids, a.gid)?,
        0o644,
    )?;
    step(
        host,
        &[
            super::PFCTL,
            "-a",
            super::PF_ANCHOR,
            "-f",
            super::PF_ANCHOR_FILE,
        ],
        None,
    )?;
    let plist = super::pf_daemon_plist(
        super::PF_DAEMON_LABEL,
        super::PF_ANCHOR,
        super::PF_ANCHOR_FILE,
        super::PF_TOKEN_FILE,
    )?;
    write(host, super::PF_DAEMON_PLIST, &plist, 0o644)?;
    if host.lstat(super::PF_TOKEN_FILE).is_none() {
        // First account: start the daemon, which takes pf's -E reference
        // (`launchctl bootstrap system <plist>`: NF, M1 step 6).
        step(
            host,
            &[LAUNCHCTL, "bootstrap", "system", super::PF_DAEMON_PLIST],
            None,
        )?;
    }
    // C2: the group and the account, disabled (V by run, B0 phase 2).
    let gid = a.gid.to_string();
    let uid = a.uid.to_string();
    if !spec.group_exists {
        step(
            host,
            &[
                super::DSEDITGROUP,
                "-o",
                "create",
                "-i",
                &gid,
                crate::run::user::slug::GROUP,
            ],
            None,
        )?;
    }
    // The empty password answers the "User password:" prompt (B0 typed it;
    // on stdin I) and `pwpolicy -disableuser` turns sign-in off. A home
    // outside /Users is NF (M1 step 1).
    step(
        host,
        &[
            super::SYSADMINCTL,
            "-addUser",
            a.name,
            "-UID",
            &uid,
            "-GID",
            &gid,
            "-shell",
            "/usr/bin/false",
            "-home",
            &home,
            "-password",
            "-",
        ],
        Some("\n"),
    )?;
    step(host, &[PWPOLICY, "-u", a.name, "-disableuser"], None)?;
    // C3, C10: the folders, the keychain.
    make_account_folders(host, a)?;
    done.borrow_mut()
        .push(format!("folders: {}", folders.join(", ")));
    make_keychain(host, a.uid, &keychain_path(&home))?;
    done.borrow_mut()
        .push(format!("keychain: {}", keychain_path(&home)));
    // C2 (2): cron and at.
    write_deny_lines(host, &[a.name])?;
    done.borrow_mut()
        .push(format!("{CRON_DENY}, {AT_DENY}: {}", a.name));
    // C2 (4): the optional ACL, recorded first so the undo can find it.
    if let Some(ph) = spec.person_home_acl {
        if !plain_path(ph) || !ph.starts_with("/Users/") {
            return Err(format!(
                "person's home {ph:?}: not a plain path under /Users"
            ));
        }
        let entry = home_acl_entry();
        write(host, HOME_ACL_RECORD, &format!("{ph}\n{entry}\n"), 0o644)?;
        step(host, &[CHMOD, "+a", &entry, ph], None)?;
    }
    // C5: the sudoers rule, last, checked before it is in place.
    let tmp = format!("{sudoers}.derm-new");
    write(host, &tmp, &rule, 0o440)?;
    step(host, &[VISUDO, "-cf", &tmp], None)?;
    step(host, &[MV, "-f", &tmp, &sudoers], None)?;
    Ok(done.into_inner())
}

const PWPOLICY: &str = "/usr/bin/pwpolicy";
const VISUDO: &str = "/usr/sbin/visudo";
const MV: &str = "/bin/mv";

// ---- Part 3 (lane B2): declared first as stubs, so the red tests run.

/// The mark the installer gives an account (`sysadminctl -addUser <name>
/// -fullName <mark>`), as Linux's comment `derm agent <slug>`
/// (`packaging/linux/agent-user/uninstall.sh:76-78`). The uninstaller
/// deletes no account whose `RealName` is not exactly this.
pub(crate) fn account_mark(slug: &str) -> String {
    format!("derm agent {slug}")
}

/// `dscl`, by absolute path (rules case 37).
pub(crate) const DSCL: &str = "/usr/bin/dscl";

/// What a `dscl . -read` of an account or a group found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Existing {
    /// No such record.
    Gone,
    /// There, and derm's (the mark and the id match).
    Ours,
    /// There and not derm's, or the read could not be understood: never
    /// deleted.
    NotOurs(String),
}

/// Reads `dscl . -read /Users/<name> RealName UniqueID`'s exit and output.
pub(crate) fn account_existing(_code: i32, _out: &str, _name: &str, _uid: u32) -> Existing {
    Existing::NotOurs("not built: lane B2 part 3".into())
}

/// Removes one account (`name`, one of `spec.accounts`); the shared parts
/// go only with the last account.
pub(crate) fn run_uninstall_account(
    _host: &mut dyn Host,
    _spec: &UninstallSpec<'_>,
    _name: &str,
    _gid: u32,
) -> Undone {
    Undone {
        notes: Vec::new(),
        failures: vec!["not built: lane B2 part 3".into()],
    }
}

/// `derm agents check` on macOS (contract C4): the probes run as the
/// account `uid` by the root copy of derm (`<derm> agents macos-probe`,
/// which prints [`super::probe::probe_line`]), read against `person`, the
/// same probes run as the person (the control).
pub(crate) fn agents_check(
    _host: &mut dyn Host,
    _uid: u32,
    _derm: &str,
    _person: &super::Probes,
) -> super::Verdict {
    super::Verdict::Refuse("not built: lane B2 part 3".into())
}

/// How the real host runs a command as an agent account: in a new
/// security session made by root (`SessionCreate`), dropped to the
/// account (contract C5). Lane B1's helper code supplies it.
pub(crate) trait SessionDrop {
    fn run_as(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran;
}

/// The drop until lane B1's is wired: it refuses every command.
pub(crate) struct NoSession;

impl SessionDrop for NoSession {
    fn run_as(&mut self, _uid: u32, _argv: &[String], _stdin: Option<&str>) -> Ran {
        Ran {
            code: -1,
            out: "not built".into(),
        }
    }
}

/// The real system, as root.
pub(crate) struct SystemHost<S: SessionDrop> {
    pub session: S,
}

impl<S: SessionDrop> Host for SystemHost<S> {
    fn run(&mut self, _argv: &[String], _stdin: Option<&str>) -> Ran {
        Ran {
            code: -1,
            out: "not built".into(),
        }
    }
    fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
        self.session.run_as(uid, argv, stdin)
    }
    fn lstat(&self, _path: &str) -> Option<Stat> {
        None
    }
    fn read(&self, _path: &str) -> Option<String> {
        None
    }
    fn write(&mut self, _path: &str, _text: &str, _mode: u32) -> Result<(), String> {
        Err("not built".into())
    }
}

#[cfg(test)]
#[path = "apply_tests.rs"]
mod tests;
