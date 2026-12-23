//! The macOS installer's and uninstaller's runners (lane B2, part 2;
//! contracts C2 (2) and (3), C3, C6, C9 and C10). They act through a
//! [`Host`], so the cloud tests drive them with a stand-in that records
//! every command (rules 9.12: the stand-in's replies are the exits and
//! messages B0 saw on the Mac, each test names the run it copies); the
//! real host, which runs each argv as root or, for the keychain, as the
//! account in a `SessionCreate` session, is C5's root helper's (not built
//! here; `plans/parallel/acctB_B2.md`, part 2).

use super::{
    account_name, agent_home, deny_file_text, keychain_recipe, plain_path, uninstall_parts,
    uninstall_steps, Os, UninstallSpec, CHMOD, LAUNCHCTL, RM, TEST,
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
    /// `lstat(path)` with its error (G2a item 5, review M1): `Ok(None)`
    /// only when nothing is there ("not found"); any other error is `Err`,
    /// naming the path and the error. The cron walls read through this.
    fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
        Ok(self.lstat(path))
    }
    /// The whole file, `None` when it is not there.
    fn read(&self, path: &str) -> Option<String>;
    /// Writes `text` to `path` in place of what is there (root's, `mode`).
    fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String>;
    /// Writes `text` to a file of the system's own, the cron and `at` deny
    /// files (G2a line 2): root's at 0644 when nothing is there. The real
    /// host keeps the owner, the group and the mode of the file it finds.
    fn rewrite(&mut self, path: &str, text: &str) -> Result<(), String> {
        self.write(path, text, 0o644)
    }
    /// Takes the exclusive lock on `path`, a 0600 file of root's in a
    /// folder of root's alone, waiting a while for another holder; held
    /// while the guard lives (fix 1a, review 1 L2).
    fn lock(&mut self, path: &str) -> Result<Box<dyn std::any::Any>, String>;
    /// The names in the folder `path` (never followed through a link):
    /// `Ok(None)` when nothing is there, `Err` when it cannot be read.
    fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String>;
    /// Waits `d` before the next read of something the system does on its
    /// own time.
    fn pause(&mut self, d: std::time::Duration) {
        std::thread::sleep(d);
    }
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
pub(crate) fn parents_root_owned(host: &dyn Host, path: &str) -> Result<(), String> {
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

/// Runs the uninstaller (`uninstall_parts`) on `host`, in this order (G2a
/// line 2, M1-5):
///
/// 1. the accounts. While one is still there nothing below goes (M1-1);
/// 2. what macOS may refuse to change: each account's crontab and `at` jobs,
///    their lines in the cron and `at` deny files, then the SSH file;
/// 3. what the accounts shared;
/// 4. derm's root folders, the registry's next to last and derm's own
///    program's last, each only when everything before it held.
///
/// macOS names a program that asks for a protected place by its path. It
/// refuses one whose file is gone: `proc_pidpath` looks the path up again and
/// fails (xnu-12377.121.6 `bsd/kern/proc_info.c:1437`). The deny files are the
/// one such place derm's own program writes (Apple's `/bin/rm` removes the
/// rest, by its own path), so 2 comes while that program is there. A refusal
/// keeps 4 for the next run: derm's root copy, the undo and the registry stay,
/// and the same command finishes.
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
/// - After `sysadminctl -deleteUser` the account is read again; while it is
///   there nothing shared is removed (M1-1, [`run_steps`]).
pub(crate) fn run_uninstall(host: &mut dyn Host, spec: &UninstallSpec<'_>) -> Undone {
    let mut done = Undone::default();
    let parts = match uninstall_parts(spec) {
        Ok(p) => p,
        Err(e) => {
            done.failures.push(format!("nothing removed: {e}"));
            return done;
        }
    };
    // Part 3: every account's mark and the group are read before any step
    // (Linux reads `getent passwd` first, `uninstall.sh:75-83`). An account
    // that is there and not derm's removes nothing at all; one already
    // gone is not deleted again.
    let mut gone = std::collections::BTreeSet::new();
    for (name, uid, _) in spec.accounts {
        match read_account(host, name, *uid) {
            Existing::Ours => {}
            Existing::Gone => {
                done.notes.push(format!("{name}: already gone"));
                gone.insert(name.to_string());
            }
            Existing::NotOurs(why) => {
                done.failures.push(format!("nothing removed: {why}"));
                return done;
            }
        }
    }
    let group_gone = match read_group(host, spec.group) {
        Existing::Ours => false,
        Existing::Gone => {
            done.notes.push(format!("{}: already gone", spec.group));
            true
        }
        Existing::NotOurs(why) => {
            done.failures.push(format!("nothing removed: {why}"));
            return done;
        }
    };
    let uids = spec.accounts.iter().map(|(n, u, _)| (*n, *u)).collect();
    if !run_steps(host, &parts.accounts, &uids, &gone, false, &mut done) {
        done.notes.push(
            "kept for the next run: the group, the pf rules, the sudoers rule, the cron and at \
             lines, the SSH file and derm's root files"
                .into(),
        );
        return done;
    }
    let names: Vec<&str> = spec.accounts.iter().map(|(n, _, _)| *n).collect();
    let mut clear = true;
    for (name, uid, _) in spec.accounts {
        clear &= take_cron_jobs(host, name, *uid, &mut done);
    }
    if clear {
        take_deny_lines(host, &names, &mut done);
    }
    name_old_lines(host, &names, &mut done);
    take_ssh_file(host, &mut done);
    run_steps(host, &parts.shared, &uids, &gone, group_gone, &mut done);
    for folder in &parts.roots {
        // M1-1's review, R3: they hold the registry and the undo itself.
        if !done.failures.is_empty() {
            done.notes
                .push("kept for the next run: the registry and derm's root files".into());
            break;
        }
        run_steps(host, folder, &uids, &gone, group_gone, &mut done);
    }
    done
}

/// Runs uninstall steps (see [`run_uninstall`]), skipping the delete of an
/// account in `gone` and of the group when `group_gone`. `uids` names each
/// account's uid. False when an account is still there after its delete,
/// or derm cannot read that it is gone (M1-1: sysadminctl's exit 0 is not
/// success, so `dscl` decides): the caller then removes nothing shared, so
/// the account stays walled and the registry and the root copy are there for
/// the undo to run again.
fn run_steps(
    host: &mut dyn Host,
    steps: &[Vec<String>],
    uids: &std::collections::BTreeMap<&str, u32>,
    gone: &std::collections::BTreeSet<String>,
    group_gone: bool,
    done: &mut Undone,
) -> bool {
    let mut all_gone = true;
    for step in steps {
        let shown = step.join(" ");
        if step[0] == super::SYSADMINCTL && step[1] == "-deleteUser" {
            let name = &step[2];
            if gone.contains(name) {
                continue;
            }
            let r = host.run(step, None);
            let why = match uids.get(name.as_str()) {
                Some(uid) => match read_account(host, name, *uid) {
                    Existing::Gone => {
                        if r.code != 0 {
                            done.notes
                                .push(format!("{name}: gone, though `{shown}` exited {}", r.code));
                        }
                        continue;
                    }
                    Existing::Ours => format!("{name} is still there"),
                    Existing::NotOurs(why) => format!("{name} may still be there: {why}"),
                },
                None => format!("{name}: no uid to read it back by"),
            };
            all_gone = false;
            done.failures.push(format!(
                "{why}, after `{shown}` (exit {}): {}",
                r.code,
                r.out.trim()
            ));
            continue;
        }
        if step[0] == super::DSEDITGROUP && step[2] == "delete" && group_gone {
            continue;
        }
        if step[0] == RM {
            let dir = step[1] == "-rf";
            let path = &step[2];
            match host.lstat_checked(path) {
                Err(e) => {
                    done.failures
                        .push(format!("{e}; derm cannot tell whether it is gone"));
                    continue;
                }
                Ok(None) => {
                    done.notes.push(format!("{path}: already gone"));
                    continue;
                }
                Ok(Some(s)) if s.link => {
                    done.failures.push(format!(
                        "{path} is a link: not removed (remove what it is by hand)"
                    ));
                    continue;
                }
                Ok(Some(s)) if dir && !s.dir => {
                    done.failures
                        .push(format!("{path} is not a folder: not removed"));
                    continue;
                }
                Ok(Some(s)) if !dir && s.dir => {
                    done.failures
                        .push(format!("{path} is a folder: not removed"));
                    continue;
                }
                Ok(Some(_)) => {}
            }
            if let Err(e) = parents_root_owned(host, path) {
                done.failures.push(format!("{path}: not removed: {e}"));
                continue;
            }
        }
        let r = host.run(step, None);
        if r.code == 0 {
            // M1-5: `chmod -a` of an entry that is gone fails (file_cmds-479
            // `chmod/chmod_acl.c:610, 645`), so its record goes with it, or a
            // second run would ask for it again and never finish.
            if step[0] == CHMOD && host.lstat(HOME_ACL_RECORD).is_some() {
                run_steps(host, &gone_file(HOME_ACL_RECORD), uids, gone, false, done);
            }
            continue;
        }
        if step[0] == LAUNCHCTL && step[1] == "bootout" {
            done.notes.push(format!(
                "{}: not loaded, already gone ({})",
                step[2],
                r.out.trim()
            ));
        } else if step[0] == super::PFCTL && step[1] == "-X" && r.out.contains("pf not enabled") {
            // Someone turned pf off, which drops every reference (V by run,
            // CI run 47683178483): there is nothing of derm's to release.
            done.notes.push("pf is off: no reference to release".into());
        } else if step[0] == super::PFCTL && step[1] == "-X" && !pf_holds(host, &step[2]) {
            // A run cut before it removed the token file gave it back already.
            done.notes
                .push("pf does not hold derm's reference: already released".into());
        } else if step[0] == TEST {
            done.failures.push(format!("{} is still there", step[3]));
        } else {
            done.failures
                .push(format!("`{shown}` failed ({}): {}", r.code, r.out.trim()));
        }
    }
    all_gone
}

/// Whether pf holds the reference `token`; also when derm cannot read that.
fn pf_holds(host: &mut dyn Host, token: &str) -> bool {
    let r = run_words(host, &[super::PFCTL, "-s", "References"]);
    r.code != 0 || super::walls::names_token(&r.out, token)
}

/// The commands that remove the file `path` and check that it is gone.
fn gone_file(path: &str) -> [Vec<String>; 2] {
    [
        vec![RM.into(), "-f".into(), path.into()],
        vec![TEST.into(), "!".into(), "-e".into(), path.into()],
    ]
}

/// C9's SSH file, by `/bin/rm`, as every other removal ([`run_steps`]): not
/// through a link, not a folder, not under a folder others can change; and
/// not another owner's file.
fn take_ssh_file(host: &mut dyn Host, done: &mut Undone) {
    match host.lstat(SSHD_DROPIN) {
        Some(s) if !s.link && !s.dir && s.uid != 0 => done.failures.push(format!(
            "{SSHD_DROPIN} is not root's, so not derm's: not removed (look at it and remove it by hand)"
        )),
        _ => {
            let (uids, gone) = Default::default();
            run_steps(host, &gone_file(SSHD_DROPIN), &uids, &gone, false, done);
        }
    }
}

/// What a deny file holds. `Ok(None)` only when nothing is there: a link, a
/// folder, another owner's file and one that cannot be read are `Err`, so
/// none is taken for an empty one.
fn deny_text(host: &dyn Host, file: &str) -> Result<Option<String>, String> {
    let there = host.lstat_checked(file)?;
    if there.is_some_and(|s| s.link || s.dir || s.uid != 0) {
        return Err(format!("{file} is not a file of root's"));
    }
    match host.read(file) {
        None if there.is_some() => Err(format!(
            "{file} could not be read (macOS refuses it, or it is not plain text)"
        )),
        text => Ok(text),
    }
}

/// Takes `names`' lines out of the cron and `at` deny files
/// (`deny_file_text(.., false)`), every other line kept; a file not there
/// is left alone. With them goes the new file that a killed run left beside one
/// ([`replace_file`]).
fn take_deny_lines(host: &mut dyn Host, names: &[&str], done: &mut Undone) {
    for file in [CRON_DENY, AT_DENY] {
        let new = new_file(file);
        match host.lstat_checked(&new) {
            Ok(None) => {}
            Ok(Some(s)) if s.link || s.dir || s.uid != 0 => done.notes.push(format!(
                "{new} is not a file of root's, so not derm's: left (look at it and remove it by hand)"
            )),
            Ok(Some(_)) => match take_file(host, &new) {
                Ok(()) => done.notes.push(format!("{new}: removed")),
                Err(e) => done.failures.push(e),
            },
            Err(e) => done.failures.push(e),
        }
        let taken = match deny_text(host, file) {
            Ok(None) => {
                done.notes.push(format!("{file}: not there"));
                continue;
            }
            Ok(Some(old)) => match deny_file_text(&old, names, false) {
                Ok(new) if new == old => Ok(()),
                Ok(new) => host.rewrite(file, &new),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        if let Err(e) = taken {
            done.failures
                .push(format!("{file} may still name {}: {e}", names.join(", ")));
        }
    }
}

/// The lines an undo of the older order left (M1-5: it stopped once derm's
/// root copy was gone): an agent account's name that is no user of this Mac.
/// Named with the command that takes each out, and left: the undo takes out
/// its own accounts' lines alone, `names` (contract C2 (2)).
fn name_old_lines(host: &mut dyn Host, names: &[&str], done: &mut Undone) {
    for file in [CRON_DENY, AT_DENY] {
        let Ok(Some(text)) = deny_text(host, file) else {
            continue;
        };
        for name in text
            .split('\n')
            .filter(|l| account_name(l) && !names.contains(l))
        {
            if read_account(host, name, 0) == Existing::Gone {
                done.notes.push(format!(
                    "{file} names {name}, which is no user of this Mac: an earlier undo may have left it. To take it out: sudo sed -i '' '/^{name}$/d' {file}"
                ));
            }
        }
    }
}

/// The cron walls (`super::cron`) as `host` shows them.
pub(crate) struct HostView<'a>(pub &'a dyn Host);

impl super::cron::View for HostView<'_> {
    fn file(&self, path: &str) -> super::cron::Got {
        use super::cron::Got;
        match self.0.lstat_checked(path) {
            Err(e) => Got::Bad(e),
            Ok(None) => Got::Missing,
            Ok(Some(s)) if s.link || s.dir || s.uid != 0 => Got::Bad(format!(
                "{path} is not a regular file of root's (a link, a folder or another owner's)"
            )),
            Ok(Some(_)) => match self.0.read(path) {
                Some(t) => Got::Text(t),
                None => Got::Bad(format!("{path} could not be read")),
            },
        }
    }
    fn there(&self, path: &str) -> Result<bool, String> {
        self.0.lstat_checked(path).map(|s| s.is_some())
    }
    fn owned_by(&self, dir: &str, uid: u32) -> Result<Vec<String>, String> {
        let names = self.0.list_dir(dir)?.unwrap_or_default();
        let mut out = Vec::new();
        for p in names.into_iter().map(|n| format!("{dir}/{n}")) {
            // Review M1: an entry whose owner cannot be read refuses.
            if self.0.lstat_checked(&p)?.is_some_and(|s| s.uid == uid) {
                out.push(p);
            }
        }
        Ok(out)
    }
}

/// G2a item 5 (E5 (b)): the install refuses, before any change, when a
/// crontab or an `at` job is left for `name` or `uid` (an earlier account
/// of the same name or uid): cron would run it for the new account.
pub(crate) fn cron_left(host: &dyn Host, name: &str, uid: u32) -> Result<(), String> {
    super::cron::nothing_left(&HostView(host), name, uid)
}

/// G2a item 5 (review R2-L1): each account's undo removes its own crontab
/// (`rm` of `tabs/<name>`: `crontab -r -u` is refused while the deny line
/// is there, V by run, probe 2) and its `at` jobs, before its deny line
/// goes. False, with the failure named, when one stays: the line stays too.
fn take_cron_jobs(host: &mut dyn Host, name: &str, uid: u32, done: &mut Undone) -> bool {
    use super::cron::{JOBS, TABS};
    let mut gone = true;
    let tab = format!("{TABS}/{name}");
    let jobs = match super::cron::View::owned_by(&HostView(&*host), JOBS, uid) {
        Ok(j) => j,
        Err(e) => {
            done.failures
                .push(format!("{JOBS}: {e}; {name}'s deny lines kept"));
            return false;
        }
    };
    for path in std::iter::once(tab).chain(jobs) {
        // Review M1: only "not found" is gone. Any other error reading it
        // leaves derm unable to tell, so the line stays, with the reason.
        match host.lstat_checked(&path) {
            Err(e) => {
                done.failures.push(format!(
                    "{e}; derm cannot tell whether it is gone, so {name}'s deny lines kept"
                ));
                gone = false;
                continue;
            }
            Ok(None) => continue,
            Ok(Some(s)) if s.link || s.dir => {
                done.failures.push(format!(
                    "{path} is a link or a folder: not removed (look at it and remove it by hand); {name}'s deny lines kept"
                ));
                gone = false;
                continue;
            }
            Ok(Some(_)) => {}
        }
        if let Err(e) = take_file(host, &path) {
            done.failures.push(format!("{e}; {name}'s deny lines kept"));
            gone = false;
        } else {
            done.notes.push(format!("{path}: removed"));
        }
    }
    gone
}

/// Removes one file under `/usr/lib/cron` by `/bin/rm`, and reads that it is
/// gone. The caller has looked at what is there. ([`run_steps`]' own check of
/// the folders above does not fit: `/usr/lib/cron` is a link SIP protects.)
fn take_file(host: &mut dyn Host, path: &str) -> Result<(), String> {
    let r = run_words(host, &[RM, "-f", path]);
    if r.code == 0 && matches!(host.lstat_checked(path), Ok(None)) {
        return Ok(());
    }
    Err(format!(
        "{path} was not removed ({}): {}",
        r.code,
        r.out.trim()
    ))
}

/// Names the accounts in the cron and `at` deny files (contract C2 (2)),
/// keeping every other line, and says which files name them. An absent
/// `cron.deny` is made with only them. An absent `at.deny` stays absent: `at`
/// is root's alone then (`super::cron`), and one made here would open it to
/// everyone else.
pub(crate) fn write_deny_lines(
    host: &mut dyn Host,
    accounts: &[&str],
) -> Result<Vec<&'static str>, String> {
    let mut named = Vec::new();
    for file in [CRON_DENY, AT_DENY] {
        let old = match deny_text(host, file)? {
            None if file == AT_DENY => continue,
            old => old.unwrap_or_default(),
        };
        let new = deny_file_text(&old, accounts, true)?;
        if new != old {
            host.rewrite(file, &new)?;
        }
        named.push(file);
    }
    Ok(named)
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
/// `createhomedir`'s 0750; C10: `signin/` and `signin/<harness>/`, the
/// keychain's folder, and `Library/Preferences`, where `security` keeps
/// the account's default keychain).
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
        // `security default-keychain -d user -s` keeps the default in
        // `$HOME/Library/Preferences/com.apple.security.plist`, written by a
        // plain `open(O_CREAT)` that makes no folder and ignores its error
        // (Security-61901.120.67 `OSX/libsecurity_keychain/lib/
        // DLDBListCFPref.cpp:67, 164, 316-336`): without this folder the
        // recipe's default is lost (root-macos at `cb57c45`).
        format!("{home}/Library/Preferences"),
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
    // The homes' own parents, root's at 0755: the first install on a Mac
    // makes them (found by root-macos, CI run 47679421864), each only under
    // folders that are root's alone.
    for parent in HOME_PARENTS {
        make_root_folder(host, parent)?;
    }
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

/// Makes `path` root's folder at 0755 when nothing is there, and checks
/// that it and every folder from `/` are root's alone and no link.
fn make_root_folder(host: &mut dyn Host, path: &str) -> Result<(), String> {
    parents_root_owned(host, path)?;
    if host.lstat(path).is_none() {
        let r = host.run(&[MKDIR, "-m", "0755", path].map(String::from), None);
        if r.code != 0 {
            return Err(format!("mkdir {path}: {}", r.out.trim()));
        }
    }
    // The folder itself, as the parent of anything in it.
    parents_root_owned(host, &format!("{path}/x"))
}

/// The folders above every account's home (contract C3, `agent_home`); the
/// undo of the last account removes them.
const HOME_PARENTS: [&str; 2] = ["/private/var/lib/derm", "/private/var/lib/derm/agents"];
/// The folder of `super::PF_TOKEN_FILE` (contract C4).
const PF_TOKEN_DIR: &str = "/private/var/db/derm";
const MKDIR: &str = "/bin/mkdir";
const CHOWN: &str = "/usr/sbin/chown";

/// C9: the `sshd_config.d` file that keeps the agents' group out of SSH.
/// `install.sh` step 2 writes it; the last account's undo removes it.
pub(crate) const SSHD_DROPIN: &str = "/private/etc/ssh/sshd_config.d/100-derm.conf";

/// C9's file's text, when `sshd_config` (its text) reads the drop-in
/// folder: an uncommented `Include` naming `/etc/ssh/sshd_config.d/*`
/// (macOS ships it, V by run on Tony's Mac, B0-15). `Err` names why the
/// file would not be read, so the installer says so and does not write it.
// Not called: `install.sh` step 2 writes C9's file in shell (lane B2,
// part 2); this Rust render and its test stay for when the root copy takes
// that step (integration p3a narrowed `agents/mod.rs`'s `allow` to here).
#[allow(dead_code)]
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

/// Who holds `id` in a `dscl . -list` listing (the shape [`free_id`]
/// reads, I): the first name on a line ending in `id`, `None` when no line
/// does; a line that does not end in a number refuses, as in `free_id`.
pub(crate) fn id_holder(listing: &str, id: u32) -> Result<Option<String>, String> {
    let mut holder = None;
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let mut words = line.split_whitespace();
        let last = words.next_back();
        let n = last
            .and_then(|w| w.parse::<i64>().ok())
            .ok_or_else(|| format!("dscl listing line {line:?}: no id"))?;
        if n == i64::from(id) && holder.is_none() {
            holder = Some(words.collect::<Vec<_>>().join(" "));
        }
    }
    Ok(holder)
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
    let write = write_checked;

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
    // The daemon's shell line redirects `pfctl -E` into this folder: without
    // it pf is never enabled, and `launchctl bootstrap` still exits 0.
    make_root_folder(host, PF_TOKEN_DIR)?;
    if pf_read(host, a.uid, a.gid).is_err() {
        // The daemon takes pf's -E reference. One that is loaded already
        // (an earlier account's; pf went off since) goes first: a second
        // `bootstrap` of it fails (exit 5, V by run, CI run 47683178483).
        let old = pf_token_now(host);
        let label = format!("system/{}", super::PF_DAEMON_LABEL);
        host.run(&[LAUNCHCTL, "bootout", &label].map(String::from), None);
        step(
            host,
            &[LAUNCHCTL, "bootstrap", "system", super::PF_DAEMON_PLIST],
            None,
        )?;
        let up = pf_wait(host, a.uid, a.gid);
        // M12-3: the daemon took a new reference; the old one, if pf still
        // holds it, would keep pf on after the undo. Its exit says nothing
        // derm needs: a token pf no longer holds fails here.
        if let (Some(old), Some(new)) = (old, pf_token_now(host)) {
            if old != new {
                host.run(&[super::PFCTL, "-X", &old].map(String::from), None);
            }
        }
        up?;
    }
    // C2: the group and the account, disabled (V by run, B0 phase 2).
    let gid = a.gid.to_string();
    let uid = a.uid.to_string();
    // Part 3: derm's mark, which the uninstaller reads before any delete.
    let mark = account_mark(&a.name[crate::run::user::slug::PREFIX.len()..]);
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
    // M1-1: `-password -` reads one line of stdin when stdin is not a
    // terminal, also with a controlling terminal there (V by run, macOS
    // 26.7.2, CI run 47678414012), so a fresh password nobody keeps goes in
    // there and never on argv. sysadminctl exits 0 when it made nothing
    // (5402, a name or uid taken; the same run): the record decides.
    let add = [
        super::SYSADMINCTL,
        "-addUser",
        a.name,
        "-fullName",
        &mark,
        "-UID",
        &uid,
        "-GID",
        &gid,
        "-shell",
        ACCOUNT_SHELL,
        "-home",
        &home,
        "-password",
        "-",
    ]
    .map(String::from);
    let added = {
        let password = OncePassword::new()?;
        let mut r = host.run(&add, Some(password.line()));
        r.out = password.scrub(&r.out);
        r
    };
    if added.code != 0 {
        return Err(format!(
            "`{}` failed ({}): {}",
            add.join(" "),
            added.code,
            added.out.trim()
        ));
    }
    account_made(host, a, &home).map_err(|e| {
        format!(
            "`{}` exited 0, but {e}; it printed: {}",
            add.join(" "),
            added.out.trim()
        )
    })?;
    done.borrow_mut().push(add.join(" "));
    step(host, &[PWPOLICY, "-u", a.name, "-disableuser"], None)?;
    super::walls::account_disabled(&mut |argv| run_words(host, argv), a.name)?;
    // C3, C10: the folders, the keychain.
    make_account_folders(host, a)?;
    done.borrow_mut()
        .push(format!("folders: {}", folders.join(", ")));
    make_keychain(host, a.uid, &keychain_path(&home))?;
    done.borrow_mut()
        .push(format!("keychain: {}", keychain_path(&home)));
    // C2 (2): cron and at.
    let named = write_deny_lines(host, &[a.name])?;
    done.borrow_mut()
        .push(format!("{}: {}", named.join(", "), a.name));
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
    // Part 3: a check or a move that fails leaves no `.derm-new` behind.
    let checked = step(host, &[VISUDO, "-cf", &tmp], None)
        .and_then(|()| step(host, &[MV, "-f", &tmp, &sudoers], None));
    if let Err(e) = checked {
        let left = match host.lstat(&tmp) {
            Some(s) if !s.link && !s.dir => {
                let r = host.run(&[RM.to_string(), "-f".into(), tmp.clone()], None);
                if r.code == 0 {
                    String::new()
                } else {
                    format!("; {tmp} is left, remove it by hand: {}", r.out.trim())
                }
            }
            Some(_) => format!("; {tmp} is a link or a folder, left as it is"),
            None => String::new(),
        };
        return Err(format!("{e}{left}"));
    }
    Ok(done.into_inner())
}

const PWPOLICY: &str = "/usr/bin/pwpolicy";
/// An agent account's shell (contract C2).
pub(crate) const ACCOUNT_SHELL: &str = "/usr/bin/false";

/// Overwrites `bytes` with zeros in a way the compiler keeps.
fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference to one byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// The password `sysadminctl -addUser` gets (M1-1): from the OS random
/// source (`/dev/urandom`), used once, kept nowhere, wiped when
/// dropped. No `Debug`, so no message can print it.
struct OncePassword(String);

impl OncePassword {
    /// Its length: about 147 bits; under `getpass`'s 128 characters.
    const LEN: usize = 40;

    /// Lower case, digit, upper case, symbol, in turn: every class a policy
    /// may ask for, and never the same or the next character twice in a
    /// row, which "simple" password rules refuse. Two random bytes choose
    /// each character (a bias under 0.04%); they are wiped too.
    fn new() -> Result<Self, String> {
        const CLASSES: [&[u8]; 4] = [
            b"abcdefghijklmnopqrstuvwxyz",
            b"0123456789",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            b"-_.+",
        ];
        let mut seed = [0u8; Self::LEN * 2];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut seed))
            .map_err(|e| format!("the account's password: the OS random source: {e}"))?;
        // Room for all of it: a String that grew would leave a copy behind.
        let mut line = String::with_capacity(Self::LEN + 1);
        for (i, two) in seed.chunks_exact(2).enumerate() {
            let class = CLASSES[i % CLASSES.len()];
            let n = usize::from(two[0]) * 256 + usize::from(two[1]);
            line.push(char::from(class[n % class.len()]));
        }
        wipe(&mut seed);
        line.push('\n');
        Ok(Self(line))
    }

    /// The line for stdin, its newline with it.
    fn line(&self) -> &str {
        &self.0
    }

    /// `text` without the password, should a tool ever echo it.
    fn scrub(&self, text: &str) -> String {
        text.replace(self.0.trim_end(), "<password>")
    }
}

impl Drop for OncePassword {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        wipe(&mut bytes);
    }
}

/// Reads the account back after `sysadminctl -addUser` (M1-1): derm's mark
/// and uid ([`account_existing`]), and the group, home and shell asked for,
/// each exactly once. A read that fails or cannot be understood is not a
/// made account.
fn account_made(host: &mut dyn Host, a: &AccountSpec<'_>, home: &str) -> Result<(), String> {
    let path = format!("/Users/{}", a.name);
    let gid = a.gid.to_string();
    let want = [
        ("PrimaryGroupID", gid.as_str()),
        ("NFSHomeDirectory", home),
        ("UserShell", ACCOUNT_SHELL),
    ];
    let argv: Vec<String> = [DSCL, ".", "-read", &path, "RealName", "UniqueID"]
        .into_iter()
        .chain(want.iter().map(|(k, _)| *k))
        .map(String::from)
        .collect();
    let r = host.run(&argv, None);
    match account_existing(r.code, &r.out, a.name, a.uid) {
        Existing::Ours => {}
        Existing::Gone => return Err(format!("there is no record of {}", a.name)),
        Existing::NotOurs(why) => return Err(why),
    }
    for (key, v) in want {
        let got = dscl_values(&r.out, key);
        if got.len() != 1 || got[0] != v {
            return Err(format!("{}: {key} is {got:?}, not {v:?}", a.name));
        }
    }
    Ok(())
}

/// Polls for up to about 10 s until pf holds the account
/// ([`super::walls::pf_up`]): the LaunchDaemon runs on its own time, and
/// `launchctl bootstrap` exits 0 whatever its line does (M1-1's review, R1).
fn pf_wait(host: &mut dyn Host, uid: u32, gid: u32) -> Result<(), String> {
    let mut last = pf_read(host, uid, gid);
    for _ in 0..30 {
        if last.is_ok() {
            break;
        }
        host.pause(std::time::Duration::from_millis(250));
        last = pf_read(host, uid, gid);
    }
    last.map_err(|e| format!("{e}. No account was made"))
}

fn pf_read(host: &mut dyn Host, uid: u32, gid: u32) -> Result<(), String> {
    let token = host.read(super::PF_TOKEN_FILE);
    super::walls::pf_up(&mut |a| run_words(host, a), token.as_deref(), uid, gid)
}

fn pf_token_now(host: &dyn Host) -> Option<String> {
    host.read(super::PF_TOKEN_FILE)
        .and_then(|t| super::pf_token(&t))
}

/// True when everything an install leaves for `a` is there (an upgrade runs
/// `install.sh` again on such an account): the record, the disable, the
/// keychain's file, the cron and `at` lines and `person`'s sudoers rule,
/// the install's last step. Reads only.
pub(crate) fn account_whole(host: &mut dyn Host, a: &AccountSpec<'_>, person: &str) -> bool {
    let (Ok(folders), Ok((sudoers, rule))) = (account_folders(a), sudoers_rule(person)) else {
        return false;
    };
    let home = &folders[0];
    let keychain = host.lstat(&keychain_path(home));
    // G2a item 5 (review L3): each program's own match, not `lines()`.
    let denied = super::cron::lines_hold(&HostView(&*host), a.name).is_ok();
    denied
        && keychain.is_some_and(|s| !s.link && !s.dir && s.uid == a.uid && s.mode == 0o600)
        && host.read(&sudoers).as_deref() == Some(rule.as_str())
        && account_made(host, a, home).is_ok()
        && super::walls::account_disabled(&mut |argv| run_words(host, argv), a.name).is_ok()
}

fn run_words(host: &mut dyn Host, argv: &[&str]) -> Ran {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    host.run(&argv, None)
}

const VISUDO: &str = "/usr/sbin/visudo";
const MV: &str = "/bin/mv";

// ---- Part 3 (lane B2): the account's mark, existence reads before each
// delete, per-account removal, `derm agents check`, the real host.

/// The mark the installer gives an account (`sysadminctl -addUser <name>
/// -fullName <mark>`), as Linux's comment `derm agent <slug>`
/// (`packaging/linux/agent-user/uninstall.sh:76-78`, V by read). The
/// uninstaller deletes no account whose `RealName` is not exactly this and
/// whose `UniqueID` is not the registry's. `-fullName` is
/// sysadminctl's flag for the RealName (V by run, CI run 47678414012).
pub(crate) fn account_mark(slug: &str) -> String {
    format!("derm agent {slug}")
}

/// `dscl`, by absolute path (rules case 37; V by run, CI run 47678414012).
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

/// The values of `key` in `dscl . -read`'s output: `Key: value` on one
/// line, or `Key:` then one value per following line indented by a space
/// (dscl's form for values with white space; V by run, CI run 47678414012).
fn dscl_values(out: &str, key: &str) -> Vec<String> {
    let mut vals = Vec::new();
    let mut lines = out.lines().peekable();
    while let Some(l) = lines.next() {
        let Some(rest) = l.strip_prefix(key).and_then(|r| r.strip_prefix(':')) else {
            continue;
        };
        let rest = rest.trim();
        if !rest.is_empty() {
            vals.push(rest.to_string());
            continue;
        }
        while let Some(next) = lines.peek() {
            let Some(v) = next.strip_prefix(' ') else {
                break;
            };
            vals.push(v.trim().to_string());
            lines.next();
        }
    }
    vals
}

/// Reads `dscl . -read /Users/<name> RealName UniqueID`'s exit and output:
/// `Gone` only on dscl's "record not found" error (`eDSRecordNotFound`,
/// exit 56; V by run, CI run 47678414012); `Ours` only with exactly one `RealName` that is
/// [`account_mark`] and one `UniqueID` that is `uid`; anything else is
/// `NotOurs`, so a read derm cannot understand deletes nothing.
pub(crate) fn account_existing(code: i32, out: &str, name: &str, uid: u32) -> Existing {
    if code != 0 {
        if out.contains("eDSRecordNotFound") {
            return Existing::Gone;
        }
        return Existing::NotOurs(format!(
            "{name}: `dscl . -read` failed ({code}): {}",
            out.trim()
        ));
    }
    let Some(slug) = name.strip_prefix(crate::run::user::slug::PREFIX) else {
        return Existing::NotOurs(format!("{name}: not an agent account's name"));
    };
    let want = account_mark(slug);
    let real = dscl_values(out, "RealName");
    let ids = dscl_values(out, "UniqueID");
    match (real.as_slice(), ids.as_slice()) {
        ([r], [id]) if *r == want && *id == uid.to_string() => Existing::Ours,
        ([r], [_]) if *r != want => Existing::NotOurs(format!(
            "{name}: RealName {r:?} is not {want:?}: not derm's account"
        )),
        ([_], [id]) => Existing::NotOurs(format!(
            "{name}: UniqueID {id} is not {uid}: not derm's account"
        )),
        _ => Existing::NotOurs(format!(
            "{name}: dscl's answer has not exactly one RealName and one UniqueID: \
             not derm's account as far as derm can tell"
        )),
    }
}

/// Reads whether the account is there and derm's (see [`account_existing`]).
fn read_account(host: &mut dyn Host, name: &str, uid: u32) -> Existing {
    let r = host.run(
        &[
            DSCL.to_string(),
            ".".into(),
            "-read".into(),
            format!("/Users/{name}"),
            "RealName".into(),
            "UniqueID".into(),
        ],
        None,
    );
    account_existing(r.code, &r.out, name, uid)
}

/// Reads whether the group is there: `Gone` on "record not found", `Ours`
/// when the read succeeds (its name is derm's, checked by
/// `uninstall_steps`), `NotOurs` when the read fails otherwise.
pub(crate) fn read_group(host: &mut dyn Host, group: &str) -> Existing {
    let r = host.run(
        &[
            DSCL.to_string(),
            ".".into(),
            "-read".into(),
            format!("/Groups/{group}"),
            "PrimaryGroupID".into(),
        ],
        None,
    );
    match r.code {
        0 => Existing::Ours,
        _ if r.out.contains("eDSRecordNotFound") => Existing::Gone,
        c => Existing::NotOurs(format!(
            "{group}: `dscl . -read` failed ({c}): {}",
            r.out.trim()
        )),
    }
}

/// Removes one account (`name`, one of `spec.accounts`, which lists every
/// account in the registry, C1). With the last account it is the full
/// [`run_uninstall`]. Otherwise only the account's parts go, as Linux's
/// per-account undo (`packaging/linux/agent-user/README.md`, V by read):
/// its mark read first (an account that is not derm's removes nothing),
/// its launchd domain booted out, the account deleted, its home removed
/// (with the `lstat` checks) and checked gone, then, only when all of
/// that held, the anchor rewritten without its uid and loaded again (so
/// the uid stays walled while the account exists), and its cron and `at`
/// lines taken out. The registry's entry is the caller's (C1, request R-4).
pub(crate) fn run_uninstall_account(
    host: &mut dyn Host,
    spec: &UninstallSpec<'_>,
    name: &str,
    gid: u32,
) -> Undone {
    let mut done = Undone::default();
    if let Err(e) = uninstall_steps(spec) {
        done.failures.push(format!("nothing removed: {e}"));
        return done;
    }
    let Some(&(_, uid, home)) = spec.accounts.iter().find(|(n, _, _)| *n == name) else {
        done.failures.push(format!(
            "nothing removed: {name} is not one of derm's accounts"
        ));
        return done;
    };
    if spec.accounts.len() == 1 {
        return run_uninstall(host, spec);
    }
    let others: Vec<u32> = spec
        .accounts
        .iter()
        .filter(|(n, _, _)| *n != name)
        .map(|(_, u, _)| *u)
        .collect();
    let anchor = match super::pf_anchor(&others, gid) {
        Ok(a) => a,
        Err(e) => {
            done.failures.push(format!("nothing removed: {e}"));
            return done;
        }
    };
    let mut gone = std::collections::BTreeSet::new();
    match read_account(host, name, uid) {
        Existing::Ours => {}
        Existing::Gone => {
            done.notes.push(format!("{name}: already gone"));
            gone.insert(name.to_string());
        }
        Existing::NotOurs(why) => {
            done.failures.push(format!("nothing removed: {why}"));
            return done;
        }
    }
    let argv = |a: &[&str]| -> Vec<String> { a.iter().map(|s| s.to_string()).collect() };
    let steps = vec![
        argv(&[LAUNCHCTL, "bootout", &format!("user/{uid}")]),
        argv(&[super::SYSADMINCTL, "-deleteUser", name, "-secure"]),
        argv(&[RM, "-rf", home]),
        argv(&[TEST, "!", "-e", home]),
    ];
    let uids = std::collections::BTreeMap::from([(name, uid)]);
    let account_gone = run_steps(host, &steps, &uids, &gone, false, &mut done);
    if done.failures.is_empty() {
        match write_checked(host, super::PF_ANCHOR_FILE, &anchor, 0o644) {
            Ok(()) => {
                let load = argv(&[
                    super::PFCTL,
                    "-a",
                    super::PF_ANCHOR,
                    "-f",
                    super::PF_ANCHOR_FILE,
                ]);
                let r = host.run(&load, None);
                if r.code != 0 {
                    done.failures.push(format!(
                        "`{}` failed ({}): {}",
                        load.join(" "),
                        r.code,
                        r.out.trim()
                    ));
                }
            }
            Err(e) => done
                .failures
                .push(format!("{}: {e}", super::PF_ANCHOR_FILE)),
        }
    } else {
        done.notes.push(format!(
            "the pf anchor still names uid {uid}: the account's removal did not finish"
        ));
    }
    if account_gone && take_cron_jobs(host, name, uid, &mut done) {
        take_deny_lines(host, &[name], &mut done);
    }
    done
}

/// Writes `path` as root after checking every folder from `/` is root's
/// alone and the path is not a link or a folder.
pub(crate) fn write_checked(
    host: &mut dyn Host,
    path: &str,
    text: &str,
    mode: u32,
) -> Result<(), String> {
    parents_root_owned(host, path)?;
    if host.lstat(path).is_some_and(|s| s.link || s.dir) {
        return Err(format!("{path} is a link or a folder: not written"));
    }
    host.write(path, text, mode)
}

/// `derm agents check` on macOS (contract C4): the probes run as the
/// account `uid` by the root copy of derm (`<derm> agents macos-probe`,
/// which prints [`super::probe::probe_line`]; the subcommand is request
/// R-4), read against `person`, the same probes run as the person (the
/// control, [`super::probe::checked_verdict`]). Only derm's root copy is
/// ever run as the account (contract C6).
pub(crate) fn agents_check(
    host: &mut dyn Host,
    uid: u32,
    derm: &str,
    person: &super::Probes,
) -> super::Verdict {
    let root_derm = format!("{ROOT_LIB}/bin/derm");
    if derm != root_derm {
        return super::Verdict::Refuse(format!(
            "{derm} is not derm's root copy {root_derm} (contract C6): nothing run as the account"
        ));
    }
    let r = host.run_as_account(
        uid,
        &[derm.to_string(), "agents".into(), "macos-probe".into()],
        None,
    );
    if r.code != 0 {
        return super::Verdict::Refuse(format!(
            "the probes did not run as the account ({}): {}",
            r.code,
            r.out.trim()
        ));
    }
    let line = r
        .out
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    match super::probe::parse_probe_line(line) {
        Some(account) => super::probe::checked_verdict(&account, person),
        None => super::Verdict::Refuse(format!(
            "the probes as the account printed {:?}, not their line",
            r.out.trim()
        )),
    }
}

/// How the real host runs a command as an agent account: in a new
/// security session made by root (`SessionCreate(0,0)`, i.e.
/// `setaudit_addr` with `AU_ASSIGN_ASID`), dropped to the account (groups,
/// gid, then uid, checked after), with an environment built from constants
/// (contract C5; `run::user::macos`'s module doc). Lane B1's helper code
/// supplies it (B1 at `8346c77` has the launch line, `chat_env`,
/// `keychain_verdict` and the sweep, not the drop itself); until then
/// [`NoSession`] refuses. A shell `sudo -u` is never a stand-in (B0 step
/// 15c).
pub(crate) trait SessionDrop {
    /// Runs `argv` as `uid` in a new session, with `stdin` when given;
    /// stdout and stderr together in `Ran::out`.
    fn run_as(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran;
}

/// The drop until lane B1's is wired: it refuses every command.
// Since p3d the real host uses `run_as::FreshDrop`; the tests keep this.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct NoSession;

impl SessionDrop for NoSession {
    fn run_as(&mut self, uid: u32, argv: &[String], _stdin: Option<&str>) -> Ran {
        Ran {
            code: -1,
            out: format!(
                "not run as uid {uid}: no SessionCreate drop yet (lane B1's helper, contract C5): {}",
                argv.first().map(String::as_str).unwrap_or("")
            ),
        }
    }
}

/// The real system, as root (the root copy of derm, C6, on the person's
/// yes). Commands run by absolute path with an empty environment but a
/// `PATH` of system folders; files are read and written without following
/// a link; writes go to a new file beside the target, then a rename.
#[cfg(unix)]
pub(crate) struct SystemHost<S: SessionDrop> {
    pub session: S,
}

/// The `PATH` the real host gives a root command.
#[cfg(unix)]
const ROOT_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// The new file [`replace_file`] writes beside `path` before the rename.
fn new_file(path: &str) -> String {
    format!("{path}.derm-tmp")
}

/// Puts a new file holding `text` in place of `path`, by a rename: `mode`,
/// and `owner` (uid, gid) when given. A new file has none of the old one's
/// flags, extended attributes or ACL, and macOS may give it
/// com.apple.provenance (contract C2 (2)): nothing cron or at reads.
#[cfg(unix)]
fn replace_file(
    path: &str,
    text: &str,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{fchown, OpenOptionsExt, PermissionsExt};
    let tmp = new_file(path);
    // M1-5: a file of that name is one a killed run left, and would stop
    // every run after it. Anything else there is not derm's.
    match super::cron::found(&tmp, std::fs::symlink_metadata(&tmp))? {
        None => {}
        Some(m) if m.file_type().is_file() => {
            std::fs::remove_file(&tmp).map_err(|e| format!("{tmp}: {e}"))?;
        }
        Some(_) => {
            return Err(format!(
                "{tmp} is a link or a folder, so not derm's: {path} not written (look at it and remove it by hand)"
            ))
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("{tmp}: {e}"))?;
    let r = f
        .write_all(text.as_bytes())
        .and_then(|()| owner.map_or(Ok(()), |(u, g)| fchown(&f, Some(u), Some(g))))
        .and_then(|()| f.set_permissions(std::fs::Permissions::from_mode(mode)))
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{path}: {e}"));
    }
    Ok(())
}

#[cfg(unix)]
impl<S: SessionDrop> Host for SystemHost<S> {
    fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let Some(prog) = argv.first().filter(|p| p.starts_with('/')) else {
            return Ran {
                code: -1,
                out: format!("{:?}: not an absolute program path", argv.first()),
            };
        };
        let child = Command::new(prog)
            .args(&argv[1..])
            .env_clear()
            .env("PATH", ROOT_PATH)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                return Ran {
                    code: -1,
                    out: format!("{prog}: {e}"),
                }
            }
        };
        let feeder = match (stdin, child.stdin.take()) {
            (Some(text), Some(mut pipe)) => {
                // It may hold a password: this copy is wiped once written.
                let mut text = text.as_bytes().to_vec();
                Some(std::thread::spawn(move || {
                    let _ = pipe.write_all(&text);
                    wipe(&mut text);
                }))
            }
            _ => None,
        };
        let out = child.wait_with_output();
        if let Some(f) = feeder {
            let _ = f.join();
        }
        match out {
            Ok(o) => Ran {
                code: o.status.code().unwrap_or(-1),
                out: format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            },
            Err(e) => Ran {
                code: -1,
                out: format!("{prog}: {e}"),
            },
        }
    }
    fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
        self.session.run_as(uid, argv, stdin)
    }
    fn lstat(&self, path: &str) -> Option<Stat> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).ok()?;
        Some(Stat {
            uid: m.uid(),
            mode: m.mode() & 0o7777,
            dir: m.file_type().is_dir(),
            link: m.file_type().is_symlink(),
        })
    }
    fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
        use std::os::unix::fs::MetadataExt;
        Ok(
            super::cron::found(path, std::fs::symlink_metadata(path))?.map(|m| Stat {
                uid: m.uid(),
                mode: m.mode() & 0o7777,
                dir: m.file_type().is_dir(),
                link: m.file_type().is_symlink(),
            }),
        )
    }
    fn read(&self, path: &str) -> Option<String> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .ok()?;
        let mut s = String::new();
        f.read_to_string(&mut s).ok()?;
        Some(s)
    }
    fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String> {
        if self.lstat(path).is_some_and(|s| s.link || s.dir) {
            return Err(format!("{path} is a link or a folder: not written"));
        }
        replace_file(path, text, mode, None)
    }
    fn rewrite(&mut self, path: &str, text: &str) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        match super::cron::found(path, std::fs::symlink_metadata(path))? {
            None => replace_file(path, text, 0o644, None),
            Some(m) if m.file_type().is_file() => {
                let owner = Some((m.uid(), m.gid()));
                replace_file(path, text, m.mode() & 0o7777, owner)
            }
            Some(_) => Err(format!("{path} is a link or a folder: not written")),
        }
    }
    fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String> {
        // Review M1: only "not found" is no folder; an unreadable one is
        // not an empty one.
        match self.lstat_checked(path)? {
            None => return Ok(None),
            Some(s) if s.link || !s.dir => return Err(format!("{path} is not a folder")),
            Some(_) => {}
        }
        let mut names = Vec::new();
        for e in std::fs::read_dir(path).map_err(|e| format!("{path}: {e}"))? {
            let e = e.map_err(|e| format!("{path}: {e}"))?;
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        Ok(Some(names))
    }
    fn lock(&mut self, path: &str) -> Result<Box<dyn std::any::Any>, String> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        // The folder from `/` root's alone, the file not a link (open
        // refuses one: O_NOFOLLOW), a regular 0600 file of root's; then
        // `flock(LOCK_EX)`, as `run::user::macos::lock` takes the
        // person's lock (it belongs to the open file and goes with it).
        parents_root_owned(self, path)?;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("the lock {path}: {e}"))?;
        let m = f.metadata().map_err(|e| format!("the lock {path}: {e}"))?;
        if !m.file_type().is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 {
            return Err(format!("the lock {path} is not a 0600 file of root's"));
        }
        let until = std::time::Instant::now() + REGISTRY_LOCK_WAIT;
        loop {
            // SAFETY: an integer call on the open descriptor f holds.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Box::new(f));
            }
            let e = std::io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::EWOULDBLOCK | libc::EINTR)) {
                return Err(format!("the lock {path}: {e}"));
            }
            if std::time::Instant::now() >= until {
                return Err(format!(
                    "another install or uninstall holds {path} after {} s; nothing changed, try again once it is done",
                    REGISTRY_LOCK_WAIT.as_secs()
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

/// How long the root steps wait for the registry's lock.
#[cfg(unix)]
const REGISTRY_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

#[cfg(test)]
#[path = "apply_tests.rs"]
pub(super) mod tests;
