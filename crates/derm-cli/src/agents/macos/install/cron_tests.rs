//! G2a item 5's unit tests: rules (a) to (d) on a test's view.

use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct Fake {
    files: BTreeMap<String, Got>,
    there: Vec<String>,
    owned: BTreeMap<u32, Vec<String>>,
    /// Review M1: paths whose read fails with this error, not "not found".
    errs: BTreeMap<String, String>,
}

impl View for Fake {
    fn file(&self, path: &str) -> Got {
        self.files.get(path).cloned().unwrap_or(Got::Missing)
    }
    fn there(&self, path: &str) -> Result<bool, String> {
        if let Some(e) = self.errs.get(path) {
            return Err(format!("{path} could not be read: {e}"));
        }
        Ok(self.there.iter().any(|p| p == path))
    }
    fn owned_by(&self, dir: &str, uid: u32) -> Result<Vec<String>, String> {
        assert_eq!(dir, JOBS);
        if let Some(e) = self.errs.get(dir) {
            return Err(format!("{dir} could not be read: {e}"));
        }
        Ok(self.owned.get(&uid).cloned().unwrap_or_default())
    }
}

/// What root's `lstat` gets in a folder behind Full Disk Access (review M1).
const EPERM: &str = "Operation not permitted (os error 1)";

const NAME: &str = "derm-max";

/// The system's own files with derm's lines added, as the install leaves
/// them: every rule holds.
fn installed() -> Fake {
    let mut f = Fake::default();
    f.files
        .insert(CRON_DENY.into(), Got::Text("Guest\nderm-max\n".into()));
    f.files
        .insert(AT_DENY.into(), Got::Text("derm-max\n".into()));
    f
}

fn refused(f: &Fake) -> String {
    closed(f, NAME, 601).expect_err("refused")
}

#[test]
fn e5b_the_installed_files_pass() {
    assert_eq!(closed(&installed(), NAME, 601), Ok(()));
}

/// Rule (a), the deny files: the system's own (`Guest`, empty), a file not
/// there, and lines the programs do not read as the name.
#[test]
fn e5b_a_deny_file_without_the_accounts_line_refuses() {
    for (file, text) in [
        (CRON_DENY, "Guest\n"),
        (AT_DENY, ""),
        // A line of another name that starts with this one.
        (CRON_DENY, "Guest\nderm-maxi\n"),
        (AT_DENY, "derm-maxi\n"),
        // `\r\n`: cron compares the line with only `\n` stripped, and at
        // wants `\n` right after the name.
        (CRON_DENY, "Guest\nderm-max\r\n"),
        (AT_DENY, "derm-max\r\n"),
        // at: a last line with no newline does not deny.
        (AT_DENY, "derm-max"),
    ] {
        let mut f = installed();
        f.files.insert(file.into(), Got::Text(text.into()));
        let why = refused(&f);
        assert!(
            why.contains(file) && why.contains(NAME),
            "{file} {text:?}: {why}"
        );
    }
    let mut f = installed();
    f.files.remove(CRON_DENY);
    let why = refused(&f);
    assert!(
        why.contains(CRON_DENY) && why.contains("not there"),
        "{why}"
    );
}

/// With neither of its files `at` is root's alone (`perm.c:98-139`), so an
/// absent `at.deny` holds. `crontab` is not: `COMMAND_MODE=legacy` lets anyone
/// use it then (`crontab.c:127`, `misc.c:374`), so an absent `cron.deny`
/// refuses. An `at.allow` that names the account still refuses.
#[test]
fn g2a_2_an_absent_at_deny_keeps_the_account_from_at() {
    let mut f = installed();
    f.files.remove(AT_DENY);
    assert_eq!(closed(&f, NAME, 601), Ok(()));
    f.files
        .insert(AT_ALLOW.into(), Got::Text("derm-max\n".into()));
    assert!(refused(&f).contains(AT_ALLOW));
    // One that cannot be read is not absent.
    let mut f = installed();
    f.files.insert(
        AT_DENY.into(),
        Got::Bad(format!("{AT_DENY} could not be read: {EPERM}")),
    );
    assert!(refused(&f).contains(AT_DENY));
}

/// cron reads a last line with no newline as a line (`fgets`); so it
/// counts for `cron.deny`, and only there.
#[test]
fn e5b_each_programs_own_match() {
    assert!(cron_lists("Guest\nderm-max", NAME));
    assert!(!at_lists("derm-max", NAME));
    assert!(cron_lists("derm-max\n", NAME) && at_lists("derm-max\n", NAME));
    assert!(!cron_lists("derm-max\r\n", NAME) && !at_lists("derm-max\r\n", NAME));
    assert!(!cron_lists("derm-ma\n", NAME) && !at_lists(" derm-max\n", NAME));
    let mut f = installed();
    f.files
        .insert(CRON_DENY.into(), Got::Text("Guest\nderm-max".into()));
    assert_eq!(closed(&f, NAME, 601), Ok(()));
}

/// Rule (a), the allow files (review L2): one that names the account
/// overrides the deny line and refuses; one that does not name it holds
/// the wall whatever the deny file says.
#[test]
fn e5b_an_allow_file_decides_before_the_deny_file() {
    for (allow, deny) in [(CRON_ALLOW, CRON_DENY), (AT_ALLOW, AT_DENY)] {
        let mut f = installed();
        f.files.insert(allow.into(), Got::Text("derm-max\n".into()));
        let why = refused(&f);
        assert!(why.contains(allow) && why.contains(NAME), "{why}");
        let mut f = installed();
        f.files.insert(allow.into(), Got::Text("root\n".into()));
        f.files.insert(deny.into(), Got::Text(String::new()));
        assert_eq!(
            closed(&f, NAME, 601),
            Ok(()),
            "{allow} without the name holds"
        );
    }
}

/// Rule (b): a file that is a link, not a regular file or not root's.
#[test]
fn e5b_a_permission_file_that_is_not_a_plain_file_of_roots_refuses() {
    for file in [CRON_DENY, AT_DENY, CRON_ALLOW, AT_ALLOW] {
        let mut f = installed();
        f.files
            .insert(file.into(), Got::Bad(format!("{file} is a link")));
        let why = refused(&f);
        assert!(why.contains(file), "{why}");
    }
}

/// Rule (c): a crontab of the account's, which cron runs whatever the deny
/// file says; the mend is `rm` (crontab -r -u is refused while the line is
/// there, review M1).
#[test]
fn e5b_a_crontab_of_the_accounts_refuses_naming_rm() {
    let mut f = installed();
    f.there.push(format!("{TABS}/{NAME}"));
    let why = refused(&f);
    assert!(why.contains(&format!("{TABS}/{NAME}")), "{why}");
    assert!(why.contains(&format!("sudo rm {TABS}/{NAME}")), "{why}");
    // Another name's crontab is not this account's.
    let mut f = installed();
    f.there.push(format!("{TABS}/derm-maxi"));
    assert_eq!(closed(&f, NAME, 601), Ok(()));
}

/// Rule (d): an `at` job owned by the account's uid.
#[test]
fn e5b_an_at_job_of_the_accounts_uid_refuses() {
    let mut f = installed();
    f.owned.insert(601, vec![format!("{JOBS}/a0000101c9101b")]);
    let why = refused(&f);
    assert!(why.contains(&format!("{JOBS}/a0000101c9101b")), "{why}");
    let mut f = installed();
    f.owned.insert(602, vec![format!("{JOBS}/a00002")]);
    assert_eq!(closed(&f, NAME, 601), Ok(()), "another uid's job");
}

/// Review M1: only "not found" means nothing is there. Any other error
/// reading `tabs/` or `jobs/` refuses at a start and a sign-in (both run
/// `closed`, `walls::both_up`), naming the path and the error.
#[test]
fn e5b_m1_a_permission_error_refuses_a_start_naming_the_path() {
    let tab = format!("{TABS}/{NAME}");
    let mut f = installed();
    f.errs.insert(tab.clone(), EPERM.into());
    let why = closed(&f, NAME, 601).expect_err("an unreadable crontab path refuses");
    assert!(
        why.contains(&tab) && why.contains("Operation not permitted"),
        "{why}"
    );
    let mut f = installed();
    f.errs.insert(JOBS.into(), EPERM.into());
    let why = closed(&f, NAME, 601).expect_err("an unreadable jobs folder refuses");
    assert!(
        why.contains(JOBS) && why.contains("Operation not permitted"),
        "{why}"
    );
}

/// Review M1, the real system's reading: `found` takes "not found" as
/// nothing there and any other error as a refusal naming the path.
#[test]
fn e5b_m1_found_takes_only_not_found_as_absent() {
    use std::io::{Error, ErrorKind};
    let p = "/usr/lib/cron/tabs/derm-max";
    assert_eq!(found(p, Ok(7)), Ok(Some(7)));
    assert_eq!(
        found::<u8>(p, Err(Error::from(ErrorKind::NotFound))),
        Ok(None)
    );
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::Other,
        ErrorKind::Interrupted,
    ] {
        let e = Error::from(kind);
        let shown = e.to_string();
        let got = found::<u8>(p, Err(e)).expect_err("refused");
        assert!(got.contains(p) && got.contains(&shown), "{kind:?}: {got}");
    }
    let eperm = Error::from_raw_os_error(libc::EPERM);
    let got = found::<u8>(p, Err(eperm)).expect_err("EPERM refuses");
    assert!(got.contains("Operation not permitted"), "{got}");
}

/// Review L2: the deny line's mend is safe when the file's last line has
/// no newline (a hand-edited `Guest`): `printf '\n%s\n'`, never `echo`,
/// which would append to that line. Applied, it passes. No mend offers to
/// run the install again, which refuses an account that is not whole.
#[test]
fn e5b_l2_the_deny_mend_is_safe_without_a_last_newline() {
    for (file, text) in [(CRON_DENY, "Guest"), (AT_DENY, "")] {
        let mut f = installed();
        f.files.insert(file.into(), Got::Text(text.into()));
        let why = refused(&f);
        let mend = format!("printf '\\n%s\\n' {NAME} | sudo tee -a {file}");
        assert!(why.contains(&mend), "{file}: {why}");
        assert!(!why.contains("echo") && !why.contains("install"), "{why}");
        // The mend, as the shell does it.
        f.files
            .insert(file.into(), Got::Text(format!("{text}\n{NAME}\n")));
        assert_eq!(closed(&f, NAME, 601), Ok(()), "{file} mended");
    }
    let mut f = installed();
    f.files.remove(CRON_DENY);
    let why = refused(&f);
    assert!(
        why.contains(&format!(
            "printf '\\n%s\\n' {NAME} | sudo tee -a {CRON_DENY}"
        )),
        "{why}"
    );
}
