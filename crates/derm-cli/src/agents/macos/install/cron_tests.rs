//! G2a item 5's unit tests: rules (a) to (d) on a test's view.

use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct Fake {
    files: BTreeMap<String, Got>,
    there: Vec<String>,
    owned: BTreeMap<u32, Vec<String>>,
}

impl View for Fake {
    fn file(&self, path: &str) -> Got {
        self.files.get(path).cloned().unwrap_or(Got::Missing)
    }
    fn there(&self, path: &str) -> bool {
        self.there.iter().any(|p| p == path)
    }
    fn owned_by(&self, dir: &str, uid: u32) -> Result<Vec<String>, String> {
        assert_eq!(dir, JOBS);
        Ok(self.owned.get(&uid).cloned().unwrap_or_default())
    }
}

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
    for file in [CRON_DENY, AT_DENY] {
        let mut f = installed();
        f.files.remove(file);
        let why = refused(&f);
        assert!(why.contains(file) && why.contains("not there"), "{why}");
    }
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
