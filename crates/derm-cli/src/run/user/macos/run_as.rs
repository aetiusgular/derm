//! The installer's run-as (design `plans/parallel/auto_A2B_p3c.md` option
//! (a) (1); review condition C1): `derm agents macos-run-as --uid <U> --
//! <argv>`, an entry of derm's root copy that only root can reach, and
//! [`FreshDrop`], lane B2's `SessionDrop`, which starts it.

use crate::agents::macos::install::apply::{Ran, SessionDrop};

/// derm's root copy (contract C6), the only program this entry runs as.
pub(crate) const ROOT_DERM: &str = "/usr/local/lib/derm/bin/derm";

/// The account the run-as drops to, from the registry (C1).
pub(crate) use super::helper::Account;

/// The calls the entry makes, in [`run`]'s order.
pub(crate) trait Host {
    /// `(getuid(), geteuid())`.
    fn ids(&mut self) -> (u32, u32);
    /// This program's path, resolved (`current_exe`, then its real path).
    fn current_exe(&mut self) -> Result<String, String>;
    fn clear_env(&mut self);
    /// The registry's (C1) account with this uid.
    fn account_by_uid(&mut self, uid: u32) -> Result<Account, String>;
    fn session_create(&mut self) -> Result<bool, String>;
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String>;
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String;
}

/// The argvs the installer runs as the account (lane B2's `make_keychain`
/// and `agents_check`, `apply.rs`), each fixed in full for `home`.
pub(crate) fn allowed_argvs(home: &str) -> Vec<Vec<String>> {
    let _ = home;
    Vec::new()
}

/// The entry's steps; returns only on a refusal or a failed exec.
pub(crate) fn run(host: &mut dyn Host, args: &[String]) -> String {
    let _ = (host, args);
    "derm agents macos-run-as: not built".into()
}

/// What [`FreshDrop`] starts for `uid` and `argv`.
pub(crate) fn fresh_drop_argv(uid: u32, argv: &[String]) -> Vec<String> {
    let _ = (uid, argv);
    Vec::new()
}

/// Lane B2's `SessionDrop` through [`run`].
pub(crate) struct FreshDrop;

impl SessionDrop for FreshDrop {
    fn run_as(&mut self, uid: u32, argv: &[String], _stdin: Option<&str>) -> Ran {
        Ran {
            code: -1,
            out: format!("not built: {uid} {}", argv.len()),
        }
    }
}

#[cfg(test)]
#[path = "run_as_tests.rs"]
mod tests;
