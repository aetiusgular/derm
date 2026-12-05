//! The macOS installer's parts that derm renders and checks (lane B2;
//! contracts C1, C2, C3, C4 and C10, and the uninstaller). Declared by the
//! B base. Compiled on every system, so the text is tested on Linux too.

/// The system a path or rule answers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Os {
    Linux,
    MacOs,
}

/// Where root keeps the agent accounts on `os` (contract C1). On macOS
/// `/etc` is a link into `/private` (rules case 111), and the reader refuses
/// a link anywhere from `/` (`run/user/anchor.rs:169-182`). Not built:
/// today's value on every system.
pub(crate) fn agents_path(_os: Os) -> &'static str {
    crate::run::user::slug::AGENTS
}

/// An agent account's home on `os` (contract C3; Tony's call C-2 (b),
/// `plans/parallel_build_accounts.md` 8.11): the Linux shape, by its real
/// path on macOS (`/var` is a link into `/private`, rules case 111). Not
/// built: today's Linux rule (`run/user/accounts.rs:116`) on every system.
pub(crate) fn agent_home(_os: Os, slug: &str) -> String {
    format!("/var/lib/derm/agents/{slug}")
}

/// The pf anchor's text for these account uids and the agents' gid
/// (contract C4). Not built: lane B2.
pub(crate) fn pf_anchor(_uids: &[u32], _gid: u32) -> Result<String, String> {
    Err("not built: lane B2 (contract C4)".into())
}

/// What the start check's probes saw, run as the account (contract C4).
/// `true` means the probe got an answer.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Probes {
    /// TCP to a public IPv4 address, port 443.
    pub tcp4: bool,
    /// TCP to a public IPv6 address, port 443.
    pub tcp6: bool,
    /// UDP to a public address on a port other than 53.
    pub udp_other: bool,
    /// A DNS query over UDP to a public resolver (`@1.1.1.1`, port 53).
    pub dns_udp: bool,
    /// The same over TCP.
    pub dns_tcp: bool,
}

/// What the start does with the probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The chat starts; each note goes on the start line and in
    /// `run.start`'s `agentUser`.
    Start { notes: Vec<String> },
    /// The chat does not start; the reason names the probe.
    Refuse(String),
}

/// Tony's answer to CHK-3 (3 Dec 2026): (b). An answered DNS probe is
/// named as an open route and does not refuse the chat; any other answered
/// probe refuses it. Not built: lane B2.
pub(crate) fn probe_verdict(_p: &Probes) -> Verdict {
    Verdict::Refuse("not built: lane B2 (contract C4)".into())
}

/// The lines the installer feeds on stdin to `security -i`, as the account
/// in a `SessionCreate` session, to make store B′'s keychain (contract C10;
/// `acctB0.md` "What B base, go must take", R4c): `create-keychain -p
/// <random>`, `list-keychains -d user -s`, `default-keychain -d user -s`,
/// `lock-keychain`, each naming `keychain`. The password is fresh per call
/// and dropped; it never goes on argv. Not built: lane B2.
pub(crate) fn keychain_recipe(_keychain: &str) -> Result<Vec<String>, String> {
    Err("not built: lane B2 (contract C10)".into())
}

/// `/usr/lib/cron/cron.deny` or `/usr/lib/cron/at.deny` with `accounts`
/// added (`add`) or taken out (`acctB0_runs2.md` steps 15 and 15b: a
/// disabled account installs a crontab and an `at` job unless named
/// there). Every other line is kept as it was. Not built: lane B2.
pub(crate) fn deny_file_text(
    _existing: &str,
    _accounts: &[&str],
    _add: bool,
) -> Result<String, String> {
    Err("not built: lane B2 (contract C2)".into())
}

/// What the uninstaller removes (`acctB0.md` step 19 and Look out 7d;
/// Revise 3, RCHK2-3: the homes, the LaunchDaemon and its token, and derm's
/// root folders too).
pub(crate) struct UninstallSpec<'a> {
    /// Each agent account's name, uid and home by its real path (contract
    /// C3: `/private/var/lib/derm/agents/<slug>`, outside `/Users`, where
    /// `sysadminctl -deleteUser` removing it is not run, NF).
    pub accounts: &'a [(&'a str, u32, &'a str)],
    /// The agents' group (`derm-agents`).
    pub group: &'a str,
    /// The person's home, and the ACL entry the installer recorded on it
    /// (optional second layer, step 16).
    pub person_home: &'a str,
    pub home_acl: Option<&'a str>,
    /// `/private/etc/sudoers.d/derm-<person>` (contract C5).
    pub sudoers_file: &'a str,
    /// The pf anchor (contract C4).
    pub pf_anchor: &'a str,
    /// The LaunchDaemon that reloads the anchor at boot (contract C4):
    /// its label and its plist's path.
    pub launch_daemon: &'a str,
    pub launch_daemon_plist: &'a str,
    /// The `-E` token the LaunchDaemon keeps (contract C4), as the
    /// uninstaller read it from `pf_token_file`, when there is one.
    pub pf_token: Option<&'a str>,
    pub pf_token_file: &'a str,
    /// derm's root folders: `/usr/local/lib/derm` (C6),
    /// `/private/etc/derm` (C1, C4), `/private/var/lib/derm` (C3),
    /// `/private/var/db/derm` (C4).
    pub root_dirs: &'a [&'a str],
}

/// The uninstaller's commands, in order, each an argv: per account its
/// launchd domain booted out, then `sysadminctl -deleteUser` (which kills
/// its processes and removes a home under `/Users` and its Public share
/// point; never `dscl`), then its home under `/private/var/lib` removed;
/// then the group, the ACL entry, the LaunchDaemon booted out and its plist
/// removed, the pf anchor flushed and its `-E` reference released, the
/// token file, the sudoers file and derm's root folders removed. Every
/// removal is followed by a check that the path is gone. Not built: lane
/// B2.
pub(crate) fn uninstall_steps(_spec: &UninstallSpec<'_>) -> Result<Vec<Vec<String>>, String> {
    Err("not built: lane B2 (the uninstaller)".into())
}
