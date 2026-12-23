//! Starting the harness as the agents' user (wave 5, lane V; S2 part c, rules
//! cases 53 and 125). The wave 5 base cut this seam: `run_io` calls [`wrap`]
//! on the launch plan just before the harness starts, and adds the returned
//! record to `run.start` as `detail.agentUser` (`contracts/events.md`
//! section 5).
//!
//! What it does, on Linux, for a chat with no boundary, when root has named
//! an agents' user for the person (`/etc/derm/agent-users.json`, written by
//! `packaging/linux/agent-user/install.sh` on the person's yes):
//!
//! 1. checks the user: it exists as the file says, it is not root or the
//!    person, and it is in no group that leads to root or to the person's
//!    files (`anchor::refusal`);
//! 2. checks, as that user, through the same `sudo` route, that it cannot
//!    reach the daemon's folder, `daemon.token`, `~/.derm` or the person's
//!    harness logins, that it can write the chat's folders, and that it has
//!    its own install of the harness; any miss stops the start and says what
//!    to change;
//! 3. opens the chat's bridge (`bridge.rs`): a relay to the daemon for this
//!    chat's token only, a read-only copy of the person's policy, the token
//!    file;
//! 4. rewrites the launch as `sudo -n -u <user> --preserve-env=<derm's
//!    variables> -- /usr/bin/env PATH=<the file's path> <harness> <args>`.
//!    The chat token and the bridge's paths stay in the environment, which
//!    only the harness's user and root can read (proc(5),
//!    `/proc/<pid>/environ`), never in arguments, which every local user can.
//!
//! The daemon, its token, the audit feed and the person's files stay the
//! person's. The agent gets nothing back: no `sudo` rule names it, and the
//! person's runtime folder is 0700.
//!
//! The launch plan no longer says the boundary (`Plan::clone_for_start`), so
//! `run_io` passes the chat's details in [`Context`] (lane V's request V-1,
//! applied by integration).

#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::Mutex;

#[cfg(unix)]
use serde_json::json;
use serde_json::Value;

use super::plan::Plan;

#[cfg(unix)]
pub(crate) mod accounts;
#[cfg(unix)]
pub(crate) mod anchor;
#[cfg(unix)]
pub(crate) mod bridge;
#[cfg(target_os = "linux")]
pub(crate) mod chat;
/// G2b (design section 3.2, "Code location"): derm's gate words on Codex's
/// line, OS-free, for Linux's account route and macOS's.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod codex_gate;
/// G2b PA-6 and PA-6b: a macOS account Codex chat's own Codex home, made
/// ready as the account (its `.env` refusal, its project layers, its links
/// into the store); the `.env` refusal is Linux's too.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod codex_home;
/// N-1 (d), review condition C-4: a project's own `.codex/config.toml`
/// that reaches an account Codex chat's own domain stops its start. G2b:
/// on every Unix; the macOS helper reads the project layers as the account.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod codex_project;
/// G2b (design section 3.2, "Code location"): OS-free, so on every Unix;
/// macOS reads Codex's driver words from here (PA-1) and L-B its gate words.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod codex_words;
/// G2b PA-1: the refusals of a driven chat on an agent account, one copy
/// for Linux and macOS.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod driven;
/// The chat's Landlock domain (accounts lane L1). Declared here, not in
/// `run/mod.rs`, which no lane owns; integration may move the line
/// (`plans/parallel/acct_L1.md`, request L1-1).
#[cfg(target_os = "linux")]
#[path = "../landlock/mod.rs"]
pub(crate) mod landlock;
/// The launch of a macOS account chat (the B base, contract C5; lane B1's),
/// wired into `derm run` on macOS (`macos::wire`, part 4a). Off macOS only
/// its tests call it, so the `allow` is for the other systems alone.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod macos;
/// The high finding of the lane 4 review (G3): a caller's own Pi extension.
/// G2b P-A (Pi design 2.2 (1)): OS-free, so on every Unix; macOS's account
/// Pi chat reads the same words (`macos::wire`).
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod pi_words;
/// Step P (lane PA): a chat inside its project (`contracts/projects.md`
/// section 2), the chat route's folders, variables and gateway entry.
#[cfg(target_os = "linux")]
pub(crate) mod policy_file;
#[cfg(target_os = "linux")]
pub(crate) mod project;
/// An account chat's sign-in route (case 283; G2b PA-10 on macOS).
#[cfg(unix)]
pub(crate) mod sign_in;
pub(crate) mod slug;

/// What `wrap_with` needs from `run_io` (lane V's request V-1).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Context<'a> {
    /// `none`, `srt` or `sbx`.
    pub boundary: &'a str,
    pub chat: &'a str,
    pub cwd: &'a str,
    pub folders: &'a [String],
    pub home: &'a str,
    /// The daemon's folder and socket, when a daemon is in use.
    pub daemon_dir: Option<&'a str>,
    pub daemon_socket: Option<&'a str>,
    pub token: Option<&'a str>,
    /// The policy file the gate would read.
    pub policy: &'a str,
    /// `askFallback: "harness"` in that file counts for the person.
    pub own_prompt: bool,
    /// `derm run --account <slug>` (the accounts build, request L1-2).
    /// Agent accounts are Linux only for now.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub account: Option<&'a str>,
    /// Where the harness's own words start in the launch's arguments
    /// (`run::words_at`), so derm's gate words go before them, past a
    /// Codex session subcommand (request PA-2, case 184).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub harness_args_at: Option<usize>,
    /// The harness's own words as the person gave them (`codex_words`).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub words: &'a [String],
    /// Where an account chat's sign-in tunnel posts its records, as source
    /// `run` (Tony's call 3b); `None` with no daemon.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub sign_in_sink: Option<derm_egress::Sink>,
    /// Step S3: the renewal ask the chat's sign-in tunnel holds a CONNECT
    /// for, when the sign-in is in ask mode and its harness keeps its store
    /// through a refused renewal; `None` renews as before.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub renewal: Option<crate::agents::tunnel::RenewalGate>,
    /// `derm run --ungated`: this account chat runs with no derm gate
    /// (Tony's calls 6a and C33 (a)).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub ungated: bool,
    /// P3B-R4: the macOS agent account `run_io` decided
    /// (`macos::wire::chat_account`); `None` elsewhere.
    #[cfg(unix)]
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub mac_account: Option<&'a accounts::Account>,
    /// The chat's project id (C2 (5)), for a macOS account chat.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub project: Option<&'a str>,
    /// The daemon's own token, for `report` (C2 (5)).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub daemon_token: Option<&'a str>,
}

/// Where `sudo` and `env` must be: root's, never found on `PATH` (case 37).
#[cfg(unix)]
pub(super) const SUDO: &str = "/usr/bin/sudo";
#[cfg(unix)]
pub(super) const ENV: &str = "/usr/bin/env";
#[cfg(unix)]
pub(super) const SH: &str = "/bin/sh";
/// The person may say a chat runs as them anyway (`DERM_RUN_AS=you`); the
/// chat is then unbounded as them, and the daemon's person check applies.
#[cfg(unix)]
const RUN_AS_VAR: &str = "DERM_RUN_AS";

/// The open bridge, kept until `finish` (or the process's exit).
#[cfg(unix)]
pub(super) static BRIDGE: Mutex<Option<bridge::Bridge>> = Mutex::new(None);

/// Keeps the chat's open bridge until [`finish`], or until `derm run` exits
/// without it: a start refused after its bridge opened too, whose folder
/// (with the chat's token) stayed on macOS (macOS CI of `d924a31a`: the
/// start refused because another project's chat held the account).
#[cfg(unix)]
pub(super) fn keep_bridge(b: bridge::Bridge) {
    if let Ok(mut slot) = BRIDGE.lock() {
        *slot = Some(b);
    }
    // SAFETY: atexit registers a plain function with no arguments; it runs
    // once at a normal exit, after `run_io` returns.
    unsafe {
        libc::atexit(finish_at_exit);
    }
}

/// LOG-1: [`bridge::Bridge::refused`] of the open bridge, 0 with none.
pub fn bridge_refused() -> usize {
    #[cfg(unix)]
    if let Ok(slot) = BRIDGE.lock() {
        return slot.as_ref().map_or(0, bridge::Bridge::refused);
    }
    0
}

/// G2a line 6: [`bridge::Bridge::counts`] of the open bridge, `None` with
/// none: how its relay placed and dropped connections.
pub fn bridge_counts() -> Option<serde_json::Value> {
    #[cfg(unix)]
    if let Ok(slot) = BRIDGE.lock() {
        return slot.as_ref().map(bridge::Bridge::counts);
    }
    None
}

/// The agent account a chat will run as, decided once before the broker
/// and the launch (lane L4's request R4: the broker needs it, and the
/// trust files must be where the account can read them): `--account`, else
/// `agents.default`, else none when the machine has no accounts, else a
/// refusal. `None` under a boundary, with `DERM_RUN_AS=you` (refused beside
/// `--account`), and off Linux.
/// `wrap_with` takes the result as its `account` and decides the same way.
#[cfg(target_os = "linux")]
pub(crate) fn chat_account(
    boundary: &str,
    flag: Option<&str>,
    home: &str,
) -> Result<Option<accounts::Account>, (u8, String)> {
    // C34 (a): the variable does not take a named account's chat off its
    // account, where it would run with no domain at all.
    if let (true, Some(slug)) = (run_as_you(), flag) {
        return Err(run_as_you_beside(slug));
    }
    if boundary != "none" || run_as_you() {
        return Ok(None);
    }
    let (found, refused) = accounts::load_default();
    let settings = Path::new(home).join(".derm").join("settings.json");
    let (default, warn) = accounts::default_from(&settings);
    if let Some(w) = warn {
        eprintln!("derm run: {w}");
    }
    decide_account(&found, refused.as_deref(), flag, default.as_deref())
}

/// [`chat_account`]'s decision. Review AI-6: a refused accounts file (a
/// link, a mode others can write, a newer version, a field this derm does
/// not know) counted as "no accounts", and the chat then ran as the person
/// with only a warning, even with `agents.default` set. A file that is there
/// and refused now stops the start, as a broken policy file does (case
/// 148), and so does a default that names an account where none exist.
#[cfg(target_os = "linux")]
pub(crate) fn decide_account(
    found: &[accounts::Account],
    refused: Option<&str>,
    flag: Option<&str>,
    default: Option<&str>,
) -> Result<Option<accounts::Account>, (u8, String)> {
    if let Some(why) = refused {
        return Err((
            1,
            format!("{why}; not starting the harness (a chat does not run as you because the agent accounts file is unreadable)"),
        ));
    }
    if found.is_empty() && flag.is_none() && default.is_none() {
        return Ok(None);
    }
    accounts::choose(found, flag, default)
        .map(|a| a.cloned())
        .map_err(|e| (1, format!("{e}; not starting the harness")))
}

#[cfg(all(test, unix))]
thread_local! {
    /// A unit test's chat that counts as another user's, run as this one.
    pub static AGENT_USER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Starts the harness as the agents' user when one is set up (module text).
#[cfg(unix)]
pub(crate) fn wrap_with(launch: &mut Plan, ctx: &Context) -> Result<Option<Value>, (u8, String)> {
    #[cfg(test)]
    if AGENT_USER.with(std::cell::Cell::get) {
        return Ok(Some(json!({"user": "derm-test"})));
    }
    // P3B-R4: a macOS agent account's chat starts through the root helper
    // (contract C5), by I-3's steps (`macos::chat::prepare`).
    #[cfg(target_os = "macos")]
    if let (Some(account), "none") = (ctx.mac_account, ctx.boundary) {
        return macos::wire::wrap(
            launch,
            &macos::wire::Wrap {
                account,
                chat: ctx.chat,
                project: ctx.project,
                person_home: ctx.home,
                daemon_socket: ctx.daemon_socket,
                daemon_token: ctx.daemon_token,
                chat_token: ctx.token,
                policy: ctx.policy,
                own_prompt: ctx.own_prompt,
                words: ctx.words,
                harness_args_at: ctx.harness_args_at,
                sign_in_sink: ctx.sign_in_sink.clone(),
                renewal: ctx.renewal.clone(),
                build: crate::agents::macos::off::THIS,
            },
        )
        .map(Some);
    }
    if !cfg!(target_os = "linux") || ctx.boundary != "none" {
        // A boundary keeps the agent from the daemon's token already (srt
        // hides the folder; sbx runs a VM: tk_sbx_smoke.md, step 5).
        return Ok(None);
    }
    if run_as_you() {
        eprintln!("derm run: {RUN_AS_VAR}=you: the harness runs as you with no boundary; an agent can read daemon.token, so a yes for it needs your password (S2)");
        return Ok(None);
    }
    // The accounts build: one account per subscription, one Landlock domain
    // per chat (`chat.rs`). `/etc/derm/agents.json` replaces lane V's file
    // when it names any account, or when the run names one.
    #[cfg(target_os = "linux")]
    {
        let (found, warn) = accounts::load_default();
        if let Some(w) = warn {
            // Review AI-6: never fall back to running as the person.
            return Err((1, format!("{w}; not starting the harness")));
        }
        if !found.is_empty() || ctx.account.is_some() {
            return chat::wrap(launch, ctx, &found);
        }
    }
    let me = euid();
    let entry = match anchor::for_owner(me) {
        Ok(None) => return Ok(None),
        Ok(Some(e)) => e,
        Err(why) => return Err((1, why.to_string())),
    };
    let fail = |why: String| -> Result<Option<Value>, (u8, String)> {
        Err((1, format!("{why}; not starting the harness (S2 part c)")))
    };
    let Some(agent) = anchor::account(&entry.user) else {
        return fail(format!(
            "{} names {}, which is not a user here",
            anchor::ANCHOR,
            entry.user
        ));
    };
    if agent.uid != entry.uid {
        return fail(format!(
            "{} has uid {}, not {} as {} says",
            entry.user,
            agent.uid,
            entry.uid,
            anchor::ANCHOR
        ));
    }
    let Some(owner) = anchor::account(&entry.owner).filter(|o| o.uid == me) else {
        return fail(format!(
            "{} names owner {} with another uid than yours",
            anchor::ANCHOR,
            entry.owner
        ));
    };
    let Some(groups) = anchor::groups(&agent) else {
        return fail(format!("the groups of {} could not be read", agent.name));
    };
    if let Some(why) = anchor::refusal(&agent, &groups, &owner) {
        return fail(why);
    }
    let sudo = trusted_tool(SUDO, true).map_err(|e| (1, e.to_string()))?;
    let env_tool = trusted_tool(ENV, false).map_err(|e| (1, e.to_string()))?;
    let sh = trusted_tool(SH, false).map_err(|e| (1, e.to_string()))?;
    let program = Path::new(&launch.program)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.starts_with('-'))
        .ok_or_else(|| (1, format!("{} is not a program name", launch.program)))?
        .to_string();

    // As the agents' user: what it must not reach, what it must write.
    let home = ctx.home.trim_end_matches('/');
    let mut hidden: Vec<String> = Vec::new();
    if let Some(d) = ctx.daemon_dir {
        hidden.push(d.to_string());
        hidden.push(format!("{d}/daemon.token"));
    }
    hidden.push(format!("{home}/.derm"));
    hidden.push(ctx.policy.to_string());
    for h in super::harness::HARNESSES {
        if let Some(c) = h.credential {
            hidden.push(format!("{home}/{c}"));
        }
    }
    hidden.sort();
    hidden.dedup();
    let mut writable: Vec<String> = vec![ctx.cwd.to_string()];
    writable.extend(ctx.folders.iter().cloned());
    writable.sort();
    writable.dedup();
    let probe = Probe {
        sudo: &sudo,
        sh: &sh,
        user: &entry.user,
        path: &entry.path,
        program: &program,
        hidden: &hidden,
        writable: &writable,
        exposed: &[],
    };
    let found = probe.run().map_err(|e| (1, e.to_string()))?;
    if let Some(why) = found.refusal(&entry.user, &program) {
        return fail(why);
    }

    // The bridge, when there is a daemon to bridge to.
    let mut set: Vec<(String, String)> = Vec::new();
    if let (Some(sock), Some(token)) = (ctx.daemon_socket, ctx.token) {
        let base = PathBuf::from(bridge::BASE_ROOT).join(me.to_string());
        let b = bridge::open(&bridge::Spec {
            base: &base,
            base_parent_owner: 0,
            chat: ctx.chat,
            agent_uid: agent.uid,
            daemon_socket: Path::new(sock),
            token,
            policy: Some(Path::new(ctx.policy)),
            own_prompt: ctx.own_prompt,
        })
        .map_err(|e| (1, format!("the chat's bridge: {e}")))?;
        set = bridge_env(&b, &launch.env_set);
        keep_bridge(b);
    }
    rewrite(launch, &sudo, &env_tool, &entry, &program, &set);
    eprintln!(
        "derm run: {program} starts as {}, not as you (S2 part c): your daemon, its token and your files stay yours",
        entry.user
    );
    Ok(Some(json!({
        "user": entry.user,
        "uid": entry.uid,
        "how": anchor::HOW_SUDO,
    })))
}

/// The variables that point the gate inside at the bridge.
#[cfg(unix)]
pub(super) fn bridge_env(b: &bridge::Bridge, env: &[(String, String)]) -> Vec<(String, String)> {
    let path = |p: &Path| p.to_string_lossy().into_owned();
    let mut set = vec![
        ("DERM_DAEMON_SOCKET".to_string(), path(b.socket())),
        ("DERM_POLICY".to_string(), path(b.policy())),
    ];
    for name in ["DERM_CHAT_TOKEN_FILE", "GEMINI_CLI_DERM_CHAT_TOKEN_FILE"] {
        if env.iter().any(|(k, _)| k == name) {
            set.push((name.into(), path(b.token_file())));
        }
    }
    set
}

/// Stops the chat's bridge and removes its folder. `run_io` calls it after
/// the harness exits; `atexit` covers an exit that skips that.
#[cfg(unix)]
pub(crate) fn finish() {
    if let Ok(mut slot) = BRIDGE.lock() {
        slot.take();
    }
    // Case 283's lines at the chat's end, on Linux and (G2b PA-10) macOS.
    sign_in::finish_sign_in_route();
    #[cfg(target_os = "macos")]
    macos::wire::finish();
}

/// `atexit`'s end: the bridge, and on macOS the plan file and lock only
/// (`macos::wire::finish_at_exit`, [`macos::chat::release`]): no process,
/// so no end-of-chat sweep, ever starts from an exit handler (P3B-R1;
/// p5e, review 2 I5). Never [`finish`] on macOS.
#[cfg(unix)]
pub(super) extern "C" fn finish_at_exit() {
    if let Ok(mut slot) = BRIDGE.lock() {
        slot.take();
    }
    sign_in::finish_sign_in_route();
    #[cfg(target_os = "macos")]
    macos::wire::finish_at_exit();
}

/// C34 (a)'s refusal of `DERM_RUN_AS=you` beside `--account <slug>`: the
/// chat names an agent account, and the variable would run it as the
/// person. Linux's `chat_account` and macOS's `wire::chat_account` (G2b
/// L-E fix 2, N-1) say the same words.
#[cfg(unix)]
pub(crate) fn run_as_you_beside(slug: &str) -> (u8, String) {
    (
        1,
        format!("{RUN_AS_VAR}=you runs a chat as you, and --account {slug} names an agent account; leave one out; not starting the harness"),
    )
}

#[cfg(unix)]
pub(crate) fn run_as_you() -> bool {
    std::env::var(RUN_AS_VAR).is_ok_and(|v| v == "you")
}

#[cfg(unix)]
pub(super) fn euid() -> u32 {
    derm_core::platform::effective_user()
}

/// `path` resolved, a regular file of root's that no one else can write, in
/// folders of root's no one else can write; `setid`: it must be set-user-id
/// (sudo). Returns the resolved path.
#[cfg(unix)]
pub(super) fn trusted_tool(path: &str, setid: bool) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let real = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
    let m = std::fs::metadata(&real).map_err(|e| format!("{}: {e}", real.display()))?;
    let ok =
        m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && (!setid || m.mode() & 0o4000 != 0);
    let parents_ok = real
        .ancestors()
        .skip(1)
        .all(|p| std::fs::metadata(p).is_ok_and(|d| d.uid() == 0 && d.mode() & 0o022 == 0));
    if !ok || !parents_ok {
        return Err(format!(
            "{path} ({}) is not a root-owned program{} that only root can change",
            real.display(),
            if setid { ", set-user-id," } else { "" }
        ));
    }
    Ok(real.to_string_lossy().into_owned())
}

/// The variables the harness keeps under `sudo`: derm's own, and a few a
/// terminal program needs. Never `HOME`, `PATH`, `USER`, `LOGNAME`, `SHELL`,
/// `XDG_*`, `SUDO_*` or the loader's: those describe the person, are set for
/// the agents' user, or change what a program loads.
#[cfg(unix)]
pub(super) fn keep(name: &str) -> bool {
    // The lower-case proxy names, which derm sets itself beside the upper
    // ones (`secret/chain.rs`), so both spellings reach the harness: undici
    // (Pi) reads `https_proxy` before `HTTPS_PROXY` (undici 8.12.4
    // `env-http-proxy-agent.js:33-38`), and the person's own, where their
    // sudoers keeps it, must not win over derm's (request PB-2). Only names
    // derm set reach this filter.
    if matches!(name, "https_proxy" | "http_proxy" | "no_proxy") {
        return true;
    }
    const NEVER: &[&str] = &[
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "SHELL",
        "MAIL",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
    ];
    let plain = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit();
    // JITI_: jiti's own switches decide what Pi loads and from where
    // (security review PI-S1); derm sets the one it needs on env's argv.
    plain
        && !NEVER.contains(&name)
        && !name.starts_with("XDG_")
        && !name.starts_with("SUDO_")
        && !name.starts_with("JITI_")
}

/// The terminal's variables, kept when derm run has them.
#[cfg(unix)]
pub(super) const TERMINAL: &[&str] = &[
    "TERM",
    "COLORTERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "NO_COLOR",
];

/// Step P10's I-6 (lane PA): a locale value the person's environment holds
/// passes to the account only when it is a plain locale name; any other is
/// replaced with `C.UTF-8`. sudo 1.9.15p5 lists `LC_*` and `LANG` among the
/// variables it checks for safety (`sudo -V`), yet passes
/// `--preserve-env=LC_ALL` with `LC_ALL=/tmp/evil` and `LC_CTYPE=%x`
/// unchanged (run in the cloud, 21 Nov); glibc loads a locale from a path in
/// such a value for a program that is not set-id (setlocale(3), I).
#[cfg(unix)]
pub(super) fn locale_fixes(read: &dyn Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    TERMINAL
        .iter()
        .filter(|n| matches!(**n, "LANG" | "LC_ALL" | "LC_CTYPE"))
        .filter_map(|n| read(n).map(|v| (n, v)))
        .filter(|(_, v)| !plain_locale(v))
        .map(|(n, _)| (n.to_string(), "C.UTF-8".to_string()))
        .collect()
}

/// `[A-Za-z_]+(\.[A-Za-z0-9-]+)?(@[A-Za-z0-9]+)?`, at most 64 bytes (note CC
/// section 6, I-6): `C`, `POSIX`, `en_US.UTF-8`, `de_DE@euro`.
#[cfg(unix)]
pub(super) fn plain_locale(v: &str) -> bool {
    if v.is_empty() || v.len() > 64 {
        return false;
    }
    let (rest, modifier) = match v.split_once('@') {
        Some((r, m)) => (r, Some(m)),
        None => (v, None),
    };
    let (lang, codeset) = match rest.split_once('.') {
        Some((l, c)) => (l, Some(c)),
        None => (rest, None),
    };
    let word = |s: &str, ok: &dyn Fn(u8) -> bool| !s.is_empty() && s.bytes().all(ok);
    word(lang, &|b| b.is_ascii_alphabetic() || b == b'_')
        && codeset.is_none_or(|c| word(c, &|b| b.is_ascii_alphanumeric() || b == b'-'))
        && modifier.is_none_or(|m| word(m, &|b| b.is_ascii_alphanumeric()))
}

#[cfg(unix)]
fn rewrite(
    launch: &mut Plan,
    sudo: &str,
    env_tool: &str,
    entry: &anchor::Entry,
    program: &str,
    set: &[(String, String)],
) {
    let fixes = locale_fixes(&|k| std::env::var(k).ok());
    for (k, v) in set.iter().chain(fixes.iter()) {
        launch.env_set.retain(|(n, _)| n != k);
        launch.env_set.push((k.clone(), v.clone()));
    }
    let mut names: Vec<String> = launch
        .env_set
        .iter()
        .map(|(k, _)| k.clone())
        .filter(|k| keep(k))
        .collect();
    names.extend(
        TERMINAL
            .iter()
            .filter(|t| std::env::var_os(t).is_some())
            .map(|t| t.to_string()),
    );
    names.sort();
    names.dedup();
    let mut args = vec!["-n".to_string(), "-u".into(), entry.user.clone()];
    if !names.is_empty() {
        args.push(format!("--preserve-env={}", names.join(",")));
    }
    args.push("--".into());
    args.push(env_tool.to_string());
    args.push(format!("PATH={}", entry.path));
    args.push(program.to_string());
    args.append(&mut launch.args);
    launch.program = sudo.to_string();
    launch.args = args;
}

/// One check run as the agents' user, through the route the harness will
/// take. The script is fixed; every path goes in as an argument.
#[cfg(unix)]
pub(super) struct Probe<'a> {
    pub sudo: &'a str,
    pub sh: &'a str,
    pub user: &'a str,
    pub path: &'a str,
    pub program: &'a str,
    pub hidden: &'a [String],
    pub writable: &'a [String],
    /// Step A4 (Tony's call C-3 (a)): paths in the person's home the
    /// account can read or search by name outside a chat's domain, through
    /// the home's traverse entry; named, never refused.
    pub exposed: &'a [String],
}

/// Step A4 (Tony's call C-3 (a); note CG section 5): the files and folders
/// in a home that people keep secrets or settings in, which the account can
/// open by name once the home's access list lets it pass (note CG run E3:
/// `~/.gitconfig` 0644 read). A list that is never whole: the probe names
/// those of them it can reach; `hidden` (refused) ones are left out.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const EXPOSED_IN_HOME: &[&str] = &[
    ".gitconfig",
    ".git-credentials",
    ".npmrc",
    ".netrc",
    ".pypirc",
    ".claude.json",
    ".bash_history",
    ".zsh_history",
    ".python_history",
    ".bashrc",
    ".profile",
    ".claude",
    ".codex",
    ".config",
    ".aws",
    ".docker",
    ".kube",
    ".gnupg",
    ".ssh",
    ".local",
];

/// [`EXPOSED_IN_HOME`] under `home`, less what `hidden` names already.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn exposed_candidates(home: &str, hidden: &[String]) -> Vec<String> {
    EXPOSED_IN_HOME
        .iter()
        .map(|n| format!("{home}/{n}"))
        .filter(|p| !hidden.contains(p))
        .collect()
}

/// Prints `<kind>\t<path>\0` per finding, then `done\t-\0`. `reach`: a path
/// the agent can read (a file) or enter or list (a folder); `nowrite`: a chat
/// folder it cannot write; `prog-missing`: the harness is not on its `PATH`;
/// `exposed` (step A4): a path after the second `--` it can read or search.
#[cfg(unix)]
const PROBE_SCRIPT: &str = r#"set -u
p=$1; prog=$2; shift 2
out() { printf '%s\t%s\0' "$1" "$2"; }
if PATH=$p command -v "$prog" >/dev/null 2>&1; then :; else out prog-missing "$prog"; fi
mode=hidden
for a in "$@"; do
  if [ "$a" = "--" ]; then
    if [ "$mode" = hidden ]; then mode=write; else mode=note; fi
    continue
  fi
  if [ "$mode" = hidden ]; then
    if [ -d "$a" ]; then
      if [ -x "$a" ] || [ -r "$a" ]; then out reach "$a"; fi
    elif [ -r "$a" ]; then out reach "$a"; fi
  elif [ "$mode" = write ]; then
    if [ -d "$a" ] && [ -w "$a" ] && [ -x "$a" ]; then :; else out nowrite "$a"; fi
  else
    if [ -d "$a" ]; then
      if [ -x "$a" ]; then out exposed "$a"; fi
    elif [ -r "$a" ]; then out exposed "$a"; fi
  fi
done
out done -
"#;

#[derive(Debug, Default, PartialEq)]
#[cfg(unix)]
pub(super) struct Found {
    reach: Vec<String>,
    nowrite: Vec<String>,
    prog_missing: bool,
    exposed: Vec<String>,
}

#[cfg(unix)]
impl Probe<'_> {
    fn argv(&self) -> Vec<String> {
        let mut a = vec![
            "-n".to_string(),
            "-u".into(),
            self.user.to_string(),
            "--".into(),
            self.sh.to_string(),
            "-c".into(),
            PROBE_SCRIPT.into(),
            "derm-probe".into(),
            self.path.to_string(),
            self.program.to_string(),
        ];
        a.extend(self.hidden.iter().cloned());
        a.push("--".into());
        a.extend(self.writable.iter().cloned());
        if !self.exposed.is_empty() {
            a.push("--".into());
            a.extend(self.exposed.iter().cloned());
        }
        a
    }

    pub(super) fn run(&self) -> Result<Found, String> {
        let out = Command::new(self.sudo)
            .args(self.argv())
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("{}: {e}", self.sudo))?;
        match parse(&out.stdout) {
            Some(f) if out.status.success() => Ok(f),
            _ => Err(format!(
                "sudo could not start a program as {} without a password ({}); the rule install.sh writes is missing, or another rule overrides it",
                self.user,
                String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .chars()
                    .take(200)
                    .collect::<String>()
            )),
        }
    }
}

/// The probe's output, or `None` when it did not finish.
#[cfg(unix)]
fn parse(out: &[u8]) -> Option<Found> {
    let mut f = Found::default();
    let mut done = false;
    for rec in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let text = String::from_utf8_lossy(rec);
        let (kind, path) = text.split_once('\t')?;
        match kind {
            "reach" => f.reach.push(path.to_string()),
            "nowrite" => f.nowrite.push(path.to_string()),
            "prog-missing" => f.prog_missing = true,
            "exposed" => f.exposed.push(path.to_string()),
            "done" => done = true,
            _ => return None,
        }
    }
    done.then_some(f)
}

#[cfg(unix)]
impl Found {
    /// Step A4 (C-3 (a)): what the home's traverse entry opens to the
    /// account by name outside a chat's domain (inside it Landlock refuses
    /// them, note CG run L1). A note, never a refusal.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn exposed_note(&self, user: &str) -> Option<String> {
        if self.exposed.is_empty() {
            return None;
        }
        Some(format!(
            "{user} can pass through your home (its access list) and so read these by name outside a chat (a chat's own domain refuses them): {}. chmod o-r <file> or o-x <folder> closes one; derm doctor <agent> names them too",
            self.exposed.join(", ")
        ))
    }

    pub(super) fn refusal(&self, user: &str, program: &str) -> Option<String> {
        if !self.reach.is_empty() {
            return Some(format!(
                "{user} can reach {}: it could read the daemon's token or your logins. Make your home 0750 or tighter (chmod o-rx ~), and check the folders above",
                self.reach.join(", ")
            ));
        }
        if !self.nowrite.is_empty() {
            return Some(format!(
                "{user} cannot write {}: give it the project by access list with derm project add <folder> (run it again after derm project remove if the list was changed or a chmod cut it); on a filesystem with no access lists, a folder shared with {user} (packaging/linux/agent-user/README.md)",
                self.nowrite.join(", ")
            ));
        }
        if self.prog_missing {
            return Some(format!(
                "{user} has no {program} on its PATH: install it as {user} and log in there (packaging/linux/agent-user/README.md)"
            ));
        }
        None
    }
}

/// Windows (lane Z): no agents' user exists there (lane V's is the box's);
/// the harness runs as you, as `wrap_with` answers on every system but
/// Linux.
#[cfg(not(unix))]
pub(crate) fn wrap_with(_launch: &mut Plan, _ctx: &Context) -> Result<Option<Value>, (u8, String)> {
    Ok(None)
}

#[cfg(not(unix))]
pub(crate) fn finish() {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn plan(env: &[(&str, &str)]) -> Plan {
        Plan {
            program: "/home/tony/.local/share/fnm/node-versions/v24/bin/pi".into(),
            args: vec!["--model".into(), "local".into()],
            env_set: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            env_remove: Vec::new(),
            kit: None,
            sandbox_name: None,
            srt_settings: None,
            folders: Vec::new(),
            state_dirs: Vec::new(),
            notes: Vec::new(),
            full_access: Vec::new(),
            asks_allow: false,
            companion: None,
            scratch_dir: None,
        }
    }

    fn entry() -> anchor::Entry {
        anchor::Entry {
            user: "derm-agent".into(),
            uid: 998,
            owner: "tony".into(),
            owner_uid: 1000,
            path: "/var/lib/derm-agent/.local/bin:/usr/bin:/bin".into(),
            how: "sudo".into(),
        }
    }

    #[test]
    fn the_launch_becomes_sudo_with_the_token_in_the_environment_only() {
        let token = "c".repeat(64);
        let mut p = plan(&[
            ("DERM_CHAT_TOKEN", &token),
            ("DERM_CHAT_TOKEN_FILE", "/run/user/1000/derm/chats/x.token"),
            ("DERM_DAEMON_SOCKET", "/run/user/1000/derm/daemon.sock"),
            ("DERM_OTLP_ENDPOINT", "http://127.0.0.1:4318"),
            ("HOME", "/home/tony"),
        ]);
        let set = vec![
            (
                "DERM_DAEMON_SOCKET".to_string(),
                "/run/derm-agent/1000/c-1/daemon.sock".to_string(),
            ),
            (
                "DERM_CHAT_TOKEN_FILE".to_string(),
                "/run/derm-agent/1000/c-1/chat.token".to_string(),
            ),
        ];
        rewrite(
            &mut p,
            "/usr/bin/sudo",
            "/usr/bin/env",
            &entry(),
            "pi",
            &set,
        );
        assert_eq!(p.program, "/usr/bin/sudo");
        assert_eq!(&p.args[..3], &["-n", "-u", "derm-agent"]);
        let kept = p.args[3].strip_prefix("--preserve-env=").unwrap();
        for name in [
            "DERM_CHAT_TOKEN",
            "DERM_CHAT_TOKEN_FILE",
            "DERM_DAEMON_SOCKET",
            "DERM_OTLP_ENDPOINT",
        ] {
            assert!(kept.split(',').any(|n| n == name), "{name} kept: {kept}");
        }
        assert!(
            !kept.split(',').any(|n| n == "HOME"),
            "the person's HOME is not passed"
        );
        let i = p.args.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &p.args[i + 1..],
            &[
                "/usr/bin/env",
                "PATH=/var/lib/derm-agent/.local/bin:/usr/bin:/bin",
                "pi",
                "--model",
                "local"
            ]
        );
        assert!(
            p.args.iter().all(|a| !a.contains(&token)),
            "no token in argv"
        );
        assert!(
            p.args.iter().all(|a| !a.contains("/run/derm-agent")),
            "no bridge path in argv"
        );
        let get = |k: &str| {
            p.env_set
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(
            get("DERM_DAEMON_SOCKET"),
            Some("/run/derm-agent/1000/c-1/daemon.sock")
        );
        assert_eq!(
            get("DERM_CHAT_TOKEN_FILE"),
            Some("/run/derm-agent/1000/c-1/chat.token")
        );
    }

    /// The seam between lanes S and V (integration w5, phase 2): the model
    /// tap points the harness at itself with launch variables (lane S's
    /// `derm_tap::launch`), and the agents' user gets only the variables
    /// `--preserve-env` names. Every variable the tap sets, for every agent
    /// it taps, must reach the agents' user, or the chat would run untapped
    /// while its `run.start` says tapped.
    #[test]
    fn the_taps_launch_variables_reach_the_agents_user() {
        let table: Value =
            serde_json::from_str(crate::connect::presets::table_json()).expect("preset table");
        let mut tapped = 0;
        for row in ["harnesses", "planned"]
            .iter()
            .filter_map(|l| table.get(*l).and_then(Value::as_array))
            .flatten()
        {
            let Some(tap) = row.get("tap").filter(|t| !t.is_null()) else {
                continue;
            };
            let Ok(l) = derm_tap::launch::launch(tap, "http://127.0.0.1:4000", &"a".repeat(32))
            else {
                continue;
            };
            tapped += 1;
            let mut p = plan(&[("DERM_CHAT_TOKEN", &"c".repeat(64))]);
            p.env_set.extend(l.env.iter().cloned());
            p.args.extend(l.args.iter().cloned());
            rewrite(&mut p, "/usr/bin/sudo", "/usr/bin/env", &entry(), "x", &[]);
            let kept = p.args[3].strip_prefix("--preserve-env=").unwrap();
            for (name, _) in &l.env {
                assert!(
                    kept.split(',').any(|n| n == name),
                    "{}: {name} not kept: {kept}",
                    row["id"]
                );
            }
            // Argv the tap adds (Codex's provider flags) follows the program.
            let i = p.args.iter().position(|a| a == "--").unwrap();
            for a in &l.args {
                assert!(p.args[i..].contains(a), "{}: {a}", row["id"]);
            }
        }
        assert!(tapped >= 3, "Claude Code, Codex and Gemini CLI are tapped");
    }

    #[test]
    fn variables_that_describe_the_person_or_change_loading_are_not_kept() {
        for ok in [
            "DERM_CHAT_TOKEN",
            "NODE_USE_ENV_PROXY",
            "ANTHROPIC_BASE_URL",
            "GEMINI_CLI_DERM_CHAT_TOKEN_FILE",
            // PB-2: the lower-case proxy names derm sets.
            "https_proxy",
            "http_proxy",
            "no_proxy",
        ] {
            assert!(keep(ok), "{ok}");
        }
        for no in [
            "HOME",
            "PATH",
            "USER",
            "XDG_RUNTIME_DIR",
            "SUDO_USER",
            "LD_PRELOAD",
            "JITI_FS_CACHE",
            "JITI_ALIAS",
            "lower",
            "all_proxy",
            "ftp_proxy",
            "1X",
            "A-B",
            "",
        ] {
            assert!(!keep(no), "{no}");
        }
    }

    #[test]
    fn i_6_only_plain_locale_names_reach_the_account() {
        for ok in [
            "C",
            "POSIX",
            "C.UTF-8",
            "en_US.UTF-8",
            "de_DE@euro",
            "sr_RS.UTF-8@latin",
        ] {
            assert!(plain_locale(ok), "{ok}");
        }
        for no in [
            "",
            "/tmp/evil",
            "%x",
            "../x",
            "en_US.UTF-8/",
            "a b",
            "en_US.\u{202e}",
            "x.y.z",
            "a@b@c",
        ] {
            assert!(!plain_locale(no), "{no:?}");
        }
        let env = |k: &str| match k {
            "LANG" => Some("en_US.UTF-8".to_string()),
            "LC_ALL" => Some("/tmp/evil".to_string()),
            _ => None,
        };
        assert_eq!(
            locale_fixes(&env),
            vec![("LC_ALL".to_string(), "C.UTF-8".to_string())]
        );
    }

    #[test]
    fn the_probes_output_and_what_it_refuses() {
        let out =
            b"reach\t/run/user/1000/derm\0nowrite\t/home/tony/proj\0prog-missing\tpi\0done\t-\0";
        let f = parse(out).unwrap();
        assert_eq!(f.reach, ["/run/user/1000/derm"]);
        assert_eq!(f.nowrite, ["/home/tony/proj"]);
        assert!(f.prog_missing);
        assert!(f
            .refusal("derm-agent", "pi")
            .unwrap()
            .contains("can reach /run/user/1000/derm"));
        let f = parse(b"nowrite\t/p\0done\t-\0").unwrap();
        assert!(f
            .refusal("derm-agent", "pi")
            .unwrap()
            .contains("cannot write /p"));
        let f = parse(b"prog-missing\tpi\0done\t-\0").unwrap();
        assert!(f
            .refusal("derm-agent", "pi")
            .unwrap()
            .contains("no pi on its PATH"));
        assert_eq!(
            parse(b"done\t-\0").unwrap().refusal("derm-agent", "pi"),
            None
        );
        assert_eq!(
            parse(b"reach\t/x\0"),
            None,
            "a probe that did not finish is not a pass"
        );
        assert_eq!(parse(b"oops\t/x\0done\t-\0"), None);
    }

    /// Review AI-6: a refused accounts file stops the start; a default with
    /// no accounts stops it; no file and no default runs as before.
    #[cfg(target_os = "linux")]
    #[test]
    fn ai_6_a_refused_accounts_file_or_a_lone_default_stops_the_start() {
        let max = accounts::Account {
            name: "derm-max".into(),
            uid: 1201,
            subscription: "x".into(),
            home: "/var/lib/derm/agents/max".into(),
        };
        let e = decide_account(
            &[],
            Some("/etc/derm/agents.json is a link"),
            None,
            Some("max"),
        )
        .unwrap_err();
        assert!(e.1.contains("not starting"), "{e:?}");
        assert!(decide_account(&[], Some("refused"), None, None).is_err());
        assert!(decide_account(&[], None, None, Some("max")).is_err());
        assert_eq!(decide_account(&[], None, None, None), Ok(None));
        assert_eq!(
            decide_account(std::slice::from_ref(&max), None, None, Some("max"))
                .unwrap()
                .unwrap()
                .name,
            "derm-max"
        );
    }

    #[test]
    fn a_chat_under_a_boundary_is_left_alone() {
        let mut p = plan(&[]);
        let before = format!("{p:?}");
        for b in ["srt", "sbx"] {
            let ctx = Context {
                boundary: b,
                chat: "c",
                cwd: "/tmp",
                folders: &[],
                home: "/home/tony",
                daemon_dir: None,
                daemon_socket: None,
                token: None,
                policy: "/home/tony/.derm/policy.json",
                own_prompt: false,
                account: None,
                harness_args_at: None,
                words: &[],
                sign_in_sink: None,
                renewal: None,
                ungated: false,
                mac_account: None,
                project: None,
                daemon_token: None,
            };
            assert_eq!(wrap_with(&mut p, &ctx), Ok(None));
        }
        assert_eq!(format!("{p:?}"), before);
    }

    #[test]
    fn sh_and_env_are_roots_here_and_env_is_not_set_id() {
        assert!(trusted_tool(SH, false).is_ok());
        assert!(trusted_tool(ENV, false).is_ok());
        assert!(trusted_tool("/nonexistent/sudo", true).is_err());
        assert!(trusted_tool(ENV, true).unwrap_err().contains("set-user-id"));
    }

    // ---- Step A4: projects in the person's home by ACL (A4 research; note CG) ----

    /// C-3 (a): the probe names what it can read after the second `--`,
    /// and only that; the old argument shape (no second `--`) is unchanged.
    /// Run with `sh` as this user, not as an account (no sudo here).
    #[test]
    fn a4_the_probe_names_readable_home_files_and_refuses_nothing_for_them() {
        let d = std::env::temp_dir().join(format!("derm-a4-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("proj")).unwrap();
        std::fs::write(d.join(".gitconfig"), "x").unwrap();
        let p = |v: &[&str]| -> Found {
            let out = Command::new("/bin/sh")
                .arg("-c")
                .arg(PROBE_SCRIPT)
                .arg("derm-probe")
                .arg("/usr/bin:/bin")
                .arg("sh")
                .args(v)
                .output()
                .unwrap();
            parse(&out.stdout).unwrap()
        };
        let proj = d.join("proj").display().to_string();
        let git = d.join(".gitconfig").display().to_string();
        let gone = d.join(".netrc").display().to_string();
        let f = p(&["--", &proj, "--", &git, &gone]);
        assert_eq!(f.exposed, vec![git.clone()]);
        assert!(f.nowrite.is_empty() && f.reach.is_empty());
        assert_eq!(f.refusal("derm-max", "sh"), None);
        assert!(f.exposed_note("derm-max").unwrap().contains(&git));
        // Review RA4-9 held this note to "no doctor" while C-3 (a)'s doctor
        // half was not built; A2 built it (`doctor::exposed_for`), and the
        // note now says so (`a2_the_start_note_and_derm_doctor_name_the_same_home_files`).
        assert!(f.exposed_note("derm-max").unwrap().contains("derm doctor"));
        let f = p(&["--", &proj]);
        assert!(f.exposed.is_empty());
        let names = exposed_candidates("/home/t", &["/home/t/.claude.json".to_string()]);
        assert!(names.contains(&"/home/t/.gitconfig".to_string()));
        assert!(!names.contains(&"/home/t/.claude.json".to_string()));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// C-3 (a), both halves (A2's integration): the account route's start
    /// note (the probe, run as the account) and `derm doctor` (read from the
    /// person's side, `doctor::exposed_for`) name the same paths of a home
    /// whose access list lets the account pass: a file others may read, a
    /// folder others may search, a link to a readable file; not a closed
    /// file, a folder closed to search, a file whose own list names the
    /// account with no read, a link into a folder closed to it, or a link
    /// to nothing. Runs the probe as another uid, so it needs root; says it
    /// was not run otherwise.
    #[cfg(target_os = "linux")]
    #[test]
    fn a2_the_start_note_and_derm_doctor_name_the_same_home_files() {
        use crate::project::acl::{self, Entry, ACCESS, GROUP_OBJ, MASK, OTHER, USER, USER_OBJ};
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::os::unix::process::CommandExt;
        if euid() != 0 {
            eprintln!("not run: the probe must run as another uid, which needs root");
            return;
        }
        const ACCT: u32 = 54_397;
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        let d = std::env::temp_dir().join(format!("derm-a2-agree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let home = d.join("home");
        for f in [&home, &d.join("outside"), &d.join("closed")] {
            std::fs::create_dir_all(f).unwrap();
        }
        mode(&d, 0o755);
        {
            use std::os::unix::fs::MetadataExt;
            let open = d
                .ancestors()
                .skip(1)
                .all(|a| std::fs::metadata(a).is_ok_and(|m| m.mode() & 0o001 != 0));
            if !open {
                eprintln!(
                    "not run: a folder above {} is closed to other users (TMPDIR 0700?)",
                    d.display()
                );
                let _ = std::fs::remove_dir_all(&d);
                return;
            }
        }
        mode(&d.join("outside"), 0o755);
        mode(&d.join("closed"), 0o700);
        for (name, m) in [
            (".gitconfig", 0o644),
            (".netrc", 0o600),
            (".npmrc", 0o640),
            (".claude.json", 0o644),
        ] {
            std::fs::write(home.join(name), "x").unwrap();
            mode(&home.join(name), m);
        }
        for (name, m) in [(".config", 0o755), (".ssh", 0o700), (".aws", 0o754)] {
            std::fs::create_dir(home.join(name)).unwrap();
            mode(&home.join(name), m);
        }
        for t in ["outside/bashrc", "closed/profile"] {
            std::fs::write(d.join(t), "x").unwrap();
            mode(&d.join(t), 0o644);
        }
        symlink(d.join("outside/bashrc"), home.join(".bashrc")).unwrap();
        symlink(d.join("closed/profile"), home.join(".profile")).unwrap();
        symlink(d.join("gone"), home.join(".zsh_history")).unwrap();
        let e = |tag, perm, id| Entry { tag, perm, id };
        let set = |p: &Path, list: &[Entry]| {
            acl::open_from_root(p, |_| Ok(()))
                .unwrap()
                .set(ACCESS, Some(list))
        };
        // The home as `derm project add` leaves it: 0700 and the account's
        // `--x` in its list.
        mode(&home, 0o700);
        let traverse = [
            e(USER_OBJ, 7, u32::MAX),
            e(USER, 1, ACCT),
            e(GROUP_OBJ, 0, u32::MAX),
            e(MASK, 1, u32::MAX),
            e(OTHER, 0, u32::MAX),
        ];
        let lists = match set(&home, &traverse) {
            Err(acl::Error::NoLists(why)) => {
                eprintln!("no access lists here ({why}); the home is 0711 instead");
                mode(&home, 0o711);
                false
            }
            r => {
                r.unwrap();
                true
            }
        };
        if lists {
            let named_no_read = [
                e(USER_OBJ, 6, u32::MAX),
                e(USER, 0, ACCT),
                e(GROUP_OBJ, 4, u32::MAX),
                e(MASK, 4, u32::MAX),
                e(OTHER, 4, u32::MAX),
            ];
            set(&home.join(".claude.json"), &named_no_read).unwrap();
        }
        let shown = home.display().to_string();
        let mut hidden = vec![format!("{shown}/.derm")];
        for h in super::super::harness::HARNESSES {
            if let Some(c) = h.credential {
                hidden.push(format!("{shown}/{c}"));
            }
        }
        let candidates = exposed_candidates(&shown, &hidden);
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(PROBE_SCRIPT)
            .arg("derm-probe")
            .arg("/usr/bin:/bin")
            .arg("sh")
            .arg("--")
            .arg("--")
            .args(&candidates)
            .current_dir("/")
            .uid(ACCT)
            .gid(ACCT)
            .output()
            .unwrap();
        let f = parse(&out.stdout).expect("the probe finished");
        let doctor = crate::doctor::exposed_for(&home, ACCT, &[ACCT]).expect("the account passes");
        let s = |n: &str| format!("{shown}/{n}");
        let mut want = vec![s(".gitconfig")];
        if !lists {
            want.push(s(".claude.json"));
        }
        want.extend([s(".bashrc"), s(".config")]);
        assert_eq!(f.exposed, want, "the probe, as uid {ACCT}");
        assert_eq!(doctor, f.exposed, "derm doctor, from the person's side");
        let note = f.exposed_note("derm-max").unwrap();
        for p in &doctor {
            assert!(note.contains(p.as_str()), "{note}");
        }
        assert!(note.contains("derm doctor"), "{note}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Plan step A4 (`plans/toolkit_agent_accounts_plan.md` section 2's
    /// "Root and project folders" row): projects stay in the person's home and
    /// the account reaches them through access lists (note CG section 3: an
    /// account with a named entry on a 0750 home and the project writes there,
    /// run). A chat folder the account cannot write is then a missing grant,
    /// and the refusal names the command that makes it, never a folder outside
    /// the home shared with the account (the setgid `/srv/agents` route the
    /// README gives today). The account route and wave 5's single user share
    /// this refusal on 86c2f01; a lane that splits them moves this test to the
    /// account's, changed, not weakened.
    #[test]
    fn a4_a_folder_the_account_cannot_write_names_the_grant_not_a_folder_outside_the_home() {
        let f = Found {
            nowrite: vec!["/home/tony/proj".into()],
            ..Default::default()
        };
        let why = f.refusal("derm-max", "claude").unwrap();
        assert!(!why.contains("outside your home"), "{why}");
        assert!(why.contains("derm project add"), "{why}");
        assert!(why.contains("access list") || why.contains("ACL"), "{why}");
    }
}
