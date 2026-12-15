//! Sign-ins on macOS (lane B3, part 2; contract C10, the login store B′,
//! Tony's call C-3; C5's root step; `acctB0.md` R5).
//!
//! The pure half of `derm agents login|status|logout` on macOS: where each
//! harness's store is, the root step's line and the environment the sign-in
//! gets. Compiled on every system, so the text is tested on Linux too. The
//! commands that run these are `cli.rs`.
//!
//! What B0's R5 showed (V by run, Claude Code 2.1.322, macOS 26.5.1): in a
//! `SessionCreate(0,0)` session, as the account, with
//! `CLAUDE_SECURESTORAGE_CONFIG_DIR` naming the store folder and the
//! account's default keychain locked (B′), `claude auth login` prints the
//! authorize URL, takes the pasted code and saves
//! `<store>/.credentials.json` at 0600, nothing in the keychain. So every
//! sign-in starts through C5's root step (the helper makes the session,
//! drops to the account, proves the locked keychain is the default with
//! lane B1's `keychain_verdict`, then execs the harness), never through a
//! plain `sudo -u`: outside a new session the locked keychain asks on the
//! person's screen (B0 step 5), and a plain `sudo -u` start ran a
//! `launchctl submit` job as the person (B0 step 15c).
//!
//! Nothing secret on argv (B0 step 6: the account's other processes read
//! it): the sign-in's proxy credential (the tunnel's URL) rides in the
//! environment, which reaches the helper off argv by lane B1's `--plan`
//! file (`run/user/macos/launch.rs` on `lane/acct-B1`), written by the
//! person's derm through [`super::cli::Host::write_plan`].

use crate::agents::harness::SignIn;
use crate::agents::macos::install::{agent_home, Os};
use crate::agents::registry::{self, Account};
use crate::run::user::macos::KeychainProbe;

/// sudo by its absolute path (contract C5's line).
pub(crate) const SUDO: &str = "/usr/bin/sudo";

/// The root helper the person's `sudoers.d` rule names (contract C5):
/// lane B2's `install::apply::HELPER` itself (integration, B3-R5).
pub(crate) const HELPER: &str = crate::agents::macos::install::apply::HELPER;

/// Where every root-owned program an account runs lives (contract C6).
pub(crate) const ROOT_LIB: &str = "/usr/local/lib/derm/";

/// The sign-in's `PATH`: root-owned folders only, no home folder (box
/// research BR-4): lane B1's `launch::CHAT_PATH` itself (integration,
/// B3-R5).
pub(crate) const LOGIN_PATH: &str = crate::run::user::macos::launch::CHAT_PATH;

/// Codex's home variable: its sign-in goes to `$CODEX_HOME/auth.json`
/// (`agents/harness.rs`, Codex 0.167.2, V by read).
pub(crate) const CODEX_HOME_VAR: &str = "CODEX_HOME";

/// The helper's mode for a sign-in or a sign-out (a request for lane B1's
/// helper, part 3, and integration's dispatch: R-4).
pub(crate) const LOGIN_MODE: &str = "--login";

/// The helper's mode for `status`'s presence read (stat(2) as the account,
/// exit 0 there, 3 not; the same request).
pub(crate) const PRESENT_MODE: &str = "--present";

/// Codex's flags that keep its MCP OAuth tokens in a file, out of the
/// keychain (contract C10: "Codex's MCP OAuth (keychain first) is S9's,
/// pinned to `file` in account chats if M1 shows the dialog"). Codex
/// 0.167.2 (V by read at `rust-v0.167.2`): `config_toml.rs:313`
/// `mcp_oauth_credentials_store: Option<OAuthCredentialsStoreMode>`, whose
/// default `Auto` prefers the keyring (`config/src/types.rs:153-165`) and
/// whose `File` writes `CODEX_HOME/.credentials.json`; `-c key=value` parses
/// the value as TOML (`utils/cli/src/config_override.rs:69-79`). Not wired:
/// the account chat's Codex argv is integration's (`run/mod.rs`, R-4), and
/// whether the dialog shows is M1 step 10's to say.
// B3-R7: wired only if M1 shows the dialog (integration p3a narrowed
// `agents/mod.rs`'s `allow` to here).
#[allow(dead_code)]
pub(crate) const CODEX_MCP_FILE_STORE: [&str; 2] = ["-c", "mcp_oauth_credentials_store=\"file\""];

/// A path written plainly: absolute, no empty, `.` or `..` part, no trailing
/// `/`, no NUL or line break (rules cases 111 and 170: real paths only).
pub(crate) fn plain_abs(p: &str) -> bool {
    p.len() > 1
        && p.starts_with('/')
        && !p.ends_with('/')
        && !p.contains(['\0', '\n', '\r'])
        && p[1..]
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// The account's home on macOS, checked (contract C3): the registry's
/// `home` must be `agent_home(Os::MacOs, slug)` (lane B2's rule) and the
/// name `derm-<slug>`. Anything else refuses, naming it.
pub(crate) fn account_home(a: &Account) -> Result<String, String> {
    if !registry::slug_ok(&a.slug) {
        return Err(format!(
            "the registry names an account slug {}, not a plain slug",
            registry::shown(&a.slug)
        ));
    }
    if a.name != format!("derm-{}", a.slug) {
        return Err(format!(
            "the registry names the account {} for the slug {}; derm expects derm-{}",
            registry::shown(&a.name),
            a.slug,
            a.slug
        ));
    }
    if a.uid == 0 {
        return Err(format!("the registry gives {} uid 0", a.name));
    }
    let want = agent_home(Os::MacOs, &a.slug);
    if a.home != want || !plain_abs(&a.home) {
        return Err(format!(
            "the registry gives {} the home {}, not {want} (contract C3)",
            a.name,
            registry::shown(&a.home)
        ));
    }
    Ok(want)
}

/// `<home>/signin/<harness>` for one of the store harnesses (C10).
pub(crate) fn store_dir(home: &str, harness: &str) -> Result<String, String> {
    if !derm_core::project::layout::SIGNIN_HARNESSES.contains(&harness) {
        return Err(format!(
            "no sign-in store for {}; known: {}",
            registry::shown(harness),
            derm_core::project::layout::SIGNIN_HARNESSES.join(", ")
        ));
    }
    if !plain_abs(home) {
        return Err(format!(
            "the home {} is not a plain absolute path",
            registry::shown(home)
        ));
    }
    Ok(crate::agents::signin::store_dir(home, harness))
}

/// The store file `status` asks about, from the account's home:
/// `signin/<harness>/<file>` (`agents::signin::STORES`).
pub(crate) fn store_file(harness: &str) -> Option<String> {
    crate::agents::signin::store(harness).map(|s| {
        format!(
            "{}/{harness}/{}",
            derm_core::project::layout::SIGNIN,
            s.file
        )
    })
}

/// What the sign-in's harness reads its store from (C10): Claude Code its
/// store folder by `CLAUDE_SECURESTORAGE_CONFIG_DIR` (B0 R5, V by run),
/// Codex its home by `CODEX_HOME` (V by read, `agents/harness.rs`). Paths,
/// not secrets.
pub(crate) fn store_env(harness: &str, store: &str) -> Vec<(String, String)> {
    match harness {
        "claude-code" => vec![(crate::agents::signin::CLAUDE_STORE_VAR.into(), store.into())],
        "codex" => vec![(CODEX_HOME_VAR.into(), store.into())],
        _ => Vec::new(),
    }
}

/// A value from the person's terminal (`TERM`, `LANG`) the sign-in may
/// keep: short, printable ASCII, no space.
fn plain_value(v: &str) -> bool {
    !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_graphic())
}

/// What the sign-in's environment is built from.
pub(crate) struct LoginEnvSpec<'a> {
    pub account: &'a Account,
    pub harness: &'a str,
    /// `<home>/signin/<harness>`, from [`store_dir`].
    pub store: &'a str,
    /// The tunnel's URL with this sign-in's proxy credential, or `None`
    /// (a status read: no network, the account's pf admits loopback only).
    pub proxy: Option<&'a str>,
    /// The person's `TERM` and `LANG`, kept only when plain.
    pub term: Option<&'a str>,
    pub lang: Option<&'a str>,
}

/// The sign-in's whole environment (the helper reads none of its own,
/// contract C5): built from constants and `spec` alone. The proxy
/// credential is a secret: it goes only here, in both spellings, never on
/// argv (case 85). `NO_PROXY` is empty so nothing passes beside the tunnel.
/// Claude Code's updater is off (box research BR-4). Refuses a proxy URL or
/// a store with a NUL or a line break.
pub(crate) fn login_env(spec: &LoginEnvSpec<'_>) -> Result<Vec<(String, String)>, String> {
    let home = account_home(spec.account)?;
    let want = store_dir(&home, spec.harness)?;
    if spec.store != want {
        return Err(format!(
            "the store {} is not {}'s {want}",
            registry::shown(spec.store),
            spec.account.name
        ));
    }
    let mut env: Vec<(String, String)> = vec![
        ("HOME".into(), home.clone()),
        ("USER".into(), spec.account.name.clone()),
        ("LOGNAME".into(), spec.account.name.clone()),
        ("PATH".into(), LOGIN_PATH.into()),
        ("SHELL".into(), "/bin/sh".into()),
    ];
    if let Some(t) = spec.term.filter(|t| plain_value(t)) {
        env.push(("TERM".into(), t.into()));
    }
    if let Some(l) = spec.lang.filter(|l| plain_value(l)) {
        env.push(("LANG".into(), l.into()));
    }
    env.extend(store_env(spec.harness, spec.store));
    if spec.harness == "claude-code" {
        for (k, v) in crate::agents::CLAUDE_NO_UPDATES {
            env.push(((*k).into(), (*v).into()));
        }
    }
    env.push(("NO_PROXY".into(), String::new()));
    env.push(("no_proxy".into(), String::new()));
    if let Some(url) = spec.proxy {
        if url.is_empty() || url.contains(['\0', '\n', '\r']) {
            return Err("the tunnel's URL is empty or holds a NUL or a line break".into());
        }
        env.push(("HTTPS_PROXY".into(), url.into()));
        env.push(("https_proxy".into(), url.into()));
    }
    Ok(env)
}

/// What the root step's line for a sign-in is built from.
pub(crate) struct LoginSpec<'a> {
    pub account: &'a Account,
    pub harness: &'a SignIn,
    /// The harness program, by its root-owned path under [`ROOT_LIB`]
    /// (contract C6).
    pub program: &'a str,
    /// The harness's own words after the program (`auth login`, `logout`).
    pub words: &'a [&'a str],
    /// The person's 0600 file with [`login_env`]'s values (lane B1's
    /// `--plan`).
    pub plan: &'a str,
}

/// The line `derm agents login` (and `logout`) runs: `/usr/bin/sudo -n --
/// <helper> --login --account derm-<slug> --home <home> --store <store>
/// --plan <file> -- <harness> [<Claude Code's flag block>
/// --setting-sources=] <words>`. Every program by its root-owned path (C6),
/// every path plain; no sudo option but `-n`, no `NAME=value` word, no
/// secret (C5). Claude Code gets its flag block, as on Linux (review R8: it
/// outranks the account home's `~/.claude/settings.json`), with the store
/// folder, the updater keys, the loader names empty and `PATH`; no
/// credential. Then `--setting-sources=` (SI-1 F2), so no user, project or
/// local settings are read at all.
pub(crate) fn login_argv(spec: &LoginSpec<'_>) -> Result<Vec<String>, String> {
    let home = account_home(spec.account)?;
    let store = store_dir(&home, spec.harness.id)?;
    if !spec.program.starts_with(ROOT_LIB) || !plain_abs(spec.program) {
        return Err(format!(
            "the harness {} is not a root-owned install under {ROOT_LIB} (contract C6)",
            registry::shown(spec.program)
        ));
    }
    if !plain_abs(spec.plan) {
        return Err(format!(
            "the plan file {} is not a plain absolute path",
            registry::shown(spec.plan)
        ));
    }
    for w in spec.words {
        if w.is_empty() || w.contains(['\0', '\n', '\r']) {
            return Err(format!("the sign-in word {w:?} is empty or not one line"));
        }
    }
    let mut argv: Vec<String> = [
        SUDO,
        "-n",
        "--",
        HELPER,
        LOGIN_MODE,
        "--account",
        &spec.account.name,
        "--home",
        &home,
        "--store",
        &store,
        "--plan",
        spec.plan,
        "--",
        spec.program,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if spec.harness.id == "claude-code" {
        let mut env = serde_json::Map::new();
        for (k, v) in store_env(spec.harness.id, &store) {
            env.insert(k, serde_json::Value::from(v));
        }
        for (k, v) in crate::agents::CLAUDE_NO_UPDATES {
            env.insert((*k).to_string(), serde_json::Value::from(*v));
        }
        for k in crate::run::claude_gate::ACCOUNT_LOADER {
            env.insert((*k).to_string(), serde_json::Value::from(""));
        }
        env.insert("PATH".into(), serde_json::Value::from(LOGIN_PATH));
        argv.push("--settings".into());
        argv.push(serde_json::json!({ "env": env }).to_string());
        // SI-1 F2, as on Linux (`as_account`): no user, project or local
        // settings, so only this block and managed policy apply
        // (docs/si1_signin_research.md sections 1.1 and 5). The helper
        // builds this same line again to check it (`b3_login_line`).
        argv.push(crate::agents::SETTING_SOURCES_NONE.into());
    }
    argv.extend(spec.words.iter().map(|w| w.to_string()));
    Ok(argv)
}

/// The line `status` runs to ask, as the account, whether `rel` (from
/// [`store_file`]) is there: `/usr/bin/sudo -n -- <helper> --present
/// --account derm-<slug> --home <home> -- <rel>`; exit 0 there, 3 not,
/// anything else unknown. stat(2) only, never an open (case 282).
pub(crate) fn present_argv(a: &Account, rel: &str) -> Result<Vec<String>, String> {
    let home = account_home(a)?;
    let known = derm_core::project::layout::SIGNIN_HARNESSES
        .iter()
        .filter_map(|h| store_file(h))
        .any(|f| f == rel);
    if !known {
        return Err(format!(
            "{} is not a sign-in store file derm asks about",
            registry::shown(rel)
        ));
    }
    Ok([
        SUDO,
        "-n",
        "--",
        HELPER,
        PRESENT_MODE,
        "--account",
        &a.name,
        "--home",
        &home,
        "--",
        rel,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect())
}

/// The helper's check before it execs a sign-in, inside its new session
/// (contracts C2 (1) and C10): lane B1's `keychain_verdict`, its words
/// naming the sign-in. `Ok` only when the account's default keychain is the
/// installer's locked one in a new session.
// B3-R3: the root helper's `--login` mode calls it (being designed; not
// wired). Integration p3a narrowed `agents/mod.rs`'s `allow` to here.
#[allow(dead_code)]
pub(crate) fn login_keychain_check(p: &KeychainProbe<'_>) -> Result<(), String> {
    crate::run::user::macos::keychain_verdict(p)
        .map_err(|why| why.replacen("derm run:", "derm agents login:", 1))
}
