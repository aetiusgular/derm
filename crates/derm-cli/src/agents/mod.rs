//! `derm agents` (lane L4 of the accounts build,
//! `plans/parallel_build_accounts.md`; note CB sections 4 and 5): the agent
//! accounts a person's chats run as, one per subscription.
//!
//! ```text
//! derm agents add <slug> --subscription <label> [--print]
//! derm agents list
//! derm agents login <harness> [--account <slug>]
//! derm agents status [--account <slug>]
//! derm agents logout <harness> [--account <slug>]
//! derm agents installer <folder>
//! sudo derm agents policy <slug> --write
//! derm agents macos-ready
//! ```
//!
//! - `add` prints the installer line and runs it under `sudo` only after a
//!   yes on the terminal. The installer is lane L2's package, built into this
//!   derm (`installer <folder>` writes it out); derm checks every file's hash
//!   again as root, in a root-owned copy, before it runs (case 37).
//! - `login` runs the harness's own sign-in as the account (`harness.rs`):
//!   the unmodified binary through the vendor's own flow, which Anthropic's
//!   terms allow (note CB 4.1, readings 1 and 3). derm reads, copies and
//!   stores nothing the sign-in writes, and its tunnel passes the sign-in's
//!   TLS through unread (`tunnel.rs`).
//! - `status` says which harnesses each account is signed in to by whether
//!   the harness's own file exists, asked as the account with `test -f`
//!   (stat(2)), never its content. Since step S6 it also names each
//!   sign-in's mode, its last renewal from derm's own `signin.connect`
//!   records, and what the harness's own status command says when run as
//!   the account (signed in or not, and how; never its other fields).
//! - `logout` (step S7) runs the harness's own logout as the account,
//!   through a tunnel to its sign-in hosts so its revoke can reach the
//!   vendor, and says whether the logout reached it, never that the sign-in
//!   was revoked: derm sees no vendor's answer (`harness::SignIn::revoke`).
//!
//! Linux here; on macOS `run` hands the five verbs to lane B3's
//! `macos::cli` on [`mac_host::MacHost`] (integration B3-R1, R2); Windows
//! accounts wait for session W. Nothing here writes the registry (section 2).

pub mod harness;
/// The real host of `derm agents` on macOS (integration B3-R2); built on
/// every unix so its tests run on Linux too, called on macOS only.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod mac_host;
/// macOS accounts (the B base; lanes B2 and B3), wired by integration
/// (B3-R1, B2's request 2).
pub(crate) mod macos;
pub mod registry;
// Step P: the sign-in store and its links (lane PB). `link_project_home`
// is lane PA's helper's to call; until that is wired it has no caller here.
#[allow(dead_code)]
pub mod signin;
pub mod tunnel;

#[cfg(test)]
mod tests;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::connect::write::{Confirm, Tty};
use registry::Account;

pub const USAGE: &str =
    "usage: derm agents <add|list|login|status|logout|installer|policy|macos-ready> ...
  derm agents add <slug> --subscription <label> [--print]
  derm agents list
  derm agents login <claude-code|codex> [--account <slug>]
  derm agents status [--account <slug>]
  derm agents logout <claude-code|codex> [--account <slug>]
  derm agents installer <folder>
  sudo derm agents policy <slug> --write   (Linux)
  derm agents macos-ready   (macOS agent accounts: the stages this derm lifts, G2b)";

/// The installer this derm runs: lane L2's package
/// (`packaging/linux/agent-user/`, plans/parallel_build_accounts.md section
/// 3), every file `install.sh --account` reaches. `install.sh` passes control
/// to `install-account.sh` beside it, which runs `accounts.py` and installs
/// `derm-agents-nft.service` from its own folder (`install-account.sh:36,
/// 77-186`), so the package goes whole, never `install.sh` alone.
pub const PACKAGE: &[(&str, &str)] = &[
    (
        "install.sh",
        include_str!("../../../../packaging/linux/agent-user/install.sh"),
    ),
    (
        "install-account.sh",
        include_str!("../../../../packaging/linux/agent-user/install-account.sh"),
    ),
    (
        "uninstall.sh",
        include_str!("../../../../packaging/linux/agent-user/uninstall.sh"),
    ),
    (
        "uninstall-account.sh",
        include_str!("../../../../packaging/linux/agent-user/uninstall-account.sh"),
    ),
    (
        "accounts.py",
        include_str!("../../../../packaging/linux/agent-user/accounts.py"),
    ),
    (
        "derm-agents-nft.service",
        include_str!("../../../../packaging/linux/agent-user/derm-agents-nft.service"),
    ),
];

/// The script `add` runs as root: copy the package into a fresh root-owned
/// folder under `$2`, check every file's sha256 there against the list derm
/// read (`$3`), run `install.sh` with the interpreter its first line names
/// (`$4`), remove the copy, on a signal too (review 1 P4C-3; the traps
/// are set before the folder is made, review 3 I2). Fixed text;
/// every value is an argument (`$1` the person's copy, the rest the
/// installer's own arguments). A list line is `<hash>  <name>  <size>`
/// ([`root_list`]): a name one plain word (no `/`, no leading `.`), a hash
/// 64 of `0-9a-f`, a size decimal digits. Root reads only a regular file
/// there, never through a link, and at most its size plus one byte (P4C-1:
/// GNU `cp` without `-R` follows a link and reads a device or FIFO).
const ROOT_STEP: &str = r#"set -u
src=$1; parent=$2; list=$3; i=$4; shift 4
d=''
out() { [ -z "$d" ] || rm -rf -- "$d"; exit "$1"; }
trap 'out 130' INT
trap 'out 143' TERM
trap 'out 129' HUP
d=$(mktemp -d "$parent/derm-agents-install.XXXXXX") || out 96
changed() { echo "derm agents: the installer changed after derm read it; nothing ran" >&2; out 97; }
printf '%s' "$list" > "$d/LIST" || out 96
: > "$d/SHA256SUMS" || out 96
while read -r h n s; do
  case "$n" in ''|*/*|.*|LIST|SHA256SUMS) out 96 ;; esac
  case "$h" in *[!0-9a-f]*) out 96 ;; esac
  [ "${#h}" -eq 64 ] || out 96
  case "$s" in ''|*[!0-9]*|0?*) out 96 ;; esac
  [ -f "$src/$n" ] && [ ! -L "$src/$n" ] || changed
  head -c "$((s + 1))" < "$src/$n" > "$d/$n" || out 96
  printf '%s  %s\n' "$h" "$n" >> "$d/SHA256SUMS" || out 96
done < "$d/LIST"
rm -f -- "$d/LIST" || out 96
if ! (cd "$d" && sha256sum -c --strict --quiet SHA256SUMS); then
  changed
fi
chmod 0700 "$d"/*.sh || out 96
"$i" "$d/install.sh" "$@"
out $?"#;

/// `run/landlock/mod.rs` `SPEC_VAR`, named here for every system.
pub(crate) const LANDLOCK_SPEC_VAR: &str = "DERM_LANDLOCK_SPEC";

/// The presence check `status` runs as the account: stat(2) through `test`,
/// never an open. 0 present, 3 absent; anything else (sudo's own 1 among
/// them) is unknown.
const PRESENT: &str = r#"if [ -f "$HOME/$1" ]; then exit 0; fi; exit 3"#;

/// Whether the account's sign-in store folder for a harness is there, a
/// folder and not a link, asked as the account. 0 there, 3 not.
const STORE_THERE: &str = r#"if [ -d "$HOME/$1" ] && [ ! -L "$HOME/$1" ]; then exit 0; fi; exit 3"#;

/// Where `status` looks for a harness's sign-in, from the account's home:
/// the account's store (`signin/<harness>/<file>`, step P3) for a harness
/// that keeps it there, else the harness's own file in the account's home.
pub(crate) fn signin_file(h: &harness::SignIn) -> String {
    match signin::store(h.id).filter(|_| signin::uses_store(h.id)) {
        Some(st) => format!(
            "{}/{}/{}",
            derm_core::project::layout::SIGNIN,
            h.id,
            st.file
        ),
        None => h.file.to_string(),
    }
}

/// What a sign-in gets so it writes into the account's store (step P3):
/// Codex its home (`CODEX_HOME`, which must be an existing folder, note CD
/// 2.2), Claude Code its store folder when the switch is on. Paths, not
/// secrets, so they go on `env`'s argv as `PATH` does (case 85).
fn login_env(a: &Account, harness: &str) -> Vec<(String, String)> {
    let dir = signin::store_dir(&a.home, harness);
    match harness {
        "codex" => vec![("CODEX_HOME".into(), dir)],
        "claude-code" if signin::uses_store(harness) => {
            vec![(signin::CLAUDE_STORE_VAR.into(), dir)]
        }
        _ => Vec::new(),
    }
}

/// Where this command reads, what it runs, and what it may ask.
pub(crate) struct Ctx<'a> {
    pub registry: PathBuf,
    /// The folder the registry's trust starts at: `/` outside tests (every
    /// folder from there to the file root's and writable by no one else).
    pub registry_root: PathBuf,
    pub settings: PathBuf,
    /// The owner `/etc/derm/agents.json` must have: root.
    pub registry_owner: u32,
    pub sudo: PathBuf,
    pub sh: PathBuf,
    /// derm itself from a place only root can change (`run/user/chat.rs`
    /// `helper_binary`): a sign-in runs through `derm landlock` in a domain of
    /// its own (review AI-3). `Err` names the install line.
    pub helper: Result<PathBuf, String>,
    /// Tests only: a folder put before the account's own PATH for the
    /// sign-in (their harness stand-ins). `None` outside tests.
    pub login_path_first: Option<String>,
    /// The harness a sign-in runs, by its absolute path: a root-owned
    /// install on [`ACCOUNT_PATH`] outside every home (box research BR-4;
    /// `run/user/chat.rs` `root_install`). `Err` names the install line.
    pub harness_path: &'a dyn Fn(&str) -> Result<String, String>,
    /// The `PATH` derm hands `sudo` (sudo then sets its own).
    pub path_env: String,
    /// Whether `sudo` and `sh` must be root-owned programs only root can
    /// change (always, outside tests).
    pub check_tools: bool,
    /// The installer package, by file name.
    pub package: &'a [(&'a str, &'a str)],
    /// The root-owned folder root's copy of the package goes in.
    pub root_tmp: PathBuf,
    pub linux: bool,
    pub terminal: bool,
    pub in_chat: Option<String>,
    pub confirm: &'a mut dyn Confirm,
    /// The person's environment, for the proxy their own network needs
    /// (`tunnel::upstream_from`).
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// Step S6: the daemon's activity log, where the chats' `signin.connect`
    /// records are (`None`: no last renewal is read).
    pub activity: Option<PathBuf>,
    /// S box test Look out for 17: posts one record to the daemon (daemon
    /// scope, source `run`), or says why it could not.
    pub record: Record,
    /// Off Linux: macOS's host for lane B3's commands (integration B3-R1,
    /// R2); `None` refuses as before.
    pub mac_host: Option<&'a mut dyn macos::cli::Host>,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

/// What posts a record to the daemon (`Ctx::record`).
pub type Record = std::sync::Arc<dyn Fn(&derm_core::event::Event) -> Result<(), String>>;

pub fn main(args: &[String]) -> u8 {
    let verb = args.first().map(String::as_str);
    // G2b PA-13: a build that opens a macOS account for some harness (a
    // test build, or a default build with a lifted stage) answers the
    // installer's ask.
    if verb == Some(macos::off::ASK) && args.len() == 1 && macos::off::THIS.any() {
        println!("{}", macos::off::ASK);
        return 0;
    }
    #[cfg(target_os = "macos")]
    if let Some(why) = macos::off::agents_refusal(&macos::off::THIS, args) {
        eprintln!("derm agents: {why}");
        return 1;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let mut tty = Tty;
    let env = |k: &str| std::env::var(k).ok();
    let settings = Path::new(&home).join(".derm").join("settings.json");
    #[cfg(target_os = "macos")]
    let mut mac = mac_host::Installing::real(&settings, Path::new(&home));
    let mut ctx = Ctx {
        registry: PathBuf::from(registry::PATH),
        registry_root: PathBuf::from("/"),
        settings,
        registry_owner: 0,
        sudo: PathBuf::from("/usr/bin/sudo"),
        sh: PathBuf::from("/bin/sh"),
        helper: helper(),
        login_path_first: None,
        harness_path: &harness_install,
        path_env: "/usr/bin:/bin".into(),
        check_tools: true,
        package: PACKAGE,
        root_tmp: PathBuf::from("/var/lib"),
        linux: cfg!(target_os = "linux"),
        terminal: terminal(),
        in_chat: inside_a_chat(),
        confirm: &mut tty,
        env: &env,
        activity: derm_daemon::daemon::default_data_dir().map(|d| d.join("activity")),
        record: std::sync::Arc::new(post_to_daemon),
        #[cfg(target_os = "macos")]
        mac_host: Some(&mut mac),
        #[cfg(not(target_os = "macos"))]
        mac_host: None,
        out: &mut out,
        err: &mut err,
    };
    run(&mut ctx, args)
}

/// Step A4: `derm init`'s route to `derm agents add <slug> --subscription
/// <label>`, after init's own one question was answered yes: the same plan
/// and checks, the same hash-checked root step, with init's yes standing for
/// add's own question (so the person is asked once; sudo asks for the
/// password itself).
pub(crate) fn add_asked(slug: &str, label: &str) -> u8 {
    #[cfg(target_os = "macos")]
    if !macos::off::THIS.any() {
        eprintln!("derm agents: {}", macos::off::NOT_READY);
        return 1;
    }
    struct Asked;
    impl Confirm for Asked {
        fn confirm(&mut self, _: &str) -> Result<bool, String> {
            Ok(true)
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let mut asked = Asked;
    let env = |k: &str| std::env::var(k).ok();
    let settings = Path::new(&home).join(".derm").join("settings.json");
    #[cfg(target_os = "macos")]
    let mut mac = mac_host::Installing::real(&settings, Path::new(&home));
    let mut ctx = Ctx {
        registry: PathBuf::from(registry::PATH),
        registry_root: PathBuf::from("/"),
        settings,
        registry_owner: 0,
        sudo: PathBuf::from("/usr/bin/sudo"),
        sh: PathBuf::from("/bin/sh"),
        helper: helper(),
        login_path_first: None,
        harness_path: &harness_install,
        path_env: "/usr/bin:/bin".into(),
        check_tools: true,
        package: PACKAGE,
        root_tmp: PathBuf::from("/var/lib"),
        linux: cfg!(target_os = "linux"),
        terminal: terminal(),
        in_chat: inside_a_chat(),
        confirm: &mut asked,
        env: &env,
        activity: derm_daemon::daemon::default_data_dir().map(|d| d.join("activity")),
        record: std::sync::Arc::new(post_to_daemon),
        // `derm init`'s route on macOS (lane B2's request 4): lane B3's
        // `add` on its host, which prints the installer line to run.
        #[cfg(target_os = "macos")]
        mac_host: Some(&mut mac),
        #[cfg(not(target_os = "macos"))]
        mac_host: None,
        out: &mut out,
        err: &mut err,
    };
    add_asked_in(&mut ctx, slug, label)
}

/// [`add_asked`]'s route on a context: `derm agents add <slug>
/// --subscription <label>` with init's yes standing for add's own. Off
/// Linux it is `add ... --print` (fix 1a, review 2 M1): derm does not run
/// the macOS installer, so init's yes shows its line and exits 0.
pub(crate) fn add_asked_in(ctx: &mut Ctx<'_>, slug: &str, label: &str) -> u8 {
    let mut args: Vec<String> = ["add", slug, "--subscription", label]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if !ctx.linux {
        args.push("--print".into());
    }
    run(ctx, &args)
}

/// The installer's file count and the sha256 of its list, as `derm agents
/// add` prints them, for `derm init`'s plan.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn installer_hash() -> Result<(usize, String), String> {
    let (_, sums) = package_check(PACKAGE)?;
    Ok((PACKAGE.len(), sha256_hex(sums.as_bytes())))
}

/// Posts `e` to the person's daemon with its daemon-scope token, as `derm
/// run` posts its own records; `Err` names why not (no daemon).
#[cfg(unix)]
fn post_to_daemon(e: &derm_core::event::Event) -> Result<(), String> {
    use derm_audit_linux::client::{self, Client};
    let socket = client::socket_path().ok_or("no daemon socket path")?;
    let dir = socket.parent().ok_or("no daemon folder")?.to_path_buf();
    let token = client::read_daemon_token(&dir).map_err(|e| e.to_string())?;
    let (mut c, hello) =
        Client::connect(&socket, &token, "derm agents").map_err(|e| e.to_string())?;
    if hello.scope != "daemon" {
        return Err("the daemon's token gave chat scope, not daemon scope".into());
    }
    c.post(e).map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn post_to_daemon(_: &derm_core::event::Event) -> Result<(), String> {
    Err("not built here".into())
}

/// The `PATH` every agent account's program gets, the sign-in's too: no
/// folder in a home, so nothing an updater or a chat wrote there runs
/// (box research BR-4; `run/user/project.rs` `PATH`, the same text).
pub(crate) const ACCOUNT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// What a Claude Code program run as an agent account gets so it writes no
/// update into the account's home (box research BR-4): Claude Code 2.1.322
/// turns its background updater off for either name (its bundle: `function
/// vb(e){if(i.DISABLE_UPDATES)return{type:"env",...};if(e)return{type:"env",
/// envVar:"DISABLE_AUTOUPDATER"}`, with `e` from `process.env.
/// DISABLE_AUTOUPDATER`), and Anthropic's own sandbox runner sets the first
/// for the Claude Code it starts (the same bundle).
pub(crate) const CLAUDE_NO_UPDATES: &[(&str, &str)] =
    &[("DISABLE_AUTOUPDATER", "1"), ("DISABLE_UPDATES", "1")];

/// SI-1 F2: Claude Code's root option with an empty list, one argv word as
/// 2.1.322 writes it itself (`Zjs`; `cVn("")` gives `[]`, binary @283677033,
/// docs/si1_signin_research.md section 1.1): no user, project or local
/// settings; derm's `--settings` block and managed policy still apply.
pub(crate) const SETTING_SOURCES_NONE: &str = "--setting-sources=";

#[cfg(target_os = "linux")]
fn harness_install(program: &str) -> Result<String, String> {
    crate::run::user::chat::root_install(program, ACCOUNT_PATH).map(|(p, _)| p)
}

#[cfg(not(target_os = "linux"))]
fn harness_install(_: &str) -> Result<String, String> {
    Err("agent accounts are Linux only for now".into())
}

#[cfg(target_os = "linux")]
fn helper() -> Result<PathBuf, String> {
    crate::run::user::chat::helper_binary().map(PathBuf::from)
}

#[cfg(not(target_os = "linux"))]
fn helper() -> Result<PathBuf, String> {
    Err("agent accounts are Linux only for now".into())
}

/// The sign-in's Landlock domain (review AI-3): the account's home and its
/// installs, the system read-only, no chat's folder and no bridge, so the
/// sign-in and anything the account's files make it run cannot reach a
/// running chat's `/proc/<pid>/environ`, trace it or signal it (sibling
/// domains, `run/landlock/mod.rs`), and the account's firewall table is
/// checked first as for a chat.
#[cfg(target_os = "linux")]
fn login_spec(a: &Account, harness: &str) -> String {
    use crate::run::user::landlock;
    let mut spec = landlock::chat_spec(&landlock::ChatPaths {
        folders: &[],
        account_home: &a.home,
        bridge: None,
        path: ACCOUNT_PATH,
        require_scopes: true,
    });
    spec.codex_home = (harness == "codex").then(|| signin::store_dir(&a.home, harness));
    // SI-1 F3: the sign-in's own temporary folder, not the `/tmp` every
    // chat of the account writes; `derm landlock` makes or checks it as the
    // account and starts the command in `/` with `TMPDIR` and
    // `CLAUDE_CODE_TMPDIR` there.
    spec.signin_tmp = Some(derm_core::project::layout::signin_tmp(&a.home));
    serde_json::to_string(&spec).unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
fn login_spec(_: &Account, _: &str) -> String {
    String::new()
}

#[cfg(all(test, unix))]
fn me() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn terminal() -> bool {
    // SAFETY: isatty reads only the descriptor number.
    unsafe { libc::isatty(0) == 1 && libc::isatty(2) == 1 }
}

#[cfg(not(unix))]
fn terminal() -> bool {
    false
}

/// `derm setup`'s and `derm secret`'s rule: a chat token in the environment,
/// or a `derm run` among this process's ancestors (case 147).
fn inside_a_chat() -> Option<String> {
    for v in ["DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"] {
        if std::env::var_os(v).is_some_and(|x| !x.is_empty()) {
            return Some(format!("{v} is set, so this runs inside a derm run chat"));
        }
    }
    #[cfg(unix)]
    {
        let me = std::process::id();
        if let Some(p) = derm_core::platform::peer::derm_run_ancestor(me) {
            return Some(format!("a derm run (pid {p}) started this"));
        }
    }
    None
}

/// `derm agents macos-probe`: the account's probes (contract C4) as one
/// `probe::probe_line`, which `apply::agents_check` parses; no argument.
fn macos_probe(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    probe: &dyn Fn() -> macos::install::Probes,
) -> u8 {
    if !args.is_empty() {
        let _ = writeln!(err, "usage: derm agents macos-probe");
        return 2;
    }
    let line = macos::install::probe::probe_line(&probe());
    match writeln!(out, "{line}") {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// [`macos_probe`] with the why line first (the check parses the last line).
/// A TCP probe that shows neither an answer nor a block ends the run with
/// exit 1 and no probe line, so the check refuses and quotes the why line.
fn macos_probe_why(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    report: &dyn Fn() -> macos::install::probe::Report,
) -> u8 {
    let Some(r) = args.is_empty().then(report) else {
        return macos_probe(args, out, err, &Default::default);
    };
    if writeln!(out, "{}", r.why_line()).is_err() || r.unclear() {
        return 1;
    }
    macos_probe(args, out, err, &|| r.probes)
}

/// `derm agents macos-install`, `macos-uninstall` and (on macOS) `check`:
/// lane B2's request 2, as root from derm's root copy
/// (`macos::install::root_cmd`), on the real system. The account-side
/// steps go through `run::user::macos::run_as::FreshDrop` (each a fresh
/// `derm agents macos-run-as` of the root copy: session, drop, exec).
fn macos_root(verb: &str, args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    if !cfg!(target_os = "macos") {
        let _ = writeln!(err, "derm agents: {verb} is for macOS");
        return 2;
    }
    #[cfg(unix)]
    {
        use macos::install::{apply, probe, root_cmd};
        let env = root_cmd::RealEnv;
        let mut host = apply::SystemHost {
            session: crate::run::user::macos::run_as::FreshDrop,
        };
        let said = match verb {
            "macos-install" => root_cmd::install(&env, &mut host, args),
            "macos-uninstall" => root_cmd::uninstall(&env, &mut host, args),
            _ => root_cmd::check(&env, &mut host, args, &|| {
                probe::run_probes(
                    &probe::ProbeTargets::public(),
                    std::time::Duration::from_secs(3),
                )
            }),
        };
        for l in &said.out {
            let _ = writeln!(out, "{l}");
        }
        for l in &said.err {
            let _ = writeln!(err, "{l}");
        }
        said.code
    }
    #[cfg(not(unix))]
    {
        let _ = (args, out);
        2
    }
}

/// `derm agents` off Linux with a macOS host (integration B3-R1): lane B3's
/// commands (`macos::cli::run`) on it ([`mac_host::MacHost`] outside tests).
fn mac_run(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let Some(host) = ctx.mac_host.as_deref_mut() else {
        return 2;
    };
    let mut m = macos::cli::Ctx {
        terminal: ctx.terminal,
        in_chat: ctx.in_chat.clone(),
        confirm: &mut *ctx.confirm,
        env: ctx.env,
        record: ctx.record.clone(),
        host,
        out: &mut *ctx.out,
        err: &mut *ctx.err,
    };
    macos::cli::run(&mut m, args)
}

pub(crate) fn run(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let verb = args.first().map(String::as_str);
    if verb == Some("installer") {
        return write_package(ctx, &args[1..]);
    }
    #[cfg(target_os = "linux")]
    if verb == Some("policy") {
        return policy(ctx, &args[1..]);
    }
    if verb == Some("macos-probe") {
        // Lane B2's request 2: run as the account by `agents_check`
        // through derm's root copy; the line is the check's to parse.
        // M1-2: what each probe met is a line of its own before it.
        let report = || {
            macos::install::probe::run_report(
                &macos::install::probe::ProbeTargets::public(),
                std::time::Duration::from_secs(3),
            )
        };
        return macos_probe_why(&args[1..], ctx.out, ctx.err, &report);
    }
    // G2b PA-3: Codex's forced managed preferences, read as whoever runs it
    // (the root helper runs it as the account, through `macos-run-as`).
    #[cfg(target_os = "macos")]
    if verb == Some("macos-codex-prefs") && args.len() == 1 {
        let _ = writeln!(
            ctx.out,
            "{}",
            crate::run::user::macos::managed::codex_prefs_line()
        );
        return 0;
    }
    // G2a line 4: the pins the installer takes from derm's root copy (the
    // real ones only, S4), and its bounded copy (root only; refused in a
    // default build on macOS by `off::verb` in `main`, and by itself).
    if verb == Some("macos-harness-pins") && args.len() == 1 {
        use macos::harness_pins::{pins_here, pins_text};
        let _ = write!(ctx.out, "{}", pins_text(&pins_here()));
        return 0;
    }
    // G2b PA-13: the readiness table, a line per stage, in every build.
    if verb == Some("macos-ready") && args.len() == 1 {
        let _ = write!(ctx.out, "{}", macos::off::THIS.table());
        return 0;
    }
    if verb == Some("macos-harness-take") {
        return macos::harness_pins::take_main(&args[1..], ctx.err);
    }
    if matches!(verb, Some("macos-install" | "macos-uninstall"))
        || (verb == Some("check") && !ctx.linux)
    {
        return macos_root(verb.unwrap_or_default(), &args[1..], ctx.out, ctx.err);
    }
    if !matches!(verb, Some("add" | "list" | "login" | "status" | "logout")) {
        let _ = writeln!(ctx.err, "{USAGE}");
        return 2;
    }
    if !ctx.linux {
        // B3-R1: macOS's commands are lane B3's, on the real host (B3-R2).
        if ctx.mac_host.is_some() {
            return mac_run(ctx, args);
        }
        let _ = writeln!(
            ctx.err,
            "derm agents: Linux only for now; macOS and Windows agent accounts are not built (plans/toolkit_agent_accounts_plan.md, steps B and C)"
        );
        return 2;
    }
    let rest = &args[1..];
    match verb {
        Some("add") => add(ctx, rest),
        Some("list") => list(ctx, rest),
        Some("login") => login(ctx, rest),
        Some("logout") => logout(ctx, rest),
        _ => status(ctx, rest),
    }
}

/// `policy <slug>` prints the account's policy files (G4,
/// `run/user/policy_file.rs`); with `--write`, as root, writes them.
#[cfg(target_os = "linux")]
fn policy(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    use crate::run::user::{chat::helper_binary, policy_file};
    let (slug, write) = match args {
        [s] => (s, false),
        [s, w] if w == "--write" => (s, true),
        _ => return fail(ctx, 2, "policy takes <slug> [--write]"),
    };
    let Some(home) = accounts(ctx)
        .into_iter()
        .find(|a| a.slug == *slug)
        .map(|a| a.home)
    else {
        return fail(ctx, 1, &format!("no account {slug}"));
    };
    let derm = match helper_binary() {
        Ok(d) => d,
        Err(why) => return fail(ctx, 1, &why),
    };
    if !write {
        for harness in ["claude-code", "codex"] {
            let text = policy_file::text(harness, &derm, &home).unwrap_or_default();
            let _ = writeln!(ctx.out, "{harness}:\n{text}");
        }
        return 0;
    }
    if derm_core::runtime::current_uid() != 0 {
        return fail(ctx, 1, "policy --write runs as root, with sudo");
    }
    match policy_file::write(policy_file::Place::system(), slug, &derm, &home) {
        Ok(said) => {
            for line in said {
                let _ = writeln!(ctx.out, "{line}");
            }
            0
        }
        Err(why) => fail(ctx, 1, &why),
    }
}

/// The value after `flag`, once; the other words.
fn take(args: &[String], flag: &str) -> Result<(Option<String>, Vec<String>), String> {
    let mut v = None;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let x = args.get(i + 1).ok_or(format!("{flag} needs a value"))?;
            if v.replace(x.clone()).is_some() {
                return Err(format!("{flag} given twice"));
            }
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    Ok((v, rest))
}

fn fail(ctx: &mut Ctx<'_>, code: u8, why: &str) -> u8 {
    let _ = writeln!(ctx.err, "derm agents: {why}");
    code
}

/// The accounts, or none with the reason said once.
fn accounts(ctx: &mut Ctx<'_>) -> Vec<Account> {
    match registry::load(&ctx.registry, &ctx.registry_root, ctx.registry_owner) {
        Ok(a) => a,
        Err(why) => {
            let _ = writeln!(
                ctx.err,
                "derm agents: {why}; acting as if there are no accounts"
            );
            vec![]
        }
    }
}

fn default_slug(ctx: &mut Ctx<'_>) -> Option<String> {
    match registry::default_slug(&ctx.settings) {
        Ok(s) => s,
        Err(why) => {
            let _ = writeln!(ctx.err, "derm agents: {why}");
            None
        }
    }
}

/// One word quoted for a POSIX shell, so a printed line pastes as given.
pub(crate) fn quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@".contains(&b))
    {
        return s.into();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// The interpreter the installer names, by absolute path (case 37: never one
/// found on `PATH`).
fn interpreter(script: &str) -> Result<&'static str, String> {
    match script.lines().next().map(str::trim_end) {
        Some("#!/bin/bash") | Some("#!/usr/bin/env bash") | Some("#!/usr/bin/bash") => {
            Ok("/bin/bash")
        }
        Some("#!/bin/sh") | Some("#!/usr/bin/env sh") => Ok("/bin/sh"),
        other => Err(format!(
            "the installer names no interpreter derm runs ({})",
            other.unwrap_or("empty")
        )),
    }
}

/// A root-owned program that only root can change, its folders too.
#[cfg(unix)]
fn trusted(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let real = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let ok = std::fs::metadata(&real)
        .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
        && real
            .ancestors()
            .skip(1)
            .all(|p| std::fs::metadata(p).is_ok_and(|d| d.uid() == 0 && d.mode() & 0o022 == 0));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{} is not a root-owned program that only root can change",
            path.display()
        ))
    }
}

#[cfg(not(unix))]
fn trusted(_: &Path) -> Result<(), String> {
    Err("not on this system".into())
}

fn tools(ctx: &Ctx<'_>) -> Result<(), String> {
    if ctx.check_tools {
        trusted(&ctx.sudo)?;
        trusted(&ctx.sh)?;
    }
    Ok(())
}

/// A command with derm's environment left out: only `PATH` (derm's fixed
/// one), and what a terminal program needs to draw. sudo's `env_reset` then
/// builds the account's own (sudoers(5)), so none of the person's keys
/// (`ANTHROPIC_API_KEY`, which outranks a sign-in: case 12) reach it.
fn sudo(ctx: &Ctx<'_>) -> Command {
    let mut c = Command::new(&ctx.sudo);
    c.env_clear().env("PATH", &ctx.path_env);
    for k in ["TERM", "COLORTERM", "LANG", "LC_ALL"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c
}

fn add(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let (label, rest) = match take(args, "--subscription") {
        Ok(x) => x,
        Err(e) => return fail(ctx, 2, &e),
    };
    let print_only = rest.iter().any(|a| a == "--print");
    let words: Vec<&String> = rest.iter().filter(|a| *a != "--print").collect();
    let (Some(&slug), true, Some(label)) = (words.first(), words.len() == 1, label) else {
        let _ = writeln!(ctx.err, "{USAGE}");
        return 2;
    };
    if !registry::slug_ok(slug) {
        return fail(
            ctx,
            2,
            &format!("a slug is 1 to {} of a-z, 0-9 and -, the same on every system (Windows takes 20 characters for an account name, and derm- is 5); agent, agents and agent-* are reserved", registry::SLUG_MAX),
        );
    }
    if !registry::label_ok(&label) {
        return fail(
            ctx,
            2,
            &format!("a subscription label is 1 to {} characters with no control or format characters and no space at either end", registry::LABEL_MAX),
        );
    }
    if let Some(why) = ctx.in_chat.clone() {
        return fail(
            ctx,
            1,
            &format!("refused inside a chat ({why}); run it in your own terminal"),
        );
    }
    // C34 (a): said before the account is made.
    #[cfg(target_os = "linux")]
    if let Some(why) = crate::run::user::chat::kernel_refusal() {
        let _ = writeln!(ctx.err, "derm agents: {why}");
    }
    if accounts(ctx).iter().any(|a| &a.slug == slug) {
        return fail(
            ctx,
            1,
            &format!("derm-{slug} is set up already (`derm agents list`)"),
        );
    }
    let (interp, sums) = match package_check(ctx.package) {
        Ok(x) => x,
        Err(e) => return fail(ctx, 1, &e),
    };
    let pkg = ctx.package;
    let files: Vec<(&str, &[u8])> = pkg.iter().map(|(n, t)| (*n, t.as_bytes())).collect();
    let hash = sha256_hex(sums.as_bytes());
    let _ = writeln!(
        ctx.out,
        "derm-{slug} for the subscription \"{}\": the installer, as root, makes the account in group {}, its home, its entry in {}, the firewall table that keeps the account to loopback, and your sudoers rule to start it",
        registry::shown(&label),
        registry::GROUP,
        registry::PATH
    );
    let _ = writeln!(
        ctx.out,
        "  derm agents installer derm-agents-install && sudo derm-agents-install/install.sh --account {} --subscription {}",
        quote(slug),
        quote(&label)
    );
    let _ = writeln!(
        ctx.out,
        "  installer: {} files, sha256 of their list {hash}",
        ctx.package.len()
    );
    let _ = writeln!(
        ctx.out,
        // Root's own copy of the undo, checked by its hash when it runs
        // (lane PF's AI-8; request PF-2).
        "  undo: sudo /usr/local/libexec/derm/agent-user/uninstall.sh --account {}",
        quote(slug)
    );
    // Step A4: then, as you and with no root, the new account gets each
    // project you registered by access list (derm project remove takes it
    // back).
    let home = ctx
        .settings
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    let folders = home
        .as_deref()
        .map(crate::project::registered_folders)
        .unwrap_or_default();
    if !folders.is_empty() {
        let shown: Vec<String> = folders.iter().map(|f| f.display().to_string()).collect();
        let _ = writeln!(
            ctx.out,
            "  then, as you: derm-{slug} gets your projects by access list (search on the folders above each that need it): {}",
            shown.join(", ")
        );
    }
    if print_only {
        return 0;
    }
    if !ctx.terminal {
        let _ = writeln!(ctx.out, "no terminal: not run; run the line above yourself");
        return 0;
    }
    if let Err(e) = tools(ctx) {
        return fail(ctx, 1, &format!("{e}; not run"));
    }
    match ctx.confirm.confirm("Run it now with sudo?") {
        Ok(true) => {}
        Ok(false) => {
            let _ = writeln!(ctx.out, "not run");
            return 1;
        }
        Err(e) => return fail(ctx, 1, &format!("{e}; not run")),
    }
    let dir = match private_dir() {
        Ok(d) => d,
        Err(e) => return fail(ctx, 1, &e),
    };
    let wrote = ctx
        .package
        .iter()
        .try_for_each(|(n, t)| write_new(&dir.join(n), t.as_bytes()));
    let code = match wrote {
        Err(e) => fail(ctx, 1, &e),
        Ok(()) => {
            let st = sudo(ctx)
                .arg("--")
                .arg(&ctx.sh)
                .arg("-c")
                .arg(ROOT_STEP)
                .arg("derm-agents-install")
                .arg(&dir)
                .arg(&ctx.root_tmp)
                .arg(root_list(&files))
                .arg(interp)
                .args(["--account", slug, "--subscription", &label])
                .status();
            match st {
                Ok(s) if s.success() => 0,
                Ok(s) => fail(ctx, 1, &format!("the installer stopped ({s})")),
                Err(e) => fail(ctx, 1, &format!("{}: {e}", ctx.sudo.display())),
            }
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    if code == 0 {
        let made = accounts(ctx).into_iter().find(|a| &a.slug == slug);
        let held = made.is_some();
        #[allow(unused_mut)]
        let mut partial = false;
        #[cfg(target_os = "linux")]
        if let (Some(a), Some(home)) = (&made, &home) {
            match crate::project::grant_registered(home, &[(a.name.clone(), a.uid)]) {
                Ok((lines, part)) => {
                    partial = part;
                    for l in lines {
                        let _ = writeln!(ctx.out, "  {l}");
                    }
                }
                Err(e) => {
                    let _ = writeln!(
                        ctx.out,
                        "  your projects were not given to {}: {e}; derm project remove and add again gives each",
                        a.name
                    );
                }
            }
        }
        let _ = writeln!(
            ctx.out,
            "{}",
            if held {
                format!("derm-{slug} is set up; sign a harness in with `derm agents login <harness> --account {slug}`")
            } else {
                format!(
                    "the installer finished but {} does not hold derm-{slug}",
                    registry::PATH
                )
            }
        );
        // Review D3 (A2 round 4): a project given only in part is set up,
        // and says so in the exit code.
        return match (held, partial) {
            (false, _) => 1,
            (true, true) => crate::project::PARTIAL,
            (true, false) => 0,
        };
    }
    code
}

/// The list a root step reads ([`ROOT_STEP`], `mac_host::ROOT_STEP`):
/// `<hash>  <name>  <size>`, one line a file, so root reads at most each
/// file's size (review 1 P4C-1).
pub(crate) fn root_list(files: &[(&str, &[u8])]) -> String {
    files
        .iter()
        .map(|(n, b)| format!("{}  {n}  {}\n", sha256_hex(b), b.len()))
        .collect()
}

/// The package's interpreter and its `sha256sum` list (`<hash>  <name>`, one
/// line each). Refuses a package with no `install.sh` or a name that is not
/// one plain word.
fn package_check(pkg: &[(&str, &str)]) -> Result<(&'static str, String), String> {
    let install = pkg
        .iter()
        .find(|(n, _)| *n == "install.sh")
        .ok_or("the installer package has no install.sh")?;
    let interp = interpreter(install.1)?;
    let mut sums = String::new();
    for (n, t) in pkg {
        if n.is_empty()
            || n.starts_with('.')
            || !n
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(format!("the installer package names a file {n:?}"));
        }
        sums.push_str(&format!("{}  {n}\n", sha256_hex(t.as_bytes())));
    }
    Ok((interp, sums))
}

/// `installer <folder>`: the package into a new folder, scripts 0755, the
/// rest 0644, so the person can read it, run it by hand, or undo with it.
fn write_package(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let [dir] = args else {
        let _ = writeln!(ctx.err, "{USAGE}");
        return 2;
    };
    let dir = PathBuf::from(dir);
    if let Err(e) = std::fs::create_dir(&dir) {
        return fail(
            ctx,
            1,
            &format!(
                "{}: {e} (give a folder that does not exist yet)",
                dir.display()
            ),
        );
    }
    for (n, t) in ctx.package {
        let p = dir.join(n);
        if let Err(e) = write_new(&p, t.as_bytes()) {
            return fail(ctx, 1, &e);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if n.ends_with(".sh") { 0o755 } else { 0o644 };
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode));
        }
    }
    let _ = writeln!(
        ctx.out,
        "wrote {} files into {}",
        ctx.package.len(),
        dir.display()
    );
    0
}

/// A new folder only this user can enter, under the system's temporary
/// folder.
fn private_dir() -> Result<PathBuf, String> {
    let d = std::env::temp_dir().join(format!("derm-agents-{}", uuid::Uuid::new_v4().simple()));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    Ok(d)
}

fn write_new(p: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = o.open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn list(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    if !args.is_empty() {
        let _ = writeln!(ctx.err, "{USAGE}");
        return 2;
    }
    let all = accounts(ctx);
    let def = default_slug(ctx);
    if all.is_empty() {
        let _ = writeln!(
            ctx.out,
            "no agent accounts; `derm agents add <slug> --subscription <label>` makes one"
        );
        return 0;
    }
    for a in &all {
        let _ = writeln!(
            ctx.out,
            "{}{}  uid {}  subscription \"{}\"  home {}",
            a.name,
            if def.as_deref() == Some(a.slug.as_str()) {
                " (default)"
            } else {
                ""
            },
            a.uid,
            registry::shown(&a.subscription),
            a.home
        );
    }
    if let Some(d) = def.filter(|d| !all.iter().any(|a| &a.slug == d)) {
        let _ = writeln!(
            ctx.err,
            "derm agents: agents.default names {d}, which is not set up"
        );
    }
    0
}

fn pick_one(ctx: &mut Ctx<'_>, flag: Option<&str>) -> Result<Account, u8> {
    let all = accounts(ctx);
    let def = default_slug(ctx);
    registry::pick(&all, flag, def.as_deref())
        .cloned()
        .map_err(|why| fail(ctx, 1, &why))
}

/// Whether the account has the harness's sign-in file, asked as the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Presence {
    Yes,
    No,
    Unknown,
}

pub(crate) fn present(ctx: &Ctx<'_>, a: &Account, file: &str) -> Presence {
    let st = sudo(ctx)
        .args(["-n", "-H", "-u", &a.name, "--"])
        .arg(&ctx.sh)
        .args(["-c", PRESENT, "derm-agents-status", file])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match st.ok().and_then(|s| s.code()) {
        Some(0) => Presence::Yes,
        Some(3) => Presence::No,
        _ => Presence::Unknown,
    }
}

/// Whether the store folder `rel` is there, asked as the account.
fn there(ctx: &Ctx<'_>, a: &Account, rel: &str) -> Presence {
    let st = sudo(ctx)
        .args(["-n", "-H", "-u", &a.name, "--"])
        .arg(&ctx.sh)
        .args(["-c", STORE_THERE, "derm-agents-store", rel])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match st.ok().and_then(|s| s.code()) {
        Some(0) => Presence::Yes,
        Some(3) => Presence::No,
        _ => Presence::Unknown,
    }
}

fn status(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let (flag, rest) = match take(args, "--account") {
        Ok(x) => x,
        Err(e) => return fail(ctx, 2, &e),
    };
    if !rest.is_empty() {
        let _ = writeln!(ctx.err, "{USAGE}");
        return 2;
    }
    let all = match flag {
        Some(f) => match registry::pick(&accounts(ctx), Some(&f), None) {
            Ok(a) => vec![a.clone()],
            Err(why) => return fail(ctx, 1, &why),
        },
        None => accounts(ctx),
    };
    if all.is_empty() {
        let _ = writeln!(
            ctx.out,
            "no agent accounts; `derm agents add <slug> --subscription <label>` makes one"
        );
        return 0;
    }
    if let Err(e) = tools(ctx) {
        return fail(ctx, 1, &e);
    }
    let (modes, warn) = {
        let (st, w) = derm_tap::settings::load(&ctx.settings);
        (st.signin, w)
    };
    if let Some(w) = warn {
        let _ = writeln!(ctx.err, "derm agents: {w}");
    }
    let renewals = ctx.activity.as_deref().map(last_renewals);
    let mut unknown = false;
    let mut claude = false;
    for a in &all {
        let mut parts = Vec::new();
        for h in harness::ALL {
            let p = present(ctx, a, &signin_file(h));
            claude |= h.id == "claude-code" && p == Presence::Yes;
            unknown |= p == Presence::Unknown;
            parts.push(format!(
                "{} {}",
                h.id,
                match p {
                    // BT-9: what was read, not what it means.
                    Presence::Yes => "sign-in file there",
                    Presence::No => "no sign-in file",
                    Presence::Unknown => "unknown",
                }
            ));
        }
        let _ = writeln!(
            ctx.out,
            "{} (\"{}\"): {}",
            a.name,
            registry::shown(&a.subscription),
            parts.join(", ")
        );
        // Request PC R5: whether the account's own audit rules file is
        // there (the installer's step 12). Whether auditd has loaded it is
        // root's to read.
        let _ = writeln!(
            ctx.out,
            "  {}",
            audit_rules_line(Path::new(AUDIT_RULES_DIR), a.uid)
        );
        // Step S6: each sign-in's mode, its last renewal from derm's own
        // records, and the harness's own status command, run as the account.
        for h in harness::ALL {
            let mode = match modes.service(h.id) {
                Some(m) => format!("{} (set)", m.as_str()),
                None => {
                    "auto (default), ask for a chat with no terminal or started from inside a chat"
                        .to_string()
                }
            };
            let last = match &renewals {
                None => "unknown (no daemon data folder to read)".to_string(),
                Some(r) => match r.by.get(&(a.name.clone(), h.id.to_string())) {
                    Some(at) => renewal_seen(*at),
                    // Review SR-11: a cut read cannot say there was none.
                    None if r.cut => format!(
                        "unknown (derm read only its newest {RENEWAL_RECORDS} records of the last {RENEWAL_DAYS} days)"
                    ),
                    None => format!("none in derm's records of the last {RENEWAL_DAYS} days"),
                },
            };
            let own = harness_status(ctx, a, h);
            let _ = writeln!(
                ctx.out,
                "  {} mode {mode}; last renewal: {last}; {} {}: {own}",
                h.id,
                h.argv.first().copied().unwrap_or(""),
                h.status.join(" ")
            );
        }
    }
    let _ = writeln!(
        ctx.out,
        "read by whether each harness's own sign-in file exists ({}), as the account; derm opened none of them, so a file there is not checked: it can hold a sign-in the harness cleared or the vendor ended (run the harness as the account to know)",
        harness::ALL.iter().map(|h| format!("~/{}", signin_file(h))).collect::<Vec<_>>().join(", ")
    );
    if unknown {
        let _ = writeln!(
            ctx.out,
            "unknown: sudo could not run as the account without a password; the installer's sudoers rule lets you"
        );
    }
    if claude {
        let _ = writeln!(ctx.out, "note: {}", harness::INDIVIDUAL_USE);
    }
    0
}

/// Where the installer puts an account's audit rules (step 12; lane PC).
const AUDIT_RULES_DIR: &str = "/etc/audit/rules.d";

/// One line on the account's audit rules file, by presence only: its name
/// with no read of its text, and `unknown` where the folder is root's alone
/// (Ubuntu's is 0750), naming the root check.
pub(crate) fn audit_rules_line(dir: &Path, uid: u32) -> String {
    let file = dir.join(format!("50-derm-{uid}.rules"));
    match std::fs::symlink_metadata(&file) {
        Ok(m) if m.is_file() => format!(
            "audit rules: {} is there; loaded is root's to read (sudo auditctl -l | grep uid={uid})",
            file.display()
        ),
        Ok(_) => format!("audit rules: {} is not a regular file", file.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir.is_dir() => format!(
            "audit rules: none ({} missing): this account's chats have no OS records; the installer's step 12 adds them where auditd is",
            file.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => format!(
            "audit rules: no {} here (no auditd): this account's chats have no OS records",
            dir.display()
        ),
        Err(_) => format!(
            "audit rules: unknown, {} is root's to read (sudo ls {} ; sudo auditctl -l | grep uid={uid})",
            dir.display(),
            file.display()
        ),
    }
}

/// P2B-9 (P2 box test): what derm saw of a renewal. Its record is a
/// connection it admitted to the harness's sign-in host; it reads none of
/// the bytes (the vendor's own TLS), so a refused refresh (a revoked token)
/// looks the same, and the line says so.
pub(crate) fn renewal_seen(at: i64) -> String {
    format!(
        "{}, a connection derm admitted to the sign-in host (signin.connect; whether the vendor renewed is not read)",
        shown_time(at)
    )
}

/// How far back `status` reads derm's records for a last renewal.
const RENEWAL_DAYS: i64 = 30;

/// Each account's last renewal per harness, from derm's own records (step
/// S6, call 32): a chat's `signin.connect` admitted to its harness's own
/// sign-in host (`run::harness::sign_in_hosts`, never a host BT-13's route
/// passes beside it), placed in its account by the chat's `run.start`
/// (`agentUser.user`). Keyed by (account, harness), the newest end time.
/// derm opens no sign-in file (case 282).
pub(crate) fn last_renewals(dir: &Path) -> Renewals {
    last_renewals_limit(dir, RENEWAL_RECORDS)
}

/// The records `last_renewals` reads at most.
const RENEWAL_RECORDS: usize = 100_000;

/// The last renewals per (account, harness), and whether the read was cut
/// at its cap.
pub(crate) struct Renewals {
    pub by: std::collections::HashMap<(String, String), i64>,
    pub cut: bool,
}

pub(crate) fn last_renewals_limit(dir: &Path, limit: usize) -> Renewals {
    use derm_daemon::activity::store;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let since = now - RENEWAL_DAYS * 24 * 3_600_000;
    // Review SR-11: the newest records, so a cut drops old ones, never the
    // last renewal; a renewal whose chat's run.start fell outside the cut is
    // missed, and the cut is said.
    let back = store::read_newest(dir, since, now, None, limit, &|e| {
        e.kind == "run.start" || e.kind == tunnel::SIGNIN_CONNECT
    });
    let mut account_of: std::collections::HashMap<String, String> = Default::default();
    for e in back.events.iter().filter(|e| e.kind == "run.start") {
        if let Some(u) = e
            .detail
            .get("agentUser")
            .and_then(|u| u.get("user"))
            .and_then(serde_json::Value::as_str)
        {
            account_of.insert(e.chat_id.clone(), u.to_string());
        }
    }
    let mut out = std::collections::HashMap::new();
    for e in back
        .events
        .iter()
        .filter(|e| e.kind == tunnel::SIGNIN_CONNECT)
    {
        let d = &e.detail;
        if d.get("verdict").and_then(serde_json::Value::as_str) != Some("admitted") {
            continue;
        }
        let target = format!(
            "{}:{}",
            d.get("connectHost")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(""),
            d.get("port")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        );
        if !crate::run::harness::sign_in_hosts(&e.harness).contains(&target.as_str()) {
            continue;
        }
        let Some(acct) = account_of.get(&e.chat_id) else {
            continue;
        };
        let at = d
            .get("endedAt")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(e.at);
        let slot = out.entry((acct.clone(), e.harness.clone())).or_insert(at);
        *slot = (*slot).max(at);
    }
    Renewals {
        by: out,
        cut: back.truncated,
    }
}

/// A time in milliseconds as UTC, to the second.
pub(crate) fn shown_time(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil from days (Howard Hinnant's algorithm), UTC.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// How long a harness's own status command may take as the account.
const STATUS_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

/// Step S6: what the harness's own status command says, run as the account
/// with no network (no proxy; the account's table admits loopback only):
/// signed in or not, and how, from an allow list; never an email, an
/// organisation, an expiry or a key, even masked.
fn harness_status(ctx: &Ctx<'_>, a: &Account, h: &harness::SignIn) -> String {
    let store_env = login_env(a, h.id);
    let mut c = match as_account(ctx, a, h, h.status, None, &store_env) {
        Ok(c) => c,
        Err(e) => return format!("not run ({e})"),
    };
    let Ok(child) = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return "not run (sudo did not start)".into();
    };
    match wait_output(child, STATUS_DEADLINE) {
        None => format!("no answer in {} s", STATUS_DEADLINE.as_secs()),
        Some((code, out, err)) => status_words(h.id, code, &out, &err),
    }
}

/// A child's exit code and output, or `None` (it is killed) past `limit`.
fn wait_output(
    mut child: std::process::Child,
    limit: std::time::Duration,
) -> Option<(Option<i32>, String, String)> {
    use std::io::Read;
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = so.as_mut() {
            let _ = s.take(64 * 1024).read_to_end(&mut b);
        }
        b
    });
    let t_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = se.as_mut() {
            let _ = s.take(64 * 1024).read_to_end(&mut b);
        }
        b
    });
    let start = std::time::Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s.code()),
            Ok(None) if start.elapsed() < limit => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    }?;
    let out = String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned();
    let err = String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned();
    Some((code, out, err))
}

/// The words `status` shows for a harness's own status output: an allow
/// list per harness (S6, call 32).
pub(crate) fn status_words(id: &str, code: Option<i32>, out: &str, err: &str) -> String {
    match id {
        "claude-code" => {
            let v: Option<serde_json::Value> = serde_json::from_str(out.trim()).ok();
            let logged = v
                .as_ref()
                .and_then(|v| v.get("loggedIn"))
                .and_then(serde_json::Value::as_bool);
            let how = v
                .as_ref()
                .and_then(|v| v.get("authMethod"))
                .and_then(serde_json::Value::as_str)
                .filter(|m| {
                    matches!(
                        *m,
                        "claude.ai" | "api_key" | "oauth_token" | "api_key_helper" | "third_party"
                    )
                });
            match (logged, how) {
                (Some(true), Some(m)) => format!("signed in ({m})"),
                (Some(true), None) => "signed in".into(),
                (Some(false), _) => "not signed in".into(),
                (None, _) => format!(
                    "unknown (exit {})",
                    code.map_or("none".into(), |c| c.to_string())
                ),
            }
        }
        "codex" => {
            let line = err
                .lines()
                .chain(out.lines())
                .find(|l| !l.trim().is_empty());
            let line = line.unwrap_or("").trim();
            const SIGNED: &[(&str, &str)] = &[
                ("Logged in using ChatGPT", "signed in (ChatGPT)"),
                (
                    "Logged in using personal access token",
                    "signed in (personal access token)",
                ),
                ("Logged in using access token", "signed in (access token)"),
                (
                    "Logged in using Amazon Bedrock",
                    "signed in (Amazon Bedrock)",
                ),
                ("API key configured", "signed in (API key)"),
                // Review SR-16 (`cli/src/login.rs:494`).
                (
                    "Logged in using workload identity",
                    "signed in (workload identity)",
                ),
                ("Not logged in", "not signed in"),
            ];
            SIGNED
                .iter()
                .find(|(p, _)| line.starts_with(p))
                .map(|(_, w)| (*w).to_string())
                .unwrap_or_else(|| {
                    format!(
                        "unknown (exit {})",
                        code.map_or("none".into(), |c| c.to_string())
                    )
                })
        }
        _ => "unknown".into(),
    }
}

/// Step S7: the harness's own logout as the account, through a tunnel to
/// its sign-in hosts (as its sign-in had), and what it does at the vendor.
fn logout(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let (flag, rest) = match take(args, "--account") {
        Ok(x) => x,
        Err(e) => return fail(ctx, 2, &e),
    };
    let (Some(id), 1) = (rest.first(), rest.len()) else {
        let _ = writeln!(ctx.err, "{USAGE}");
        return 2;
    };
    let Some(h) = harness::find(id) else {
        return fail(
            ctx,
            2,
            &format!(
                "no sign-in known for {}; known: {}",
                registry::shown(id),
                harness::ALL
                    .iter()
                    .map(|h| h.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    };
    if let Some(why) = ctx.in_chat.clone() {
        return fail(
            ctx,
            1,
            &format!("refused inside a chat ({why}); run it in your own terminal"),
        );
    }
    let a = match pick_one(ctx, flag.as_deref()) {
        Ok(a) => a,
        Err(c) => return c,
    };
    if let Err(e) = tools(ctx) {
        return fail(ctx, 1, &e);
    }
    let upstream = match tunnel::upstream_from(ctx.env) {
        Ok(u) => u,
        Err(why) => {
            let _ = writeln!(ctx.err, "derm agents: {why}");
            None
        }
    };
    let t = match tunnel::Tunnel::start(h.hosts, upstream) {
        Ok(t) => t,
        Err(e) => return fail(ctx, 1, &format!("the logout's tunnel did not open: {e}")),
    };
    let _ = writeln!(
        ctx.out,
        "signing {} out of {} with its own logout: `{} {}`, through {}, which lets it reach only {} on 443, unread",
        a.name,
        h.id,
        h.argv.first().copied().unwrap_or(""),
        h.logout.join(" "),
        t.shown_url(),
        h.hosts.join(", ")
    );
    let store_env = login_env(&a, h.id);
    let url = t.url();
    let file = signin_file(h);
    let had_file = present(ctx, &a, &file);
    let st = match as_account(ctx, &a, h, h.logout, Some(&url), &store_env) {
        Ok(mut c) => c.stdin(Stdio::null()).status(),
        Err(e) => return fail(ctx, 1, &e),
    };
    let code = match st {
        Ok(s) if s.success() => 0,
        Ok(s) => fail(ctx, 1, &format!("the logout ended ({s})")),
        Err(e) => return fail(ctx, 1, &format!("{}: {e}", ctx.sudo.display())),
    };
    let refused = t.refused();
    if !refused.is_empty() {
        let _ = writeln!(ctx.out, "the tunnel refused: {}", refused.join(", "));
    }
    let failed = t.failed();
    for why in &failed {
        let _ = writeln!(ctx.out, "the tunnel could not reach {why}");
    }
    let done = Logout {
        account: &a,
        harness: h,
        code,
        had_file,
        after: present(ctx, &a, &file),
        admitted: t.admitted(),
        failed,
    };
    let _ = writeln!(ctx.out, "{}", done.line());
    done.record(&ctx.record, ctx.out);
    let _ = match done.after {
        Presence::Yes => writeln!(
            ctx.out,
            "{} still has {}'s sign-in file (~/{file}); the logout did not delete it",
            a.name, h.id
        ),
        Presence::No => writeln!(
            ctx.out,
            "{} has no {} sign-in file now (~/{file})",
            a.name, h.id
        ),
        Presence::Unknown => writeln!(
            ctx.out,
            "could not check {}'s sign-in file as {}",
            h.id, a.name
        ),
    };
    code
}

/// One `derm agents logout` that ran the harness's own logout, on Linux or
/// macOS (`macos::cli`): what its record and its line on the revoke say.
pub(crate) struct Logout<'a> {
    pub account: &'a Account,
    pub harness: &'a harness::SignIn,
    /// derm's own exit code: 0 only where the harness's logout exited 0.
    pub code: u8,
    /// Whether the sign-in file was there before the logout, and after it.
    pub had_file: Presence,
    pub after: Presence,
    /// What the logout's tunnel reached, and what it could not
    /// (`tunnel::Tunnel`).
    pub admitted: Vec<String>,
    pub failed: Vec<String>,
}

impl Logout<'_> {
    /// The contract's `revokeAsked` (events.md 7.7; review SR-2): `Ok` where
    /// the logout exited 0, a sign-in file was there to revoke, the tunnel
    /// admitted a connection to the sign-in host and none failed; else the
    /// one that is missing. So the logout reached the vendor. Whether it sent
    /// the revoke is not known: the tunnel notes no connection that broke
    /// after it opened.
    pub(crate) fn asked(&self) -> Result<(), String> {
        let host = self.harness.hosts.first().copied().unwrap_or("");
        if self.code != 0 {
            Err("the logout did not end well".into())
        } else if self.had_file == Presence::No {
            Err("there was no sign-in file to revoke".into())
        } else if self.had_file == Presence::Unknown {
            Err("derm could not check for a sign-in file before it".into())
        } else if !self.failed.is_empty() {
            Err(format!(
                "the tunnel could not reach {}",
                self.failed.join(", ")
            ))
        } else if !self.admitted.contains(&format!("{host}:443")) {
            Err(format!("no connection reached {host}"))
        } else {
            Ok(())
        }
    }

    /// Step S7's line on the revoke: that the logout reached the vendor, or
    /// why no revoke was shown, and where the vendor lists the person's
    /// sign-ins. Never that the sign-in was revoked: the tunnel passes the
    /// vendor's answer unread, and neither harness's logout reports a revoke
    /// that failed.
    pub(crate) fn line(&self) -> String {
        let h = self.harness;
        match self.asked() {
            Ok(()) => format!(
                "the logout reached {}, and derm cannot see whether the revoke went through: {}; look for the sign-in in {} and log it out there if it is still listed",
                h.vendor, h.revoke, h.sessions
            ),
            Err(why) => format!(
                "no revoke was shown to reach {} ({why}), so sign the {} sign-in out in {} too",
                h.vendor, h.id, h.sessions
            ),
        }
    }

    /// The record's summary: how the logout ended and what became of the
    /// file. derm cannot tell a harness's logout that failed from a helper
    /// that refused to run it: both are only an exit that is not 0.
    fn summary(&self) -> String {
        let ended = match self.code {
            0 => "exited 0",
            _ => "failed or was refused",
        };
        let file = match (self.had_file, self.after) {
            (_, Presence::Yes) => "the sign-in file is still there",
            (_, Presence::Unknown) => "derm could not check for the sign-in file",
            (Presence::Yes, Presence::No) => "the sign-in file is gone",
            (_, Presence::No) => "there is no sign-in file",
        };
        format!(
            "{}'s own logout as {} {ended}; {file}",
            self.harness.id, self.account.name
        )
    }

    /// S box test Look out for 17: posts the logout's record to the daemon by
    /// `post`, or says that none was kept.
    pub(crate) fn record(&self, post: &Record, out: &mut dyn Write) {
        if let Err(why) = post(&self.event()) {
            let _ = writeln!(
                out,
                "no record of this logout was kept in derm's activity log ({why})"
            );
        }
    }

    /// `signin.logout` (contracts/events.md 7.7): source `run`, which no chat
    /// token may post, under the account's own id, not a chat's.
    fn event(&self) -> derm_core::event::Event {
        let (a, h) = (self.account, self.harness);
        derm_core::event::Event {
            project: String::new(),
            id: format!("logout-{}", uuid::Uuid::new_v4().simple()),
            at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64),
            chat_id: format!("agents-{}", a.slug),
            harness: h.id.to_string(),
            source: derm_core::event::Source::Run,
            kind: "signin.logout".into(),
            summary: self.summary(),
            detail: serde_json::json!({
                "account": a.name,
                "exitCode": self.code,
                "hadFile": match self.had_file {
                    Presence::Yes => Some(true),
                    Presence::No => Some(false),
                    Presence::Unknown => None,
                },
                "fileAfter": match self.after {
                    Presence::Yes => "yes",
                    Presence::No => "no",
                    Presence::Unknown => "unknown",
                },
                // Kept for readers, and always null: derm sees no vendor's
                // answer, and `false` would read as a revoke that failed.
                "revoked": null,
                "revokeAsked": self.asked().is_ok(),
                "admitted": self.admitted,
                "failed": self.failed,
            }),
            pid: None,
            approval_id: None,
        }
    }
}

/// The words after a harness command's program.
fn words_of(argv: &'static [&'static str]) -> &'static [&'static str] {
    argv.split_first().map_or(&[], |(_, w)| w)
}

/// A harness command run as the account, as its sign-in runs (review AI-3,
/// box research BR-4, review R8, I-3): through `sudo` with no login shell,
/// in its own Landlock domain through root's copy of derm, the harness by
/// its root-owned path on a `PATH` with no home folder, its store named by
/// variable, Claude Code's updater off and derm's flag block last. `proxy`,
/// a secret (the tunnel's URL with its credential), goes in the environment
/// through sudo by name, never on argv (case 85); `None` gives the command
/// no proxy, so it reaches nothing (the account's table admits loopback
/// only).
fn as_account(
    ctx: &Ctx<'_>,
    a: &Account,
    h: &harness::SignIn,
    words: &[&str],
    proxy: Option<&str>,
    store_env: &[(String, String)],
) -> Result<Command, String> {
    // Review AI-3: no `sudo -i` (a login shell reads the account's
    // `.profile`, which any chat on the account can write), and the
    // command in its own Landlock domain, through root's copy of derm.
    // sudo's `-H` sets HOME from the password database (sudo(8)); the
    // account's PATH is named here, not taken from its files.
    let helper = ctx.helper.clone()?;
    // Box research BR-4: the harness by its absolute, root-owned path, on a
    // `PATH` with no home folder, so a copy an updater (or anything) left in
    // the account's home never runs; Claude Code's updater off.
    let program = h.argv.first().ok_or("no sign-in program")?;
    let program = (ctx.harness_path)(program)?;
    let mut path = ACCOUNT_PATH.to_string();
    if let Some(first) = &ctx.login_path_first {
        path = format!("{first}:{path}");
    }
    let no_updates: &[(&str, &str)] = if h.id == "claude-code" {
        CLAUDE_NO_UPDATES
    } else {
        &[]
    };
    // Review R8: Claude Code reads the account home's `~/.claude/settings.json`
    // as its user settings, whose `env` outranks argv (2.1.322, review run
    // "st6"), and a chat before step P could leave one there (BR-4); derm's
    // flag block, which beats it (run "st7"), carries the store folder and
    // the updater keys, and the loader's empty. `claude --settings <block>
    // auth login` reads the block for its `auth` commands too (run in P fix
    // 2: the block's folder was opened, the user file's not). No credential
    // goes in it: argv is every user's to read (case 85).
    let flag_block: Vec<String> = if h.id == "claude-code" {
        let mut env = serde_json::Map::new();
        for (k, v) in store_env.iter() {
            env.insert(k.clone(), serde_json::Value::from(v.as_str()));
        }
        for (k, v) in no_updates {
            env.insert((*k).to_string(), serde_json::Value::from(*v));
        }
        for k in crate::run::claude_gate::ACCOUNT_LOADER {
            env.insert((*k).to_string(), serde_json::Value::from(""));
        }
        env.insert("PATH".into(), serde_json::Value::from(path.as_str()));
        // SI-1 F2: no user, project or local settings at all, so a settings
        // file a chat of the account left where the sign-in looks (a
        // project `apiKeyHelper` under `/tmp/.claude`, which 2.1.322 runs in
        // a non-interactive session) is never read; only this block and
        // managed policy apply. One word, as Claude Code writes it itself
        // (`--setting-sources=<list>`; the empty list is `[]`, and
        // `flagSettings` and `policySettings` are always added,
        // docs/si1_signin_research.md section 1.1).
        vec![
            "--settings".to_string(),
            serde_json::json!({ "env": env }).to_string(),
            SETTING_SOURCES_NONE.to_string(),
        ]
    } else {
        Vec::new()
    };
    let mut c = sudo(ctx);
    // SI-1 F3: sudo, and so `derm landlock` and the harness, start in `/`,
    // which only root changes, never in the person's working folder, where
    // a chat of the account may have left a `.claude/settings.json` (`/tmp`,
    // `/var/tmp`, `/dev/shm`; docs/si1_signin_research.md section 2.4).
    // `derm landlock` starts the harness in `/` again itself.
    c.current_dir("/");
    c.env(crate::agents::LANDLOCK_SPEC_VAR, login_spec(a, h.id));
    let mut keep = crate::agents::LANDLOCK_SPEC_VAR.to_string();
    if let Some(url) = proxy {
        // I-3: the tunnel's URL carries this command's proxy credential, so
        // it goes in the environment, through sudo by name
        // (`--preserve-env`; the installer's rule carries `SETENV`, which
        // sudoers(5) at 1.9.15p5 also implies for a rule of `ALL`), in both
        // spellings, never on argv, where any local process reads it.
        c.env("HTTPS_PROXY", url).env("https_proxy", url);
        keep.push_str(",HTTPS_PROXY,https_proxy");
    }
    if proxy.is_none() {
        // A status read waits for no one: sudo never asks for a password.
        c.arg("-n");
    }
    c.args(["-u", &a.name, "-H"])
        .arg(format!("--preserve-env={keep}"))
        .arg("--")
        .arg(&helper)
        .args(["landlock", "--", "/usr/bin/env"])
        .arg(format!("PATH={path}"))
        .args(["NO_PROXY=", "no_proxy="])
        .args(store_env.iter().map(|(k, v)| format!("{k}={v}")))
        .args(no_updates.iter().map(|(k, v)| format!("{k}={v}")))
        .arg(&program)
        .args(&flag_block)
        .args(words);
    Ok(c)
}

fn login(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let (flag, rest) = match take(args, "--account") {
        Ok(x) => x,
        Err(e) => return fail(ctx, 2, &e),
    };
    let (Some(id), 1) = (rest.first(), rest.len()) else {
        let _ = writeln!(ctx.err, "{USAGE}");
        return 2;
    };
    let Some(h) = harness::find(id) else {
        return fail(
            ctx,
            2,
            &format!(
                "no sign-in known for {}; known: {}",
                registry::shown(id),
                harness::ALL
                    .iter()
                    .map(|h| h.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    };
    if let Some(why) = ctx.in_chat.clone() {
        return fail(
            ctx,
            1,
            &format!("refused inside a chat ({why}); run it in your own terminal"),
        );
    }
    if !ctx.terminal {
        return fail(ctx, 1, "a sign-in needs you at a terminal; not run");
    }
    let a = match pick_one(ctx, flag.as_deref()) {
        Ok(a) => a,
        Err(c) => return c,
    };
    if let Err(e) = tools(ctx) {
        return fail(ctx, 1, &e);
    }
    let upstream = match tunnel::upstream_from(ctx.env) {
        Ok(u) => u,
        Err(why) => {
            let _ = writeln!(ctx.err, "derm agents: {why}");
            None
        }
    };
    if let Some(u) = &upstream {
        let _ = writeln!(
            ctx.out,
            "the tunnel goes on through your proxy at {} (https_proxy)",
            u.addr
        );
    }
    let t = match tunnel::Tunnel::start(h.hosts, upstream) {
        Ok(t) => t,
        Err(e) => return fail(ctx, 1, &format!("the sign-in's tunnel did not open: {e}")),
    };
    let _ = writeln!(
        ctx.out,
        "signing {} in as {} through {}'s own flow: `{}`; derm reads, copies and stores nothing it writes, and lets it reach only {} on 443, unread, through {}, which takes only this sign-in's own proxy credential",
        h.id,
        a.name,
        h.vendor,
        h.argv.join(" "),
        h.hosts.join(", "),
        t.shown_url()
    );
    let url = t.url();
    let store_env = login_env(&a, h.id);
    if let Some((_, dir)) = store_env.first() {
        match there(ctx, &a, &format!("{}/{}", derm_core::project::layout::SIGNIN, h.id)) {
            Presence::No => {
                return fail(
                    ctx,
                    1,
                    &format!(
                        "{}'s sign-in store {dir} is missing or not a folder; the installer makes it (`derm agents add`)",
                        a.name
                    ),
                )
            }
            Presence::Yes | Presence::Unknown => {}
        }
        let _ = writeln!(
            ctx.out,
            "the sign-in goes into {}'s store {dir}, which every project's chats on {} share",
            a.name, a.name
        );
    }
    let st = match as_account(ctx, &a, h, words_of(h.argv), Some(&url), &store_env) {
        Ok(mut c) => c.status(),
        Err(e) => return fail(ctx, 1, &e),
    };
    let code = match st {
        Ok(s) if s.success() => 0,
        Ok(s) => fail(ctx, 1, &format!("the sign-in ended ({s})")),
        Err(e) => return fail(ctx, 1, &format!("{}: {e}", ctx.sudo.display())),
    };
    let refused = t.refused();
    if !refused.is_empty() {
        let _ = writeln!(ctx.out, "the tunnel refused: {}", refused.join(", "));
    }
    for why in t.failed() {
        let _ = writeln!(ctx.out, "the tunnel could not reach {why}");
    }
    if t.over_cap() > 0 {
        let _ = writeln!(
            ctx.out,
            "the tunnel turned away {} connection(s) over its cap of {}",
            t.over_cap(),
            tunnel::MAX_CONNECTIONS
        );
    }
    let file = signin_file(h);
    let _ = match present(ctx, &a, &file) {
        Presence::Yes => writeln!(ctx.out, "{} has {}'s sign-in file (~/{file})", a.name, h.id),
        Presence::No => writeln!(
            ctx.out,
            "{} has no {} sign-in file (~/{file})",
            a.name, h.id
        ),
        Presence::Unknown => writeln!(
            ctx.out,
            "could not check {}'s sign-in file as {}",
            h.id, a.name
        ),
    };
    if h.id == "claude-code" {
        let _ = writeln!(ctx.out, "note: {}", harness::INDIVIDUAL_USE);
    }
    code
}
