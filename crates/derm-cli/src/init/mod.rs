//! `derm init` (wave 6, lane 6B; `plans/toolkit_wave6_plan.md` section 2.1):
//! the light tier in one command, with no root, no daemon and no Docker
//! sign-in. It finds the agents on PATH (`derm status`'s probes), writes the
//! default policy preset if you have no policy, registers derm's gate for
//! each agent through `derm connect` (which shows the change and asks again
//! before it writes, call 3), and says what the light tier does and does not
//! cover. `derm setup` stays the deep path: the daemon, the boundary, the
//! tap, computer use, the shims.
//!
//! ```text
//! derm init [--packages <folder>] [--account <slug>] [--subscription <label>]
//!                                   show the plan, ask, then write
//! derm init --dry-run [...]         show the plan; ask and write nothing
//! ```
//!
//! Step A4 (plan step A4; Tony's calls C-4 (a) and C-5 (a),
//! `plans/parallel_build_accounts.md` 8.11): on Linux, the plan also offers
//! an agent account in one question: what the root step installs
//! (`install.sh --account`, the files and the sha256 of their list, as
//! `derm agents add` prints it), its undo, and that your registered projects
//! get the account by access list. One yes runs that root step through
//! `derm agents add`'s route (sudo asks for your password itself) and then
//! the grants, as you. It names the other root lines (derm's own root
//! copies, root-owned harness installs, bubblewrap) and runs none of them.
//! The slug and label come from `--account` and `--subscription`, else
//! `main` and "default", shown in the plan. Refused: off Linux, run as root,
//! with an `agents.json` derm does not trust, a slug already set up.
//!
//! On macOS (lane B2's request 4, integration p3a) the same one question,
//! after the light tier's, shows lane B2's installer: its dry run, its
//! real line and its undo. On its own yes it runs `derm agents add`'s route
//! on lane B3's macOS host, which does not run the installer yet and prints
//! the line to run; nothing runs as root from `derm init` on macOS.
//!
//! What it never does: start or install a daemon; run anything as root
//! except the one account step above, on your yes;
//! write a vendor's sandbox settings (the Standard tier holds only when
//! `derm run` delivers it, note AZ A2 and A4: a project file beats the
//! user's, so a user-file write would be advisory; it names
//! `derm run <agent> --tier standard` instead); change `tier.default` (Tony's
//! call 4 of 12 Nov keeps `whole` until E1); write over a policy you have;
//! run its writes inside a `derm run` chat (an agent must not set its own
//! policy, case 147; the presets deny `derm setup` and `derm init`).
//!
//! What a person gets from it, in `docs/permissions.md` terms: the gate half
//! of the eight permissions, with no sandbox. A program the agent starts can
//! still do what the gate never saw; `derm setup` and `derm run --boundary
//! srt` add the sandbox half.

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::gate::locallog;

pub const USAGE: &str =
    "usage: derm init [--packages <folder>] [--account <slug>] [--subscription <label>]
       derm init --dry-run [--account <slug>] [--subscription <label>]

  Finds your agents, writes the default policy if you have none, and
  registers derm's gate per agent (derm connect asks before each write).
  With no daemon, each gate decision is a line in ~/.derm/local/<chat>.jsonl.
  --packages  the folder of a derm release's source or a clone, which holds
              packages/ (the gates that are a plugin, not derm hook)
  --account, --subscription
              Linux: the agent account offered (default main, \"default\");
              one yes runs its root step (sudo asks your password).
              macOS: the same question shows the installer's lines and,
              on its yes, prints the line to run (derm does not run it yet)";

/// Questions and output, so tests answer from a script.
pub trait Io {
    fn say(&mut self, text: &str);
    /// A yes or no; anything but a yes is a no.
    fn yes(&mut self, question: &str) -> bool;
}

/// The terminal: the plan on stdout, the question on stderr, the answer one
/// byte at a time from descriptor 0, so `derm connect`'s own question after
/// it reads its own answer.
pub struct Tty;

impl Tty {
    /// Both stdin and stderr are terminals. A pty is not a person (case 89):
    /// this guards against a script, not an agent.
    #[cfg(not(test))]
    pub fn present() -> bool {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }

    /// Never in a test build: `cargo test` from a terminal must not ask.
    #[cfg(test)]
    pub fn present() -> bool {
        false
    }

    #[cfg(unix)]
    fn read_line() -> String {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        loop {
            // SAFETY: reads one byte into a one-byte buffer from descriptor 0.
            let n = unsafe { libc::read(0, b.as_mut_ptr().cast(), 1) };
            if n != 1 || b[0] == b'\n' || out.len() > 4096 {
                break;
            }
            out.push(b[0]);
        }
        String::from_utf8_lossy(&out).trim().to_string()
    }

    #[cfg(not(unix))]
    fn read_line() -> String {
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
        s.trim().to_string()
    }
}

impl Io for Tty {
    fn say(&mut self, text: &str) {
        println!("{text}");
    }
    fn yes(&mut self, question: &str) -> bool {
        use std::io::Write;
        eprint!("{question} [no] / yes: ");
        let _ = std::io::stderr().flush();
        matches!(Tty::read_line().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

/// What `derm init` reads and does, so tests stand in a scratch home, fake
/// agents and a fake `derm connect`.
pub struct Ctx<'a> {
    pub home: PathBuf,
    pub io: &'a mut dyn Io,
    /// `derm status`'s agent rows (`watch::status::agents`).
    pub agents: Vec<Value>,
    /// The preset table's rows (`connect::presets::table_json`), for each
    /// agent's `sandbox` (lane 6A's table).
    pub rows: Vec<Value>,
    pub packages: Option<PathBuf>,
    /// What runs derm's gate through a program found on PATH, per agent
    /// (`doctor::stale_registrations`): such a gate decides in TypeScript.
    pub stale: &'a dyn Fn(&str) -> Vec<String>,
    /// Runs `derm connect` with these arguments (it asks on its own).
    pub connect: &'a mut dyn FnMut(&[String]) -> u8,
    pub dry_run: bool,
    /// Step A4: the agent account offered (Linux only), or why not.
    pub account: Option<AccountStep<'a>>,
}

/// The agent account step of the plan (step A4; macOS: lane B2's request
/// 4, integration p3a).
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub struct AccountStep<'a> {
    /// The slug (`derm-<slug>`) and the subscription label.
    pub slug: String,
    pub label: String,
    /// Why the step is not offered (set up already, run as root, an
    /// `agents.json` derm does not trust); shown in the plan instead.
    pub not_offered: Option<String>,
    /// The installer's file count and the sha256 of its list.
    pub installer: (usize, String),
    /// The person's registered projects, which get the account by list.
    pub projects: Vec<PathBuf>,
    /// Runs `derm agents add`'s route after the yes (the root step, then
    /// the grants); its exit code.
    pub install: &'a mut dyn FnMut(&str, &str) -> u8,
    /// The macOS installer's step (lane B2's `packaging/macos/agent-user/`)
    /// in place of Linux's.
    pub macos: bool,
}

pub fn main(args: &[String]) -> u8 {
    let mut dry_run = false;
    let mut packages = None;
    let mut slug = "main".to_string();
    let mut label = "default".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--account" | "--subscription" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("derm init: {} takes a value\n{USAGE}", args[i]);
                    return 2;
                };
                if args[i] == "--account" {
                    if !crate::agents::registry::slug_ok(v) {
                        eprintln!("derm init: {v:?} is not a slug (1 to {} of a-z, 0-9 and -; agent, agents and agent-* are reserved)", crate::agents::registry::SLUG_MAX);
                        return 2;
                    }
                    slug = v.clone();
                } else {
                    if !crate::agents::registry::label_ok(v) {
                        eprintln!("derm init: a subscription label is 1 to {} characters with no control or format characters and no space at either end", crate::agents::registry::LABEL_MAX);
                        return 2;
                    }
                    label = v.clone();
                }
                i += 1;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            "--packages" => {
                let Some(p) = args
                    .get(i + 1)
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                else {
                    eprintln!("derm init: --packages takes an absolute folder\n{USAGE}");
                    return 2;
                };
                packages = Some(p);
                i += 1;
            }
            other => {
                eprintln!("derm init: unknown argument {other:?}\n{USAGE}");
                return 2;
            }
        }
        i += 1;
    }
    if !dry_run {
        if let Some(why) = inside_a_chat(&|k| std::env::var_os(k)) {
            eprintln!(
                "derm init: {why}. derm init changes your policy and your agents' settings; run it yourself, in a terminal of your own (derm init --dry-run only shows the plan)"
            );
            return 1;
        }
        if !Tty::present() {
            eprintln!(
                "derm init: asks before it writes and needs a terminal; `derm init --dry-run` shows the plan"
            );
            return 2;
        }
    }
    // HOME on Unix, USERPROFILE on Windows (lane Z's request 1).
    let Some(home) = derm_core::runtime::home_dir().filter(|h| h.is_absolute()) else {
        eprintln!("derm init: HOME is not set to an absolute folder");
        return 1;
    };
    let env = crate::watch::status::Env::real();
    let agents = crate::watch::status::agents(&env, false);
    let stale = |id: &str| crate::doctor::stale_registrations(id, &env);
    let mut connect = |a: &[String]| crate::connect::main(a);
    let mut install = |s: &str, l: &str| crate::agents::add_asked(s, l);
    let account = account_step(&home, slug, label, &mut install);
    let mut tty = Tty;
    let mut ctx = Ctx {
        home,
        io: &mut tty,
        agents,
        rows: table_rows(),
        packages,
        stale: &stale,
        connect: &mut connect,
        dry_run,
        account,
    };
    run(&mut ctx)
}

/// The account step on Linux, read from the real system: offered unless
/// derm runs as root, `agents.json` is refused, the slug is set up, or the
/// kernel lacks the Landlock an account chat needs.
#[cfg(target_os = "linux")]
fn account_step<'a>(
    home: &Path,
    slug: String,
    label: String,
    install: &'a mut dyn FnMut(&str, &str) -> u8,
) -> Option<AccountStep<'a>> {
    let installer = crate::agents::installer_hash().unwrap_or((0, "not read".into()));
    // SAFETY: geteuid takes no arguments and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    let reg =
        crate::agents::registry::load(Path::new(crate::agents::registry::PATH), Path::new("/"), 0);
    let not_offered = if root {
        Some("derm init runs as root: there is no person to own the account's grants; run it as yourself".into())
    } else {
        match &reg {
            Err(why) => Some(format!("{} is not used ({why})", crate::agents::registry::PATH)),
            Ok(a) if a.iter().any(|a| a.slug == slug) => Some(format!(
                "derm-{slug} is set up already (derm agents list); derm project add gives it a project"
            )),
            // C34 (a): no account where no chat could start on it.
            Ok(_) => crate::run::user::chat::kernel_refusal(),
        }
    };
    Some(AccountStep {
        slug,
        label,
        not_offered,
        installer,
        projects: crate::project::registered_folders(home),
        install,
        macos: false,
    })
}

/// The account step on macOS (lane B2's request 4): offered unless derm
/// runs as root, C1's registry is refused, or the slug is set up. The yes
/// runs `derm agents add`'s route (lane B3's, on its macOS host), which
/// does not run the installer yet and prints the line to run instead.
#[cfg(target_os = "macos")]
fn account_step<'a>(
    _: &Path,
    slug: String,
    label: String,
    install: &'a mut dyn FnMut(&str, &str) -> u8,
) -> Option<AccountStep<'a>> {
    use crate::agents::macos::install::{agents_path, Os};
    // SAFETY: geteuid takes no arguments and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    let path = agents_path(Os::MacOs);
    let not_offered = if !crate::agents::macos::off::THIS.any() {
        Some(crate::agents::macos::off::NOT_READY.into())
    } else if root {
        Some(
            "derm init runs as root: the installer needs the person it is for; run it as yourself"
                .into(),
        )
    } else if std::fs::symlink_metadata(path).is_err() {
        None
    } else {
        match crate::run::user::accounts::load_registry(
            Path::new(path),
            Path::new("/"),
            0,
            Os::MacOs,
        ) {
            Err(why) => Some(format!("{path} is not used ({why})")),
            Ok(r) if r.accounts.iter().any(|a| a.slug() == slug) => {
                Some(format!("derm-{slug} is set up already (derm agents list)"))
            }
            Ok(_) => None,
        }
    };
    Some(AccountStep {
        slug,
        label,
        not_offered,
        installer: (0, String::new()),
        projects: Vec::new(),
        install,
        macos: true,
    })
}

/// Agent accounts are Linux's and macOS's (plan steps B1 to B3).
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn account_step<'a>(
    _: &Path,
    _: String,
    _: String,
    _: &'a mut dyn FnMut(&str, &str) -> u8,
) -> Option<AccountStep<'a>> {
    None
}

/// The macOS account step's lines (lane B2's request 4): what the
/// installer makes, its dry run first, its real line, its undo, and what is
/// not built yet.
fn account_plan_macos(a: &AccountStep) -> Vec<String> {
    let mut p = vec![
        String::new(),
        "An agent account (macOS), in one question:".to_string(),
    ];
    if let Some(why) = &a.not_offered {
        p.push(format!("  not offered: {why}"));
        return p;
    }
    let q = crate::agents::quote;
    let args = format!("--account {} --subscription {}", q(&a.slug), q(&a.label));
    p.push(format!(
        "  derm-{} for the subscription \"{}\": a separate user your agents run as, kept to loopback by pf. The installer, as root (sudo asks your password), makes the account (disabled) in group {}, its home {} (0700), a locked keychain, its cron and at deny lines, the pf anchor and its LaunchDaemon, its entry in {}, and last your sudoers rule for derm's root helper:",
        a.slug,
        crate::agents::registry::shown(&a.label),
        crate::agents::registry::GROUP,
        crate::agents::macos::install::agent_home(crate::agents::macos::install::Os::MacOs, &a.slug),
        crate::agents::macos::install::agents_path(crate::agents::macos::install::Os::MacOs),
    ));
    let line = crate::agents::macos::install::installer_line;
    p.push(format!(
        "    see it first (changes nothing): {}",
        line(&args, true)
    ));
    p.push(format!("    then: {}", line(&args, false)));
    p.push(format!(
        "    ({} is packaging/macos/agent-user/ in derm's own release or checkout; never a copy from another folder)",
        crate::agents::macos::install::INSTALLER_DIR
    ));
    p.push(format!(
        "    undo: sudo /usr/local/lib/derm/agent-user/uninstall.sh --account {}",
        q(&a.slug)
    ));
    p.push("  not built yet: the steps as the account (its keychain) wait on derm's root helper, so the installer stops after the account is made and names the undo; and derm init does not run the installer on macOS yet: on your yes it prints the line to run yourself".into());
    p
}

/// The account step's lines in the plan (step A4).
fn account_plan(a: &AccountStep) -> Vec<String> {
    if a.macos {
        return account_plan_macos(a);
    }
    let mut p = vec![
        String::new(),
        "An agent account (Linux), in one question:".to_string(),
    ];
    if let Some(why) = &a.not_offered {
        p.push(format!("  not offered: {why}"));
        return p;
    }
    let q = crate::agents::quote;
    p.push(format!(
        "  derm-{} for the subscription \"{}\": a separate user your agents run as, kept to its project folders and to loopback. The installer, as root (sudo asks your password), makes the account in group {}, its home, its entry in {}, the firewall table, and your sudoers rule to start it:",
        a.slug,
        crate::agents::registry::shown(&a.label),
        crate::agents::registry::GROUP,
        crate::agents::registry::PATH
    ));
    p.push(format!(
        "    sudo install.sh --account {} --subscription {}",
        q(&a.slug),
        q(&a.label)
    ));
    p.push(format!(
        "    installer: {} files, sha256 of their list {}",
        a.installer.0, a.installer.1
    ));
    p.push(format!(
        "    undo: sudo /usr/local/libexec/derm/agent-user/uninstall.sh --account {}",
        q(&a.slug)
    ));
    if a.projects.is_empty() {
        p.push("  then, as you: each project you name with derm project add gets the account by access list (search on the folders above it that need it); derm project remove takes it back".into());
    } else {
        let f: Vec<String> = a.projects.iter().map(|f| f.display().to_string()).collect();
        p.push(format!(
            "  then, as you: these projects get the account by access list (search on the folders above each that need it): {}",
            f.join(", ")
        ));
    }
    p.push("  not run by derm init, yours to run as root (packaging/linux/agent-user/README.md, \"Agent accounts\"): root's copies of derm, derm-daemon and derm-audit-feed in /usr/local/bin; each harness installed as root; bubblewrap".into());
    p.push(format!(
        "  then sign a harness in: derm agents login <harness> --account {}",
        q(&a.slug)
    ));
    p.push("  an account runs Claude Code, Codex and Pi, which have derm's gate there; any other agent or command is refused on it, unless you start that one chat with derm run --ungated, which has no derm gate. Its chats need Linux 6.12 or newer with Landlock on (uname -r; landlock in /sys/kernel/security/lsm)".into());
    p
}

/// Why this process looks like it runs inside a `derm run` chat, or `None`
/// (the rule `derm setup` keeps in `setup/mod.rs`).
pub(crate) fn inside_a_chat(var: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<String> {
    for v in ["DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"] {
        if var(v).is_some_and(|x| !x.is_empty()) {
            return Some(format!("{v} is set, so this runs inside a derm run chat"));
        }
    }
    #[cfg(unix)]
    {
        let me = derm_core::platform::peer::me();
        if let Some(p) = derm_core::platform::peer::derm_run_ancestor(me) {
            return Some(format!("a derm run (pid {p}) started this"));
        }
    }
    None
}

fn table_rows() -> Vec<Value> {
    let t: Value =
        serde_json::from_str(crate::connect::presets::table_json()).unwrap_or(Value::Null);
    ["harnesses", "planned"]
        .iter()
        .flat_map(|l| {
            t.get(*l)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// One agent's gate, as `derm init` will handle it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Gate {
    /// Registered already.
    Registered,
    /// `derm connect <id> --gate --write` (a `derm hook` gate, or a plugin
    /// with `--packages` given).
    Connect(Vec<String>),
    /// Installed through the agent's own command (Claude Code's and Codex's
    /// plugins): the commands, for you to run; derm runs none of them.
    Own(Vec<String>),
    /// A plugin gate and no `--packages`: the line to run, shown.
    NeedsPackages(String),
    /// No derm gate is built for it.
    None,
}

fn gate_for(agent: &Value, packages: Option<&Path>) -> Gate {
    let id = s(agent, "id");
    if s(&agent["gate"], "status") != "built" {
        return Gate::None;
    }
    if s(agent, "registered") == "yes" {
        return Gate::Registered;
    }
    let table = crate::connect::gate::table().unwrap_or_default();
    let row = table.iter().find(|a| a.agent == id);
    let derm_hook = row
        .and_then(|r| r.command.as_deref())
        .is_some_and(|c| c.contains("{derm}"));
    let own: Option<Vec<String>> = row.and_then(|r| {
        r.steps.iter().find_map(|st| match st {
            // `{version}` as `derm connect` fills it (`connect/gate.rs`
            // `fill_text`): this derm's own version.
            crate::connect::gate::Step::Commands { commands, .. } => Some(
                commands
                    .iter()
                    .map(|c| c.replace("{version}", env!("CARGO_PKG_VERSION")))
                    .collect(),
            ),
            _ => None,
        })
    });
    let words = |extra: &[String]| -> Vec<String> {
        let mut v = vec![id.to_string(), "--gate".to_string()];
        v.extend(extra.iter().cloned());
        v.push("--write".into());
        v
    };
    if derm_hook {
        return Gate::Connect(words(&[]));
    }
    if let Some(commands) = own {
        return Gate::Own(commands);
    }
    let package = gate_package(id);
    match (packages, package) {
        (Some(p), Some(pkg)) => {
            let hook = p.join("packages").join(pkg).display().to_string();
            Gate::Connect(words(&["--hook".into(), hook]))
        }
        (None, Some(pkg)) => Gate::NeedsPackages(format!(
            "derm connect {id} --gate --hook <derm's source>/packages/{pkg} --write"
        )),
        (_, None) => Gate::None,
    }
}

/// The package folder that holds an agent's gate (`connect/gates.json`'s
/// `package`, without its npm scope).
fn gate_package(id: &str) -> Option<String> {
    let t: Value = serde_json::from_str(include_str!("../connect/gates.json")).ok()?;
    t.get("agents")?
        .as_array()?
        .iter()
        .find(|r| s(r, "agent") == id)
        .map(|r| s(r, "package").rsplit('/').next().unwrap_or("").to_string())
        .filter(|p| !p.is_empty())
}

/// How the Standard tier reaches an agent, from lane 6A's sandbox row
/// (`contracts/sandbox.md`): `derm run` delivers it, so `derm init` only says
/// how to start it.
fn standard_line(id: &str, rows: &[Value]) -> Option<String> {
    let row = rows.iter().find(|r| s(r, "id") == id)?;
    let sb = row.get("sandbox").filter(|v| v.is_object())?;
    match s(sb, "via") {
        "settings-flag" | "config-override" => Some(format!(
            "  {id}: start it with `derm run {id} --tier standard`: derm run gives {id} its own sandbox from your policy (a user settings file would not hold: a project file beats it)"
        )),
        "advisory" => Some(format!(
            "  {id}: the Standard tier is not held (a repository file can widen {id}'s sandbox); use the Whole tier, `derm run {id}`"
        )),
        _ => None,
    }
}

/// What an ask becomes with no daemon to answer it, by the preset row's
/// `ask` (note AZ B2).
fn ask_word(agent: &Value, own_prompt: bool) -> &'static str {
    match s(agent, "ask") {
        "own-prompt" if own_prompt => "an ask is the agent's own prompt",
        "own-prompt" | "approver-or-deny" => "an ask is a deny (no daemon to answer it)",
        _ => "what an ask becomes is not known",
    }
}

/// The policy `derm init` would write: the default preset's name, summary
/// and text, already read back by this derm's matcher.
#[cfg_attr(not(unix), allow(dead_code))]
struct PolicyPlan {
    name: String,
    summary: String,
    text: String,
}

impl PolicyPlan {
    /// Whether the open mode comes with it (`setup::presets::OPEN`).
    fn opens(&self) -> bool {
        self.name == "open"
    }
}

/// Why no policy is offered where none is written.
#[cfg(unix)]
const NO_POLICY: &str = "no preset could be read; with no policy every call asks";
/// `derm setup`, whose presets and private-file writes these are, is built
/// for Unix only (`main.rs`; its Windows form, ACLs through
/// `derm_core::platform`, is not built, docs/install/windows.md), and the
/// Windows gate takes a policy only when its access list lets no one else
/// write it (`gate/policy.rs` `policy_file_private`).
#[cfg(not(unix))]
const NO_POLICY: &str = "derm init writes no policy on Windows yet (derm setup's private files are Unix only); with no policy every call asks";

#[cfg(unix)]
fn default_preset() -> Option<PolicyPlan> {
    let p = crate::setup::presets::all()
        .ok()?
        .into_iter()
        .find(|p| p.default)?;
    let text = crate::setup::presets::policy_text(&p);
    // A policy this derm's matcher refuses would make every call ask.
    crate::setup::presets::matcher_reads(&text).ok()?;
    Some(PolicyPlan {
        name: p.name,
        summary: p.summary,
        text,
    })
}

#[cfg(not(unix))]
fn default_preset() -> Option<PolicyPlan> {
    None
}

/// The whole of `derm init` after its checks. Returns the exit code.
pub fn run(ctx: &mut Ctx) -> u8 {
    let installed: Vec<Value> = ctx
        .agents
        .iter()
        .filter(|a| a.get("onPath").is_some_and(|p| !p.is_null()))
        .cloned()
        .collect();
    let policy_path = ctx.home.join(".derm").join("policy.json");
    let have_policy = std::fs::symlink_metadata(&policy_path).is_ok();
    let preset = if have_policy { None } else { default_preset() };

    // The plan.
    let header = if ctx
        .account
        .as_ref()
        .is_some_and(|a| a.not_offered.is_none())
    {
        "derm init: the light tier (no daemon, no root), and an agent account (one root step, on its own yes)"
    } else {
        "derm init: the light tier (no daemon, no root)"
    };
    let mut plan = vec![header.to_string()];
    plan.push(String::new());
    plan.push("Policy:".into());
    match (&preset, have_policy) {
        (_, true) => plan.push(format!("  kept: {}", policy_path.display())),
        (Some(p), false) => plan.push(format!(
            "  {}: the {} preset ({})",
            policy_path.display(),
            p.name,
            p.summary
        )),
        (None, false) => plan.push(format!("  none written: {NO_POLICY}")),
    }
    // With a policy to be written, what holds once it is.
    let none = crate::gate::policy::no_policy_file(&ctx.home);
    let open =
        preset.as_ref().is_some_and(PolicyPlan::opens) || crate::gate::policy::is_open(&ctx.home);
    let own_prompt = if none && preset.is_some() {
        let mine = |uid: u32| derm_core::owner::owned_by_trusted(uid);
        crate::gate::policy::ask_fallback(&ctx.home, &mine)
            == derm_core::policy::AskFallback::Harness
    } else {
        crate::gate::policy::asks_go_to_the_harness(Some(&ctx.home))
    };
    for line in crate::gate::policy::policy_line(Some(&ctx.home)).lines() {
        plan.push(format!("  {line}"));
    }
    plan.push(format!(
        "  {}",
        crate::gate::policy::ask_fallback_line(own_prompt, none && preset.is_none())
    ));
    plan.push(String::new());
    let mut gates: Vec<(String, Gate)> = Vec::new();
    let mut not_covered: Vec<String> = Vec::new();
    if installed.is_empty() {
        plan.push("Agents: none derm knows was found on PATH.".into());
    } else {
        plan.push("Agents found on PATH:".into());
        for a in &installed {
            let id = s(a, "id").to_string();
            let gate = gate_for(a, ctx.packages.as_deref());
            let what = match &gate {
                Gate::Registered => "derm's gate registered".to_string(),
                Gate::Connect(args) => format!("derm connect {}", args.join(" ")),
                Gate::Own(commands) => format!(
                    "its plugin installs through its own command, which you run: {}",
                    commands.join(" && ")
                ),
                Gate::NeedsPackages(line) => {
                    format!("needs --packages, or run `{line}` yourself")
                }
                Gate::None => "no derm gate for it".to_string(),
            };
            let fail = if s(a, "failMode").starts_with("open") {
                "; its gate fails open"
            } else {
                ""
            };
            plan.push(format!(
                "  {:<14} {}: {what}; {}{fail}",
                id,
                s(a, "name"),
                ask_word(
                    a,
                    own_prompt && (!open || crate::gate::reach::shows_an_ask(&id))
                )
            ));
            // Note AZ, S1: these decide outside derm's Rust gate, so their
            // calls reach neither the light tier's log nor taint.
            if id == "amp" {
                not_covered.push(format!(
                    "  {id}: its plugin decides in TypeScript (no light-tier log, no taint)"
                ));
            }
            for p in (ctx.stale)(&id) {
                not_covered.push(format!("  {id}: {p}"));
            }
            gates.push((id, gate));
        }
    }
    if !not_covered.is_empty() {
        plan.push(String::new());
        plan.push("Not covered by the light tier:".into());
        plan.extend(not_covered);
    }
    let standard: Vec<String> = installed
        .iter()
        .filter_map(|a| standard_line(s(a, "id"), &ctx.rows))
        .collect();
    if !standard.is_empty() {
        plan.push(String::new());
        plan.push("The Standard tier (the agent's own sandbox from your policy), opt-in:".into());
        plan.extend(standard);
    }
    plan.push(String::new());
    plan.push(format!(
        "The log: with no daemon, each gate decision is a line in {}. The agent can write that file: an edited, dropped or reordered line shows (derm audit verify); a cut at the end or a whole rewrite shows only against an anchor (derm audit anchor). For the daemon, a boundary and the OS's own records, run derm setup.",
        locallog::folder(&ctx.home).join("<chat>.jsonl").display()
    ));
    if let Some(a) = &ctx.account {
        plan.extend(account_plan(a));
    }
    ctx.io.say(&plan.join("\n"));

    let todo = preset.is_some() || gates.iter().any(|(_, g)| matches!(g, Gate::Connect(_)));
    if ctx.dry_run {
        ctx.io
            .say("\nA dry run: nothing is asked and nothing is written.");
        return 0;
    }
    let light = light_tier(ctx, todo, preset, &gates, &policy_path);
    let account = account_run(ctx);
    worst(light, account)
}

/// The exit code of two steps: a failure (any code but 0 and
/// [`crate::project::PARTIAL`]) wins over a partial, and a partial over 0
/// (review L1, A2 round 5: `max` let a partial 3 hide a failure 1).
fn worst(a: u8, b: u8) -> u8 {
    let failed = |c: u8| c != 0 && c != crate::project::PARTIAL;
    match (failed(a), failed(b)) {
        (true, false) => a,
        (false, true) => b,
        _ => a.max(b),
    }
}

/// Step A4: the one question for the agent account, and on a yes the root
/// step and the grants. 0 when not offered or declined.
fn account_run(ctx: &mut Ctx) -> u8 {
    let Some(a) = ctx.account.as_mut() else {
        return 0;
    };
    if a.not_offered.is_some() {
        return 0;
    }
    // Fix 1a (review 2 M1): on macOS derm does not run the installer, so
    // the yes shows its line (`add --print`) and promises no sudo run.
    let q = if a.macos {
        format!(
            "\nShow the installer line for the agent account derm-{} (derm init does not run it on macOS; you run it with sudo)?",
            a.slug
        )
    } else {
        format!(
            "\nSet up the agent account derm-{} now (one sudo run, then your projects by access list)?",
            a.slug
        )
    };
    if !ctx.io.yes(&q) {
        ctx.io.say("No agent account was set up.");
        return 0;
    }
    let (slug, label) = (a.slug.clone(), a.label.clone());
    let code = (a.install)(&slug, &label);
    if a.macos {
        if code == 0 {
            ctx.io.say("derm init did not run the installer: the line above is yours to run, from derm's own installer folder.");
        } else {
            ctx.io.say(&format!(
                "The agent account step exited {code}; nothing was set up."
            ));
        }
    } else if code == crate::project::PARTIAL {
        ctx.io.say("The agent account is set up, but a project was given to it only in part (named above): derm project remove and derm project add give it again.");
    } else if code != 0 {
        ctx.io.say(&format!(
            "The agent account step exited {code}; the undo line above takes back what it made."
        ));
    }
    code
}

/// The light tier's writes after the plan: the policy and each gate.
fn light_tier(
    ctx: &mut Ctx,
    todo: bool,
    preset: Option<PolicyPlan>,
    gates: &[(String, Gate)],
    policy_path: &Path,
) -> u8 {
    if !todo {
        ctx.io.say("\nNothing to write.");
        return 0;
    }
    if !ctx
        .io
        .yes("\nGo ahead? derm connect asks again before each agent's write")
    {
        ctx.io.say("Nothing was written.");
        return 0;
    }

    let mut changed: Vec<String> = Vec::new();
    let mut problems = 0u8;
    let mut to_be_asked = false;
    if let Some(p) = preset {
        match crate::gate::policy::leave_open_mode(&ctx.home)
            .map(|said| changed.extend(said))
            .and_then(|()| write_new_private(policy_path, &p.text))
        {
            Ok(()) => {
                changed.push(format!("{}: the {} preset", policy_path.display(), p.name));
                if p.opens() {
                    match crate::gate::policy::begin_open_mode(&ctx.home) {
                        Ok(line) => {
                            changed.push(line);
                            to_be_asked = crate::gate::policy::no_asks_file(&ctx.home);
                        }
                        Err(e) => {
                            problems += 1;
                            ctx.io.say(&format!(
                                "The open mode is not on, so the policy asks about more: {e}"
                            ));
                        }
                    }
                }
            }
            Err(e) => {
                problems += 1;
                ctx.io.say(&format!("Policy not written: {e}"));
            }
        }
    }
    for (id, gate) in gates {
        let Gate::Connect(args) = gate else {
            continue;
        };
        match (ctx.connect)(args) {
            0 => changed.push(format!("{id}: derm's gate, through derm connect")),
            c => ctx.io.say(&format!(
                "  derm connect {id} --gate exited {c}; nothing more was done for it."
            )),
        }
    }
    if changed.is_empty() {
        ctx.io.say("\nNothing was written.");
    } else {
        let lines: Vec<String> = changed.iter().map(|c| format!("  {c}")).collect();
        ctx.io.say(&format!("\nWritten:\n{}", lines.join("\n")));
    }
    if to_be_asked {
        ctx.io.say("\nWhat the open preset asks about is refused while no approver is open: run `derm setup` to be asked in the agent's own prompt.");
    }
    if problems > 0 {
        1
    } else {
        0
    }
}

/// Writes `text` to `path`, which must not exist yet, 0600, in a `~/.derm`
/// of yours that no one else can write (made 0700). Never over a file and
/// never through a link.
#[cfg(unix)]
fn write_new_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let dir = path.parent().ok_or("no folder")?;
    own_derm_folder(dir)?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(unix)]
fn own_derm_folder(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let made = match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !m.file_type().is_dir() {
        return Err(format!(
            "{} is not a folder (a link is refused)",
            dir.display()
        ));
    }
    if m.uid() != derm_core::platform::effective_user() {
        return Err(format!("{} belongs to another user", dir.display()));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} can be written by others; fix it with chmod 700 first",
            dir.display()
        ));
    }
    if made || m.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_new_private(path: &Path, _text: &str) -> Result<(), String> {
    Err(format!("{}: {NO_POLICY}", path.display()))
}
