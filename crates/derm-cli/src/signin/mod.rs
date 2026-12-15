//! Sign-in modes (step S, `plans/toolkit_agent_accounts_plan.md` 3.5; Tony's
//! calls 22 to 35; note CF): every sign-in derm routes is in `ask` or `auto`
//! mode, set per service and per secret in `~/.derm/settings.json`'s
//! `signin` (S1), read by `derm run` at a chat's start (S2, S4) and on its
//! renewal routes (S3), and by `derm agents status` (S6).
//!
//! ```text
//! derm signin mode <claude-code|codex|pi> <ask|auto|default>
//! derm signin mode secret <id> <ask|auto|default>
//! derm signin show
//! ```
//!
//! `mode` refuses inside a chat, as `derm setup` does (case 147): a chat
//! token in the environment, or a `derm run` among this process's ancestors.
//! The presets deny it too (`library/presets/*`). Neither holds against a
//! program running as the person, and `derm status` says so (case 89, review
//! SR-5).
//!
//! Call 25's default, for a service or secret the file does not name: `auto`
//! for a chat the person starts at a terminal; `ask` for a chat started with
//! no terminal (a script, a scheduled run) or from inside another chat (an
//! agent starting it), and for a renewal in such a chat. The default is a
//! convenience, not a boundary, and a mode that is set does not hold against
//! a program running as the person either: it can change what derm reads.

#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use derm_tap::settings::{Mode, SignIn};
use serde_json::{json, Value};

#[cfg(test)]
mod tests;

#[cfg_attr(not(unix), allow(dead_code))] // used by the Unix-only command and ask
pub const USAGE: &str = "usage: derm signin <mode|show> ...
  derm signin mode <claude-code|codex|pi> <ask|auto|default>
  derm signin mode secret <id> <ask|auto|default>
  derm signin show

  ask: a chat that uses the sign-in waits for the daemon approver's yes
  before it starts (and before each renewal, where derm is on the route and
  the harness keeps its sign-in through a refused renewal); no answer in
  time is a no that leaves the mode and the sign-in as they are.
  auto: no ask. default: take the key out, so the default applies (auto at
  a terminal, ask with no terminal or from inside a chat).";

/// How much sooner a renewal's ask ends at the daemon than derm run's own
/// answer-by (review SR-8).
pub const RENEWAL_MARGIN: Duration = Duration::from_secs(2);

/// How long a chat's start waits for the approver (Tony's call 28).
pub const START_TIMEOUT: Duration = Duration::from_secs(120);

/// The service a harness's chats sign in with, when derm routes one: the
/// harness subscriptions (call 22). `None` for every other harness.
pub fn service_of(harness: &str) -> Option<&'static str> {
    derm_tap::settings::SIGNIN_SERVICES
        .iter()
        .find(|s| **s == harness)
        .copied()
}

/// Why a mode is what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The settings file names it.
    Set,
    /// Call 25's default for a chat started at a terminal.
    AtTerminal,
    /// Call 25's default for a chat started with no terminal.
    NoTerminal,
    /// Call 25's default for a chat started from inside another chat.
    FromAChat,
}

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Why::Set => "set",
            Why::AtTerminal => "default at a terminal",
            Why::NoTerminal => "default with no terminal",
            Why::FromAChat => "default for a chat started from inside a chat",
        }
    }
}

/// A mode and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub mode: Mode,
    pub why: Why,
}

/// Call 25: the mode set, else `ask` from inside a chat or with no
/// terminal, else `auto`.
pub fn resolve(set: Option<Mode>, terminal: bool, in_chat: bool) -> Resolved {
    match set {
        Some(mode) => Resolved {
            mode,
            why: Why::Set,
        },
        None if in_chat => Resolved {
            mode: Mode::Ask,
            why: Why::FromAChat,
        },
        None if !terminal => Resolved {
            mode: Mode::Ask,
            why: Why::NoTerminal,
        },
        None => Resolved {
            mode: Mode::Auto,
            why: Why::AtTerminal,
        },
    }
}

/// `signin` from the person's settings, read as every reader reads the file
/// (`derm_tap::settings::load`): a file refused there names no mode, and the
/// warning says why.
pub fn load(home: &Path) -> (SignIn, Option<String>) {
    let (s, warn) = derm_tap::settings::load(&settings_path(home));
    (s.signin, warn)
}

pub fn settings_path(home: &Path) -> PathBuf {
    home.join(".derm").join("settings.json")
}

/// Whether derm asks at a renewal of this service's sign-in, where derm is
/// on the route: only for a harness a box run showed keeps its store when
/// derm refuses or holds its renewal (Tony's call 31; S-B1). `Err` says why
/// not, for the start line.
///
/// - Claude Code 2.1.322: S-B1 on the box (`acctP_box_test2.md`, steps 2a,
///   2b and 5): a refused and a held renewal left the store's size, inode,
///   mtime, token lengths and `expiresAt` unchanged, and the next chat
///   renewed. V.
/// - Codex 0.167.2: S box test's step 8 (`acctS_box_test.md`, S-B1's Codex
///   half, on a made-up expired access token with the real refresh token): a
///   refused and a held renewal, TUI and `exec`, left the store unchanged,
///   and the next chat through derm renewed it. V (P2 integration builds it,
///   call 31).
/// - Pi 1.6.0: no agent account signs Pi in to a subscription (plan call
///   13), so no box run; not shown.
pub fn renewal_ask_built(service: &str) -> Result<(), &'static str> {
    match service {
        "claude-code" => Ok(()),
        "codex" => Ok(()),
        "pi" => Err("Pi was not run on an agent account (no account signs Pi in to a subscription), so its renewals run in auto mode"),
        _ => Err("derm routes no renewal for this harness"),
    }
}

/// G2b PA-12f (locked 14 Dec 2026): what PR-10, a real renewal inside a
/// macOS account chat on the Mac, showed for a harness's sign-in
/// (`docs/lane_3_g2b_design.md` 3.4 and PR-10). macOS keeps Claude Code's
/// sign-in in the keychain, which fails inside a chat (PR-8), with a file
/// fallback whose landing in the store only a real renewal shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// `Kept` and `Lost` are the rows PR-10's outcome writes; until it runs only
// the tests build them.
#[cfg_attr(not(test), allow(dead_code))]
pub enum MacChatRenewal {
    /// PR-10 has not run for it. PA-12f is not in force, so PR-10 can run
    /// a renewal on the eval's commit; a harness in this state does not
    /// lift on macOS (acceptance lines 4 and 6; L-E's table).
    NotRun,
    /// PR-10 showed the renewal lands in the store.
    Kept,
    /// PR-10 showed it does not: PA-12f is in force.
    Lost,
}

/// PR-10's outcome per harness. Nothing has run yet: the Mac runner's end
/// eval does (design section 7, line 8). A PR-10 failure changes the
/// harness's row to [`MacChatRenewal::Lost`], which is PA-12f in force.
pub fn mac_chat_renewal(service: &str) -> MacChatRenewal {
    match service {
        "claude-code" | "codex" => MacChatRenewal::NotRun,
        _ => MacChatRenewal::NotRun,
    }
}

/// PA-12f's line for a macOS account chat (`mac_slug`, the account's slug;
/// `None` for any other chat), when PR-10 showed its harness's renewal lost
/// there: each renewal through the chat's tunnel is refused, with no card,
/// and the person renews with `derm agents login`. `None` otherwise.
pub fn pa_12f(service: &str, mac_slug: Option<&str>) -> Option<String> {
    pa_12f_with(mac_chat_renewal(service), service, mac_slug)
}

/// [`pa_12f`] with PR-10's outcome given.
pub fn pa_12f_with(state: MacChatRenewal, service: &str, mac_slug: Option<&str>) -> Option<String> {
    let slug = mac_slug?;
    if state != MacChatRenewal::Lost || crate::run::harness::sign_in_hosts(service).is_empty() {
        return None;
    }
    Some(format!(
        "renewals of the {service} sign-in inside a macOS account chat are refused, since one here does not keep the sign-in; renew with `derm agents login` (derm agents login {service} --account {slug})"
    ))
}

/// How long derm may take to answer a held renewal before the harness gives
/// up on it, with room for the request's own round trip (note CF section 4:
/// Claude Code 2.1.322 waits 30 s per attempt, `fn(30000, ...)` in its
/// refresh `Fpe`, then tries again about every 32 s). A yes after this
/// point refuses that attempt: forwarding a request the harness is about to
/// abandon is how a rotated refresh token is lost (BT-8's class).
///
/// Codex 0.167.2 waits 45 s for a refresh's reply (`login/src/auth/
/// manager.rs:1774-1789`), but a refresh at its start runs inside the cloud
/// config bundle's 20 s wait (`AuthManager::auth` refreshes proactively,
/// `manager.rs:2603-2617`, and the bundle loader calls it, `cloud-config/
/// src/chatgpt.rs:33-45`, under `CLOUD_CONFIG_BUNDLE_TIMEOUT`, `service.rs:
/// 35, 130-153`; S box test step 8: a held renewal ended at 19.99 s and
/// 20.0 s). The 20 s starts before the refresh, which is the first step
/// inside it (`service.rs:130-153`); review P2R-10: 10 s leaves 10 s for
/// what comes before it, derm's forward and the refresh's round trip.
pub fn answer_by(service: &str) -> Option<Duration> {
    match service {
        "claude-code" => Some(Duration::from_secs(20)),
        "codex" => Some(Duration::from_secs(10)),
        _ => None,
    }
}

/// Why this process looks like it runs inside a chat (case 147's rule, as
/// `derm setup`, `derm secret` and `derm agents` read it), or `None`.
pub fn inside_a_chat() -> Option<String> {
    for v in ["DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"] {
        if std::env::var_os(v).is_some_and(|x| !x.is_empty()) {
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

/// What a chat's start asks about: its service's sign-in, its secrets, or
/// both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartAsk {
    pub service: Option<String>,
    /// The agent account (`derm-<slug>`), for an account chat.
    pub account: Option<String>,
    pub secrets: Vec<String>,
}

impl StartAsk {
    pub fn is_empty(&self) -> bool {
        self.service.is_none() && self.secrets.is_empty()
    }

    /// The words a line uses for what is asked about.
    pub fn what(&self) -> String {
        let mut parts = Vec::new();
        if let Some(s) = &self.service {
            parts.push(match &self.account {
                Some(a) => format!("the {s} sign-in of {a}"),
                None => format!("the {s} sign-in"),
            });
        }
        if !self.secrets.is_empty() {
            parts.push(format!(
                "the secret{} {}",
                if self.secrets.len() == 1 { "" } else { "s" },
                self.secrets.join(", ")
            ));
        }
        parts.join(" and ")
    }
}

/// When derm asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Start,
    Renewal,
}

impl At {
    pub fn as_str(self) -> &'static str {
        match self {
            At::Start => "start",
            At::Renewal => "renewal",
        }
    }
}

/// The `signin.ask` line `derm run` sends the daemon (daemon scope only;
/// `contracts/daemon-protocol.md` section 7).
pub fn ask_line(chat: &str, harness: &str, ask: &StartAsk, at: At, timeout: Duration) -> Value {
    json!({
        "op": "signin.ask",
        "chat": chat,
        "harness": harness,
        "service": ask.service,
        "account": ask.account,
        "secrets": ask.secrets,
        "at": at.as_str(),
        // Review SR-8: a renewal's ask ends at the daemon RENEWAL_MARGIN
        // before derm run's own answer-by, which counts from before the
        // connect and the hello, so a yes the daemon records is one derm run
        // takes (a connect and hello slower than that still refuses the
        // attempt; the record then says yes, and `signin.connect` refused).
        "timeoutSeconds": match at {
            At::Start => timeout.as_secs(),
            At::Renewal => timeout.saturating_sub(RENEWAL_MARGIN).as_secs(),
        }
        .clamp(1, START_TIMEOUT.as_secs()),
    })
}

/// The daemon's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub yes: bool,
    /// `approver`, `timeout`, `none` (no approver, or the quiet window).
    pub by: String,
    /// The quiet window refused it with no card (call 30).
    pub quiet: bool,
}

/// Asks the daemon and waits at most `limit` past `timeout` for its reply.
/// Any failure is a no: an ask nobody answers is a deny (call 29).
#[cfg(unix)]
pub fn ask_daemon(
    socket: &Path,
    daemon_token: &str,
    line: &Value,
    timeout: Duration,
) -> Result<Answer, String> {
    use derm_audit_linux::client::Client;
    let (mut c, hello) = Client::connect_timeout(
        socket,
        daemon_token,
        "derm run (sign-in ask)",
        timeout + Duration::from_secs(5),
    )
    .map_err(|e| e.to_string())?;
    if hello.scope != "daemon" {
        return Err("the daemon's token gave chat scope, not daemon scope".into());
    }
    let reply = c.request(line).map_err(|e| e.to_string())?;
    Ok(answer_of(&reply))
}

#[cfg(not(unix))]
pub fn ask_daemon(_: &Path, _: &str, _: &Value, _: Duration) -> Result<Answer, String> {
    Err("sign-in asks are not built here".into())
}

/// The answer in a `signin.ask` reply.
#[cfg_attr(not(unix), allow(dead_code))] // used by the Unix-only command and ask
pub fn answer_of(reply: &Value) -> Answer {
    Answer {
        yes: reply.get("answer").and_then(Value::as_str) == Some("yes"),
        by: reply
            .get("by")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string(),
        quiet: reply
            .get("result")
            .and_then(|r| r.get("quiet"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }
}

/// The line a refused start prints, and the record's reason: what was
/// asked, why no, and that nothing changed (call 29).
pub fn refused_line(ask: &StartAsk, why: &str) -> String {
    format!(
        "derm run: {} {} in ask mode and {why}; the chat does not start. The mode stays as set and the sign-in is not touched (`derm signin mode` changes the mode)",
        ask.what(),
        // S box test Look out for 17: one sign-in (of an account or not) or
        // one secret is one thing.
        if usize::from(ask.service.is_some()) + ask.secrets.len() > 1 {
            "are"
        } else {
            "is"
        }
    )
}

pub fn main(args: &[String]) -> u8 {
    let home = derm_core::runtime::home_dir().unwrap_or_default();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    run(&home, inside_a_chat(), args, &mut out, &mut err)
}

#[cfg(unix)]
pub(crate) fn run(
    home: &Path,
    in_chat: Option<String>,
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match args.first().map(String::as_str) {
        Some("mode") => set_mode(home, in_chat, &args[1..], out, err),
        Some("show") if args.len() == 1 => show(home, out, err),
        _ => {
            let _ = writeln!(err, "{USAGE}");
            2
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn run(
    _: &Path,
    _: Option<String>,
    _: &[String],
    _: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    let _ = writeln!(
        err,
        "derm signin: not built for Windows yet (it writes ~/.derm/settings.json as derm setup does)"
    );
    2
}

/// What `mode` changes: a service, or a secret by id.
#[cfg_attr(not(unix), allow(dead_code))] // used by the Unix-only command and ask
#[derive(Debug, PartialEq, Eq)]
enum Target {
    Service(String),
    Secret(String),
}

#[cfg(unix)]
fn set_mode(
    home: &Path,
    in_chat: Option<String>,
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let (target, word) = match args {
        [s, w] if s != "secret" => (Target::Service(s.clone()), w),
        [k, id, w] if k == "secret" => (Target::Secret(id.clone()), w),
        _ => {
            let _ = writeln!(err, "{USAGE}");
            return 2;
        }
    };
    match &target {
        Target::Service(s) if service_of(s).is_none() => {
            let _ = writeln!(
                err,
                "derm signin: {} is not a sign-in derm routes (claude-code, codex, pi, or secret <id>)",
                shown(s)
            );
            return 2;
        }
        Target::Secret(id) if !derm_tap::settings::secret_id_ok(id) => {
            let _ = writeln!(
                err,
                "derm signin: {} is not a secret id (a-z, 0-9 and -, starting with a letter, at most 32)",
                shown(id)
            );
            return 2;
        }
        _ => {}
    }
    let mode = match word.as_str() {
        "default" => None,
        w => match Mode::from_word(w) {
            Some(m) => Some(m),
            None => {
                let _ = writeln!(
                    err,
                    "derm signin: the mode is ask, auto or default, not {}",
                    shown(w)
                );
                return 2;
            }
        },
    };
    // Case 147: an agent may not change what asks it.
    if let Some(why) = in_chat {
        let _ = writeln!(
            err,
            "derm signin: refused: {why}; set a sign-in's mode from your own terminal"
        );
        return 1;
    }
    let path = settings_path(home);
    let old = match crate::setup::settings::read(&path) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(
                err,
                "derm signin: {}: {e}; fix the file (or move it away) first, nothing was written",
                path.display()
            );
            return 1;
        }
    };
    let mut doc = crate::setup::settings::start(old);
    let section = doc
        .entry("signin".to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let Some(signin) = section.as_object_mut() else {
        let _ = writeln!(err, "derm signin: signin in the file is not an object");
        return 1;
    };
    let name = match &target {
        Target::Service(s) => {
            match mode {
                Some(m) => {
                    signin.insert(s.clone(), json!(m.as_str()));
                }
                None => {
                    signin.remove(s);
                }
            }
            s.clone()
        }
        Target::Secret(id) => {
            let secrets = signin
                .entry("secrets".to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let Some(secrets) = secrets.as_object_mut() else {
                let _ = writeln!(err, "derm signin: signin.secrets is not an object");
                return 1;
            };
            match mode {
                Some(m) => {
                    secrets.insert(id.clone(), json!(m.as_str()));
                }
                None => {
                    secrets.remove(id);
                }
            }
            if secrets.is_empty() {
                signin.remove("secrets");
            }
            format!("secret {id}")
        }
    };
    if signin.is_empty() {
        doc.remove("signin");
    }
    let text = crate::setup::settings::text(&doc);
    if let Err(e) = crate::setup::settings::problem(&text) {
        let _ = writeln!(
            err,
            "derm signin: the file would not follow the schema ({e}); nothing was written"
        );
        return 1;
    }
    if let Err(e) = crate::setup::files::replace_private(&path, &text) {
        let _ = writeln!(err, "derm signin: {}: {e}", path.display());
        return 1;
    }
    let _ = writeln!(
        out,
        "{name}: {}",
        match mode {
            Some(m) => format!("{} (set in {})", m.as_str(), path.display()),
            None => "the default (auto at a terminal, ask with no terminal or from inside a chat)"
                .to_string(),
        }
    );
    0
}

#[cfg(unix)]
fn show(home: &Path, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let (s, warn) = load(home);
    if let Some(w) = warn {
        let _ = writeln!(err, "derm signin: {w}");
    }
    for line in mode_lines(&s) {
        let _ = writeln!(out, "{line}");
    }
    0
}

/// One line per service and per named secret: its mode as set, or the
/// default. What `derm signin show` and `derm status` print.
#[cfg_attr(not(unix), allow(dead_code))] // used by the Unix-only command and ask
pub fn mode_lines(s: &SignIn) -> Vec<String> {
    let mut v: Vec<String> = derm_tap::settings::SIGNIN_SERVICES
        .iter()
        .map(|id| match s.service(id) {
            Some(m) => format!("{id}: {} (set)", m.as_str()),
            None => format!(
                "{id}: default (auto at a terminal, ask with no terminal or from inside a chat)"
            ),
        })
        .collect();
    for (id, m) in &s.secrets {
        v.push(format!("secret {id}: {} (set)", m.as_str()));
    }
    v
}

/// A word from the command line as a line may show it.
#[cfg_attr(not(unix), allow(dead_code))] // used by the Unix-only command and ask
fn shown(s: &str) -> String {
    s.chars()
        .take(40)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}
