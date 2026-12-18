//! `derm run`'s macOS arm for an agent account's chat (request P3B-R4;
//! contract C1, C2 (5), C5, C7, C11; part 4a). [`chat_account`] decides the
//! account from C1 before the export and the gate; [`wrap`] builds the
//! I-3 start ([`super::chat::prepare`]) and rewrites the launch to the
//! helper's line; [`confirm_started`] runs RCHK4-2 after `run.start` and
//! lets the account's lock go (C2 (5)); [`finish`] removes the plan file,
//! runs C2 (6)'s end-of-chat sweep when the account is idle (P3B-R1) and
//! lets the lock go at the chat's end.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

use super::chat::{self, ChatStart, Prepared, RealSeam};
use super::lock::AccountLock;
use super::{launch, LaunchSpec, ProfileArgs};
use crate::run::plan::Plan;
use crate::run::user::accounts::{self, Account};

/// The root helper (C5, C6).
pub(crate) const HELPER: &str = crate::agents::macos::install::apply::HELPER;
/// derm's root copy (C6), which an account chat's Claude Code gate names:
/// the account cannot run the person's own build (box research BR-2).
pub(crate) const ROOT_DERM: &str = "/usr/local/lib/derm/bin/derm";
/// How long [`confirm_started`] waits to see an idle start's helper past
/// its sweep before it keeps the lock for the chat's life (fail safe).
const DROP_WAIT: Duration = Duration::from_secs(15);

/// The account a chat runs as on macOS: `--account`, else `agents.default`,
/// else none when C1 names no account (or is not there), else a refusal.
/// `None` under a boundary and with `DERM_RUN_AS=you`, which beside a named
/// `--account` is refused first, in Linux's words, in every build (C34 (a);
/// G2b L-E fix 2, N-1: a lifted build would otherwise run that chat as the
/// person). C1 is read with its trust checks (root's, every folder from `/`
/// root's, no link).
pub(crate) fn chat_account(
    boundary: &str,
    flag: Option<&str>,
    home: &str,
    run_as_you: bool,
) -> Result<Option<Account>, (u8, String)> {
    if let (true, Some(slug)) = (run_as_you, flag) {
        return Err(crate::run::user::run_as_you_beside(slug));
    }
    if boundary != "none" || run_as_you {
        return Ok(None);
    }
    use crate::agents::macos::install::{agents_path, Os};
    let file = Path::new(agents_path(Os::MacOs));
    if !crate::agents::macos::off::THIS.any() {
        let accounts = match std::fs::symlink_metadata(file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            _ => accounts::load_registry(file, Path::new("/"), 0, Os::MacOs)
                .map(|r| r.accounts.len()),
        };
        let (default, unread) =
            accounts::default_from(&Path::new(home).join(".derm").join("settings.json"));
        return crate::agents::macos::off::chat(
            flag.or(default.as_deref()),
            unread.as_deref(),
            accounts.as_ref().map(|n| *n).map_err(|e| e.as_str()),
        )
        .map(|()| None)
        .map_err(|e| (1, e));
    }
    let found = match std::fs::symlink_metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        _ => accounts::load_registry(file, Path::new("/"), 0, Os::MacOs)
            .map_err(|why| {
                (
                    1,
                    format!("{why}; not starting the harness (a chat does not run as you because the agent accounts file is unreadable)"),
                )
            })?
            .accounts,
    };
    let settings = Path::new(home).join(".derm").join("settings.json");
    let (default, warn) = accounts::default_from(&settings);
    if let Some(w) = warn {
        eprintln!("derm run: {w}");
    }
    decide(&found, flag, default.as_deref())
}

/// [`chat_account`]'s choice, as Linux's `decide_account` makes it.
pub(crate) fn decide(
    found: &[Account],
    flag: Option<&str>,
    default: Option<&str>,
) -> Result<Option<Account>, (u8, String)> {
    if found.is_empty() && flag.is_none() && default.is_none() {
        return Ok(None);
    }
    accounts::choose(found, flag, default)
        .map(|a| a.cloned())
        .map_err(|e| (1, format!("{e}; not starting the harness")))
}

/// `<home>/chats/<chat>` (C5, C7).
pub(crate) fn chat_dir(home: &str, chat: &str) -> String {
    format!("{home}/chats/{chat}")
}

/// The path `derm run` names in Claude Code's export `--settings` as its
/// `otelHeadersHelper`: the script the helper writes in the chat's own
/// folder (contract C5).
pub(crate) fn otel_helper(home: &str, chat: &str) -> String {
    format!("{}/{}", chat_dir(home, chat), launch::OTEL_HELPER_FILE)
}

/// The loopback ports the plan's values name (`http://127.0.0.1:<p>`,
/// `localhost:<p>`, `[::1]:<p>`): the chat's own derm-egress and tunnel
/// ports and the daemon's tap and OTLP ports, which C7's profile admits
/// one by one (B-C4 (c)). Sorted, once each.
pub(crate) fn loopback_ports(env: &[(String, String)]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for (_, v) in env {
        for host in ["127.0.0.1:", "localhost:", "[::1]:"] {
            let mut rest = v.as_str();
            while let Some(i) = rest.find(host) {
                let after = &rest[i + host.len()..];
                let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(p) = digits.parse::<u16>() {
                    if p != 0 && !out.contains(&p) {
                        out.push(p);
                    }
                }
                rest = after;
            }
        }
    }
    out.sort_unstable();
    out
}

/// The C6 program and store id of the plan's harness (`DERM_HARNESS`).
fn harness_of(launch: &Plan) -> Result<(&'static str, &'static str), String> {
    let id = launch
        .env_set
        .iter()
        .find(|(k, _)| k == "DERM_HARNESS")
        .map(|(_, v)| v.as_str())
        .unwrap_or("other");
    launch::HARNESSES
        .iter()
        .find(|(_, hid, _)| *hid == id)
        .map(|(p, hid, _)| (*p, *hid))
        .ok_or_else(|| {
            format!(
                "derm run: {id} has no root-owned install for a macOS agent account (contract C6: \
                 claude-code, codex, pi)"
            )
        })
}

/// What a macOS account chat is not ready for (M1-4's review), in a test
/// build: [`ready_in`] with the test build's table.
#[cfg(test)]
fn ready(
    id: &str,
    plan_env: &[(String, String)],
    route: &[(String, String)],
) -> Result<(), String> {
    use crate::agents::macos::off::Build;
    ready_in(
        &Build {
            test: true,
            lifted: &[],
        },
        id,
        plan_env,
        route,
    )
}

/// What a macOS account chat is not ready for in build `b` (M1-4's review;
/// G2b PA-13). M15R-1: a harness `b` does not open, by its readiness table
/// (`off::GATED`, an allowlist: a harness with no derm gate there refuses in
/// every build, and `--ungated` does not open one here; and a default build
/// opens only the stages it lifts). M15R-2: a proxy in the plan; the broker
/// does not know a macOS account, so its derm-egress would admit every host
/// past pf. `route`: the chat's own sign-in route's variables (G2b PA-10),
/// the only proxy it may hold.
pub(crate) fn ready_in(
    b: &crate::agents::macos::off::Build<'_>,
    id: &str,
    plan_env: &[(String, String)],
    route: &[(String, String)],
) -> Result<(), String> {
    if !b.opens(id) {
        return Err(format!("derm run: {}", b.not_ready(id)));
    }
    proxy_ready(plan_env, route)
}

/// G2b PA-10: the only proxy a macOS account chat may hold is its own
/// sign-in route (`route`, [`sign_in_into`]'s four variables, exactly as
/// `derm run` made them). Any other name ending `_proxy` refuses (the
/// broker's derm-egress, `ALL_PROXY`, `NODE_USE_ENV_PROXY`, another value
/// beside the route's), and a `no_proxy` the route sets refuses with any
/// other value; with no route, `no_proxy` alone passes, as before.
fn proxy_ready(plan_env: &[(String, String)], route: &[(String, String)]) -> Result<(), String> {
    let proxy = plan_env.iter().find(|(n, v)| {
        let lower = n.to_ascii_lowercase();
        if !lower.ends_with("_proxy") {
            return false;
        }
        let routed = route.iter().any(|(rn, rv)| rn == n && rv == v);
        if lower == "no_proxy" {
            return !routed && route.iter().any(|(rn, _)| rn == n);
        }
        !routed
    });
    if let Some((n, _)) = proxy {
        return Err(format!(
            "derm run: macOS account chats are not ready for derm's secrets proxy ({n}): it would \
             let the account reach every host, and a macOS account chat's only proxy is its own \
             sign-in tunnel. They are ready on Linux; here, start the chat with --tier whole, \
             which takes no secrets"
        ));
    }
    Ok(())
}

/// G2b PA-1 (design section 3.1; contract line 1): why a macOS account chat
/// of `id` that the person's own `words` start is one a program drives, or
/// opens to one, and so does not start, read as Linux reads it
/// (`chat::driven_by_program`): Codex's driver words (C47), Claude Code's
/// Remote Control words, then its stream input (C48). Every word is read,
/// past a `--` too (G4's `7f59005b`). macOS has no carrier for a driven
/// Claude Code chat (design section 5), so C48 refuses it outright, with
/// Linux's reason.
fn driven_refusal(id: &str, words: &[String]) -> Result<(), String> {
    use crate::run::own_driven::{claude_driven, claude_rc_word};
    use crate::run::user::driven::{no_codex_driver, no_remote_control, CLAUDE_DRIVEN};
    match id {
        "codex" => match crate::run::user::codex_words::driver_word(words) {
            Some(w) => Err(no_codex_driver(w)),
            None => Ok(()),
        },
        "claude-code" => {
            if let Some(w) = claude_rc_word(words) {
                return Err(no_remote_control(w));
            }
            if claude_driven(words) {
                return Err(CLAUDE_DRIVEN.to_string());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// What `derm run` keeps of a started account chat until its end.
struct Held {
    prepared: Prepared<AccountLock>,
    state: PathBuf,
    socket: PathBuf,
    daemon_token: String,
    account: String,
    uid: u32,
    chat: String,
}

static HELD: Mutex<Option<Held>> = Mutex::new(None);

/// The daemon's `report.running`, with the daemon's token (C2 (5)).
fn read_running(socket: &Path, token: &str) -> Result<Vec<Value>, String> {
    let reply = derm_audit_linux::client::Client::connect(socket, token, "derm run")
        .map_err(|e| e.to_string())
        .and_then(|(mut c, _)| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            c.request(&json!({"op": "report", "since": now.saturating_sub(60_000), "until": now}))
                .map_err(|e| e.to_string())
        });
    chat::running_of(reply)
}

/// What [`wrap`] reads from `run_io`.
pub(crate) struct Wrap<'a> {
    pub account: &'a Account,
    pub chat: &'a str,
    /// The chat's project id (C2 (5)); `None` refuses.
    pub project: Option<&'a str>,
    /// The person's home, for `~/.derm` (locks and plans).
    pub person_home: &'a str,
    pub daemon_socket: Option<&'a str>,
    /// The daemon's own token, for `report` (C2 (5)).
    pub daemon_token: Option<&'a str>,
    /// The chat token, to the helper in the plan file only.
    pub chat_token: Option<&'a str>,
    /// The person's policy file, copied into the chat's bridge (G2a line 6).
    pub policy: &'a str,
    /// `askFallback: "harness"` counts for the person (`run::user::bridge`).
    pub own_prompt: bool,
    /// The harness's own words as the person gave them (G2b PA-1).
    pub words: &'a [String],
    /// G2b: where the harness's own words start in the launch's arguments
    /// (`run::words_at`), so derm's Codex words go before them.
    pub harness_args_at: Option<usize>,
    /// Where the chat's sign-in tunnel posts its records, as source `run`
    /// (Tony's call 3b); `None` with no daemon.
    pub sign_in_sink: Option<derm_egress::Sink>,
    /// Step S3: the renewal ask the chat's tunnel holds a CONNECT for.
    pub renewal: Option<crate::agents::tunnel::RenewalGate>,
    /// G2b PA-13: the build whose readiness table the start is held to
    /// (`off::THIS` in `derm run`; a test makes the others).
    pub build: crate::agents::macos::off::Build<'a>,
}

/// G2b PA-10: a macOS account chat's sign-in route, its own per-chat tunnel
/// only (`run::user::sign_in`, case 283's). Opens the tunnel for the plan's
/// harness and puts its four variables in the plan; `None` for a harness
/// with no sign-in host. A plan that already holds any other proxy is
/// refused (the broker's derm-egress, a person's own): `ready` admits the
/// route's own variables and nothing else.
pub(crate) fn sign_in_into(
    launch: &mut Plan,
    store_id: &str,
    person_env: &dyn Fn(&str) -> Option<String>,
    record: Option<crate::agents::tunnel::Recorder>,
    renewal: Option<crate::agents::tunnel::RenewalGate>,
) -> Result<Option<crate::run::user::sign_in::SignInRoute>, String> {
    proxy_ready(&launch.env_set, &[])?;
    let Some(route) = crate::run::user::sign_in::sign_in_route(
        store_id,
        &launch.env_set,
        person_env,
        record,
        renewal,
    )?
    else {
        return Ok(None);
    };
    let mut env = launch.env_set.clone();
    env.extend(route.env.iter().cloned());
    proxy_ready(&env, &route.env)?;
    launch.env_set = env;
    Ok(Some(route))
}

/// G2a line 6 (U6): what the chat's bridge changes in the plan. The daemon
/// socket the chat is given is the bridge's; Claude Code's hooks name the
/// bridge folder (`--bridge`); and what the hook reads in the folder is the
/// plan's variables with `HOME` the project home (PC-1; item 3). Returns
/// those variables, for [`crate::run::user::bridge::Bridge::give`].
pub(crate) fn wire_bridge(
    launch: &mut Plan,
    store_id: &str,
    bridge_dir: &str,
    bridge_socket: &str,
    project_home: &str,
) -> Result<Vec<(String, String)>, String> {
    launch.env_set.retain(|(k, _)| k != "DERM_DAEMON_SOCKET");
    launch
        .env_set
        .push(("DERM_DAEMON_SOCKET".to_string(), bridge_socket.to_string()));
    if store_id == "claude-code" {
        crate::run::claude_gate::name_bridge(&mut launch.args, bridge_dir)?;
    }
    let mut vars = launch.env_set.clone();
    vars.push((
        crate::gate::given::STARTED_HOME.to_string(),
        project_home.to_string(),
    ));
    Ok(vars)
}

/// `wrap`'s refusal: exit 1, and `why` with the one tail every refusal of
/// a chat start ends with. A `why` given here does not carry the tail
/// itself (L-F fix round 5, round 3 review L-4).
pub(crate) fn not_starting(why: String) -> (u8, String) {
    (1, format!("{why}; not starting the harness"))
}

/// The macOS arm of `wrap_with` (P3B-R4): the I-3 start, and the launch
/// rewritten to `/usr/bin/sudo -n -- <helper> ...`. Every value of the plan
/// goes to the helper in the plan file (C5), so the launch keeps none.
/// Refuses, naming why, with no daemon (the running list cannot be read:
/// C2 (5)), with no project, and for a harness with no root-owned install.
pub(crate) fn wrap(launch: &mut Plan, w: &Wrap<'_>) -> Result<Value, (u8, String)> {
    let fail = not_starting;
    let (harness, store_id) = harness_of(launch).map_err(fail)?;
    // G2b PA-1: a chat a program drives is refused first, by the words
    // Linux refuses it with, whatever the readiness table says.
    driven_refusal(store_id, w.words).map_err(|why| (1, why))?;
    // G2b P-A (PI-2): Pi's words, by the same rule, before the table.
    if store_id == "pi" {
        pi_refusal(w.words).map_err(fail)?;
    }
    ready_in(&w.build, store_id, &launch.env_set, &[]).map_err(fail)?;
    if store_id == "claude-code" {
        claude_words(launch, w)?;
    }
    if store_id == "pi" {
        pi_line(&mut launch.args, w.harness_args_at);
    }
    if store_id == "codex" {
        codex_refusal(
            &launch.args,
            w.harness_args_at,
            w.words,
            Path::new(ETC_CODEX),
        )
        .map_err(fail)?;
    }
    let (Some(socket), Some(daemon_token), Some(token)) =
        (w.daemon_socket, w.daemon_token, w.chat_token)
    else {
        return Err(fail(format!(
            "derm run: on macOS {} runs one project's chats at a time, which only the daemon's \
             list of running chats can show; start the daemon (derm daemon) and run again",
            w.account.name
        )));
    };
    let project = w.project.ok_or_else(|| {
        fail(
            "derm run: this folder is in no project, and a chat on a macOS agent account needs \
             one; name one with derm project add <folder>"
                .to_string(),
        )
    })?;
    let home = w.account.home.as_str();
    let dir = chat_dir(home, w.chat);
    // G2b decision 40 (b): the project's folders. HOME (`home`) is the
    // chat's `HOME`, write-denied; the chat starts and writes in `work`;
    // Claude Code's config folder and Codex's home sit beside them.
    let project_dir = format!("{home}/projects/{project}");
    let project_home = format!("{project_dir}/home");
    let store = format!("{home}/signin/{store_id}");
    // G2b L-F (design 2.4, G-L2; M12): derm's block pins the folders and
    // the shell the helper gives Claude Code to the helper's own values.
    if store_id == "claude-code" {
        let pins = claude_block_pins(&dir, &project_home, &store).map_err(fail)?;
        crate::run::claude_gate::pin_block_env(&mut launch.args, &pins).map_err(fail)?;
    }
    // G2a line 6 (the bridge note section 5 (A)): the chat's bridge to the
    // daemon, Linux's relay at the macOS base, opened by this `derm run` as
    // the person before the plan is written. The hook finds it by
    // `--bridge` in Claude Code's arguments; the plan's daemon socket is
    // the bridge's; the helper's profile admits that one socket.
    let me = crate::run::user::euid();
    let b = crate::run::user::bridge::open(&crate::run::user::bridge::Spec {
        base: &PathBuf::from(crate::run::user::bridge::BASE_ROOT).join(me.to_string()),
        base_parent_owner: 0,
        chat: w.chat,
        agent_uid: w.account.uid,
        daemon_socket: Path::new(socket),
        token,
        policy: Some(Path::new(w.policy)),
        own_prompt: w.own_prompt,
    })
    .map_err(|e| fail(format!("derm run: the chat's bridge: {e}")))?;
    let bridge_dir = b.dir().to_string_lossy().into_owned();
    let vars = wire_bridge(
        launch,
        store_id,
        &bridge_dir,
        &b.socket().to_string_lossy(),
        &project_home,
    )
    .map_err(fail)?;
    b.give(vars.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .map_err(|e| fail(format!("derm run: the chat's bridge: {e}")))?;
    if let Ok(mut slot) = crate::run::user::BRIDGE.lock() {
        *slot = Some(b);
    }
    // G2b PA-6 to PA-8: derm's hooks, trusted, and its pins on Codex's own
    // line, naming this chat's bridge; its own Codex home a write root.
    // G2b decision 40 (b): the working folder is the project's write root,
    // never HOME; design 2.2: Claude Code's config folder is a Claude Code
    // chat's.
    let roots = chat_write_roots(&dir, &project_dir, store_id);
    let mut gate: Option<Value> = None;
    if store_id == "codex" {
        gate = Some(codex_gate(&mut launch.args, w.harness_args_at, &bridge_dir).map_err(fail)?);
        eprintln!("{CODEX_GATE_LINE}");
    }
    // G2b PA-10: the chat's own sign-in tunnel, after the bridge took its
    // variables (the credential stays in the plan file only), before the
    // profile's ports are read from the plan.
    let person_env = |k: &str| std::env::var(k).ok();
    let record = w
        .sign_in_sink
        .clone()
        .map(|sink| crate::agents::tunnel::Recorder {
            sink,
            chat: w.chat.to_string(),
            harness: store_id.to_string(),
        });
    let route =
        sign_in_into(launch, store_id, &person_env, record, w.renewal.clone()).map_err(fail)?;
    let route_hosts = route.as_ref().map(|r| r.hosts.clone());
    let ports = loopback_ports(&launch.env_set);
    let spec = LaunchSpec {
        account: &w.account.name,
        home,
        chat: w.chat,
        chat_dir: &dir,
        helper: HELPER,
        harness,
        harness_args: &launch.args,
        profile: ProfileArgs {
            write_roots: &roots,
            deny_read: &[],
            ports: &ports,
            bridge: Some(&bridge_dir),
        },
    };
    let profile =
        launch::helper_profile(w.chat, &dir, home, &store, harness, &spec.profile).map_err(fail)?;
    let state = PathBuf::from(w.person_home).join(".derm");
    let socket = PathBuf::from(socket);
    let read = || read_running(&socket, daemon_token);
    let mut seam = RealSeam {
        state: state.clone(),
        running: &read,
        wait: chat::LOCK_WAIT,
        dropped: None,
        sweep: &sweep_on_system,
    };
    let start = ChatStart {
        spec,
        project,
        codex: store_id == "codex",
        store: &store,
        plan_env: &launch.env_set,
        token,
    };
    let prepared = chat::prepare(&mut seam, &start).map_err(fail)?;
    let idle = prepared.idle;
    let argv = prepared.argv.clone();
    if let Ok(mut slot) = HELD.lock() {
        *slot = Some(Held {
            prepared,
            state,
            socket: socket.clone(),
            daemon_token: daemon_token.to_string(),
            account: w.account.name.clone(),
            uid: w.account.uid,
            chat: w.chat.to_string(),
        });
    }
    // SAFETY: a plain function, once, at a normal exit.
    unsafe {
        libc::atexit(finish_at_exit);
    }
    // The plan's values went to the helper in the plan file; none rides
    // sudo's environment, and sudo clears the rest (no SETENV, C5).
    launch.env_set.clear();
    launch.program = argv[0].clone();
    launch.args = argv[1..].to_vec();
    // G2b PA-10, the start line that says the route (design Look out 7).
    if let Some(r) = &route {
        for line in crate::run::user::sign_in::route_lines(store_id, r) {
            eprintln!("{line}");
        }
    }
    crate::run::user::sign_in::keep(route.map(|r| r.tunnel));
    let mut record = agent_user_record(
        w.account,
        harness,
        &sha256_hex(&profile),
        idle,
        route_hosts.as_deref(),
    );
    if let (Some(g), Some(o)) = (gate, record.as_object_mut()) {
        o.insert("gate".into(), g);
    }
    Ok(record)
}

/// G2b L-F (design `g2b_settings_port_design.md` 2.4, G-L2; M12): the nine
/// names derm's block pins in a macOS account Claude Code chat, each to the
/// value the helper gives the chat (`launch::chat_env`) for the chat folder
/// `dir`, the project home `project_home` (the chat's `HOME`) and the store.
/// A project home that names no config folder refuses (review A F-4: an
/// empty `CLAUDE_CONFIG_DIR` pin would most likely send Claude Code back
/// to `HOME/.claude`, I; fail closed).
pub(crate) fn claude_block_pins(
    dir: &str,
    project_home: &str,
    store: &str,
) -> Result<Vec<(&'static str, String)>, String> {
    let cfg = launch::claude_config_of(project_home).ok_or_else(|| {
        format!(
            "derm run: the project home {project_home:?} names no Claude Code config folder \
             (<project>/.claude)"
        )
    })?;
    let tmp = format!("{dir}/tmp");
    Ok(vec![
        ("HOME", project_home.to_string()),
        ("PATH", launch::CHAT_PATH.to_string()),
        ("TMPDIR", tmp.clone()),
        ("CLAUDE_CODE_TMPDIR", tmp),
        ("SHELL", launch::SHELL.to_string()),
        ("CLAUDE_CODE_SHELL", launch::SHELL.to_string()),
        ("ZDOTDIR", launch::ZDOTDIR.to_string()),
        ("CLAUDE_CONFIG_DIR", cfg),
        ("CLAUDE_SECURESTORAGE_CONFIG_DIR", store.to_string()),
    ])
}

/// The write roots `wrap` gives a chat: its own folder `dir`, its
/// project's working folder (G2b decision 40 (b)), its harness's own
/// folder, Codex's home (G2b PA-6) or Claude Code's config folder (design
/// 2.2), and, for every harness, the project's cache folder, where its
/// caches and tool homes point (decision 40 (b), design 3.2; L-F fix
/// round 3), all in the project folder `project_dir`.
pub(crate) fn chat_write_roots(dir: &str, project_dir: &str, store_id: &str) -> Vec<String> {
    let mut roots = vec![dir.to_string(), format!("{project_dir}/work")];
    if store_id == "codex" {
        roots.push(format!("{project_dir}/codex"));
    }
    if store_id == "claude-code" {
        roots.push(format!("{project_dir}/.claude"));
    }
    roots.push(format!("{project_dir}/cache"));
    roots
}

/// G2b L-F (design `g2b_settings_port_design.md` 2.1 and 2.5; 0.2.1 (a),
/// M-1, L-1, L-2; decision 45): a macOS account Claude Code chat's words,
/// before anything is made or asked of the daemon. The person's own words
/// that would undo derm's line, or move a folder or the shell derm gives
/// Claude Code, refuse, naming the word (Linux's
/// `claude_gate::account_words_refusal`, with macOS's slice of variables,
/// `claude_gate::MACOS_ACCOUNT_CONFIG_VARS`). Then derm's two words go first
/// among Claude Code's own, as on Linux (`project::harness_gate`):
/// `--setting-sources=` (no user, project or local settings file, and none
/// of their hooks, modes, `env` or `apiKeyHelper`; derm's `--settings`
/// block, the flag source, still counts) and `--strict-mcp-config` (no
/// `.mcp.json` or `.claude.json` server). No `--mcp-config`: macOS has no
/// derm MCP entry yet (decision 45). On darwin a planted bypass, hook and
/// `.mcp.json` server were each not obeyed with these words (probe round 1,
/// both images: V).
fn claude_words(launch: &mut Plan, w: &Wrap<'_>) -> Result<(), (u8, String)> {
    use crate::run::claude_gate::{account_words_refusal_with, MACOS_ACCOUNT_CONFIG_VARS};
    account_words_refusal_with(w.words, MACOS_ACCOUNT_CONFIG_VARS)
        .map_err(|why| (1, format!("derm run: {why}; not starting the harness")))?;
    let words = [
        crate::agents::SETTING_SOURCES_NONE.to_string(),
        "--strict-mcp-config".to_string(),
    ];
    crate::run::user::codex_gate::place_gate_args(
        &mut launch.args,
        w.harness_args_at,
        "claude-code",
        &words,
    );
    Ok(())
}

/// `/etc/codex`, where Codex reads its managed files (`codex_store`).
const ETC_CODEX: &str = "/etc/codex";

/// G2b PA-7's start line beside the gate's (case 195, case 376): Codex's
/// own sandbox is off, and derm's profile is the chat's only sandbox.
pub(crate) const CODEX_GATE_LINE: &str = "derm run: derm's gate reaches Codex on its own command line (-c hooks, trusted there), which the chat cannot edit; Codex lets a call through when the hook fails or times out (case 70). Codex's own sandbox is off here (-c sandbox_mode=\"danger-full-access\"): it cannot start inside the account's Seatbelt profile, so derm's profile is this chat's only sandbox. Codex loads no plugins, apps or a skill's MCP servers, Code Mode is off, and its MCP sign-ins stay in its own home (mcp_oauth_credentials_store=\"file\")";

/// G2b PA-7 (case 195's refusals) and Codex's gate words (U-1, L-4), before
/// anything is made for a macOS account Codex chat: the person's own words
/// that leave derm's gate (`codex_words::gate_off`; a macOS account chat
/// has no `--ungated`), an option after a `--`, Codex's own sandbox named on
/// the line (`plan::codex_own_sandbox`), or kept on by a managed file in
/// `etc` (`/etc/codex`; `codex_store`). `at` is where the harness's own
/// words start in `args`.
pub(crate) fn codex_refusal(
    args: &[String],
    at: Option<usize>,
    words: &[String],
    etc: &Path,
) -> Result<(), String> {
    if let Some(why) = crate::run::user::codex_words::gate_off(words) {
        return Err(format!(
            "derm run: {why}; a macOS account chat has no --ungated, so it does not start"
        ));
    }
    let own = &args[at.unwrap_or(0).min(args.len())..];
    if let Some(why) = crate::run::user::codex_words::option_after_double_dash(own) {
        return Err(format!("derm run: {why}"));
    }
    if let crate::run::plan::CodexOwnSandbox::On(how) = crate::run::plan::codex_own_sandbox(own) {
        return Err(format!(
            "derm run: {how} keeps Codex's own sandbox on, and it cannot start inside a macOS \
             account chat's Seatbelt profile (macOS refuses a second profile: sandbox_apply, \
             case 195), so every command would fail; leave it out, so derm's profile is its only \
             sandbox"
        ));
    }
    if let Some(why) = crate::run::codex_store::managed_sandbox_in(etc) {
        return Err(format!(
            "derm run: {why}, which keeps Codex's own sandbox on, and it cannot start inside a \
             macOS account chat's Seatbelt profile (case 195); derm turns it off with -c, and a \
             managed file wins over -c"
        ));
    }
    Ok(())
}

/// G2b PA-6 to PA-8 and PA-18: derm's gate on Codex's own line in a macOS
/// account chat, put before the harness's own words (past a session
/// subcommand, as on Linux): derm's two hooks naming the chat's bridge and
/// their trust with `features.hooks=true` and Codex's sandbox off
/// (`codex_gate::codex_gate_args`), Linux's other pins
/// (`codex_gate::codex_extra_args`, `codex_gate::codex_pins` with no
/// gateway entry), then macOS's ([`codex_gate::MACOS_PINS`]: MCP sign-ins
/// in a file, Code Mode and its host off). Returns `run.start`'s
/// `agentUser.gate`: `expected` false (case 326: Codex lets a call through
/// when its hook fails), `how` `session-flags`.
pub(crate) fn codex_gate(
    args: &mut Vec<String>,
    at: Option<usize>,
    bridge: &str,
) -> Result<Value, String> {
    use crate::run::user::codex_gate as cg;
    let mut words = cg::codex_gate_args(ROOT_DERM, Some(bridge)).ok_or_else(|| {
        format!("derm run: the bridge folder {bridge:?} is not a plain path for Codex's hooks")
    })?;
    words.extend(cg::codex_extra_args());
    words.extend(cg::codex_pins(None, args));
    words.extend(cg::macos_pins());
    cg::place_gate_args(args, at, "codex", &words);
    Ok(json!({"expected": false, "how": derm_core::policy::GATE_ROUTE_SESSION_FLAGS}))
}

/// G2b P-A (PI-2, decision 24; Pi design 2.2 (1) to (3)): the person's own
/// words that would leave a macOS account Pi chat without derm's gate, read
/// before the readiness check, as Linux reads them: `-e`/`--extension` in
/// any spelling and position (`pi_words::gate_off`, without `--ungated`,
/// which a macOS account chat does not have), then `-a`/`--approve`
/// (`pi_words::pi_trust_args`: Pi's last trust word wins, so derm's
/// `--no-approve` holds only without one). A driven Pi (`--mode rpc`) is
/// not refused here, as on Linux (PI-8, decision 32).
fn pi_refusal(words: &[String]) -> Result<(), String> {
    use crate::run::user::pi_words;
    if let Some(why) = pi_words::gate_off_no_ungated(words) {
        return Err(format!("derm run: {why}"));
    }
    pi_words::pi_trust_args(words)
        .map(|_| ())
        .map_err(|why| format!("derm run: {why}"))
}

/// `derm run`'s refusal, once its words are read and before the account is
/// read, of a macOS chat that names an account (`named`, by
/// `off::named`) for a harness build `b` does not open
/// (`off::harness_refusal`, G2b PA-13). A chat that takes its account from
/// `agents.default` is not refused here: [`wrap`] holds it.
///
/// G2b P-A fix round 1 (review H1): a named-account Pi chat's own words
/// (`words`, the person's) are read first, by [`pi_refusal`], with the very
/// text [`wrap`] gives, so `-e`/`--extension`/`-a`/`--approve` are refused
/// for what they are before "not ready for pi". `wrap` keeps its own call,
/// for a chat whose account is `agents.default`.
pub(crate) fn named_account_refusal(
    b: &crate::agents::macos::off::Build<'_>,
    harness: &str,
    words: &[String],
    named: bool,
) -> Result<(), (u8, String)> {
    if named && harness == "pi" {
        pi_refusal(words).map_err(not_starting)?;
    }
    match crate::agents::macos::off::harness_refusal(b, harness, named) {
        Some(why) => Err((1, why)),
        None => Ok(()),
    }
}

/// G2b P-A (PI-2 (3), decisions 24 and 38's "Pi --no-approve"): derm's
/// `--no-approve` on a macOS account Pi chat's own line, before the
/// person's own words (at `at`), so a `--` of theirs cannot make it a
/// message; Linux puts it there the same way (`chat.rs`, `place_gate_args`).
pub(crate) fn pi_line(args: &mut Vec<String>, at: Option<usize>) {
    crate::run::user::codex_gate::place_gate_args(args, at, "pi", &["--no-approve".to_string()]);
}

/// `run.start`'s `agentUser` for a macOS account chat: Linux's keys
/// (`user`, `uid`, `how`, `account` the slug; `run/user/chat.rs`), which
/// the daemon's join routes on (B3-R6, `auto_A2B_p4b.md` Look out 1), plus
/// C11's ([`super::start::agent_user_fields`]: `os: "macos"`, by which the
/// daemon picks the macOS home) and `harnessExe` and `idle`. `idle`: derm
/// run asked the helper to sweep (`--idle`). `sweep` says the same in
/// words and never a result, which derm run does not have when it posts
/// `run.start` (I-6, Tony's call (b) of 6 Dec 2026): that is on the
/// terminal and in the system log ([`super::sweep_log`]). `signInTunnel`:
/// the chat's own sign-in tunnel's hosts, or null (case 283; G2b PA-10).
pub(crate) fn agent_user_record(
    account: &Account,
    harness: &str,
    profile_sha256: &str,
    idle: bool,
    sign_in_tunnel: Option<&[String]>,
) -> Value {
    let mut record = super::start::agent_user_fields(profile_sha256, idle);
    // Case 283's key (contracts/events.md): the chat's own sign-in
    // tunnel's hosts, or null (G2b PA-10).
    record.insert("signInTunnel".into(), json!(sign_in_tunnel));
    record.insert("user".into(), json!(account.name));
    record.insert("uid".into(), json!(account.uid));
    record.insert("how".into(), json!("sudo root helper"));
    record.insert("account".into(), json!(account.slug()));
    record.insert("harnessExe".into(), json!(harness));
    record.insert("idle".into(), json!(idle));
    Value::Object(record)
}

fn sha256_hex(text: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Whether, in `procs` (the account's processes, `kinfo::processes_of`,
/// read **before** `parent_of` and `is_sudo` are asked), the helper runs
/// as the account with all three uids. The helper drops (step 9) only
/// after its sweep (step 8); each sweep round's child drops too, before
/// its `kill(-1)`, so the helper is told from its own children by sudo's
/// shape, read from sudo_pid's image (fix 3a; sudo 1.9.17p2's source):
///
/// - **in place** (sudoers' `close` unset: `direct_exec_allowed`,
///   `src/exec.c:405-421, 498-504`): sudo_pid no longer runs sudo's image;
///   only sudo_pid itself counts, never its children (the sweep's; review
///   1 L1);
/// - **fork, no pty** (`exec_nopty`): sudo_pid runs sudo's image and the
///   helper is its child;
/// - **pty** (the default: `use_pty` on since 1.9.14, NEWS; `exec_pty`
///   forks the monitor, `src/exec_pty.c:1342`, which forks the command,
///   `src/exec_monitor.c:625`): the helper's parent is sudo_pid's child
///   and runs sudo's image (review 1 L2).
///
/// A parent that does not run sudo's image (the helper, in the fork shape)
/// is never taken for a monitor: the helper's own children never count.
/// Once sudo_pid is seen not to run sudo's image it never runs it again
/// before the helper is past its sweep (an exec is one way; only the
/// harness, after the drop, could exec sudo).
pub(crate) fn dropped_in(
    procs: &[derm_core::kinfo::Owned],
    parent_of: &dyn Fn(u32) -> Option<u32>,
    is_sudo: &dyn Fn(u32) -> bool,
    sudo_pid: u32,
    uid: u32,
) -> bool {
    let account = |p: &&derm_core::kinfo::Owned| {
        !p.zombie && p.ruid == uid && p.euid == uid && p.svuid == uid
    };
    let candidates: Vec<&derm_core::kinfo::Owned> = procs.iter().filter(account).collect();
    if candidates.is_empty() {
        return false;
    }
    if candidates.iter().any(|p| p.pid == sudo_pid) && !is_sudo(sudo_pid) {
        return true;
    }
    if !is_sudo(sudo_pid) {
        return false;
    }
    candidates.iter().any(|p| match parent_of(p.pid) {
        Some(parent) if parent == sudo_pid => true,
        Some(monitor) => parent_of(monitor) == Some(sudo_pid) && is_sudo(monitor),
        None => false,
    })
}

/// The program a pid runs (`proc_pidpath`: PROC_PIDPATHINFO, which XNU
/// lets any user read, `bsd/kern/proc_info.c:2228-2240` at
/// xnu-12377.121.6, `NO_CHECK_SAME_USER`; root's sudo included). `None`
/// when it cannot be read, which never counts as sudo (fail safe).
#[cfg(target_os = "macos")]
pub(crate) fn image_of(pid: u32) -> Option<String> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: a buffer of PROC_PIDPATHINFO_MAXSIZE bytes, its size passed.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok()
}

/// Off macOS no account chat starts; nothing is sudo.
#[cfg(not(target_os = "macos"))]
pub(crate) fn image_of(_pid: u32) -> Option<String> {
    None
}

fn image_is_sudo(pid: u32) -> bool {
    image_of(pid).as_deref() == Some(SUDO)
}

/// sudo's image: the program `derm run` starts (`launch.rs`'s argv).
pub(crate) const SUDO: &str = "/usr/bin/sudo";

/// After RCHK4-2 refused (review 2 L1): SIGTERM to sudo, which relays it
/// to the command (sudo 1.9.17p2 `src/exec_nopty.c:176-197`,
/// `src/exec_pty.c:885-905`). What `derm run` says: the refusal, and, when
/// the signal could not be sent, that the chat runs on to its end with the
/// account held (the lock stays until `finish`, fail safe).
pub(crate) fn stop_refused(
    pid: u32,
    why: &str,
    kill: &dyn Fn(u32) -> std::io::Result<()>,
) -> Vec<String> {
    let mut lines = vec![why.to_string()];
    if let Err(e) = kill(pid) {
        lines.push(format!(
            "derm run: the chat could not be stopped (SIGTERM to sudo, pid {pid}: {e}); it runs \
             on until it ends, the account stays held by it (no other chat of the account \
             starts), and derm run refuses at its end"
        ));
    }
    lines
}

fn parent_on_system(pid: u32) -> Option<u32> {
    match derm_core::kinfo::read(pid) {
        Ok(derm_core::kinfo::Read::Found(i)) => Some(i.parent),
        _ => None,
    }
}

/// After `run.start` (RCHK4-2, C2 (5)): the daemon must list this chat's
/// own row alive, or `Err` (the caller stops the chat and refuses); then
/// the account's lock goes once an idle start's helper is past its sweep
/// ([`chat::confirm_and_release`]). `Ok(())` when no macOS account chat
/// was started.
pub(crate) fn confirm_started(sudo_pid: u32) -> Result<(), String> {
    let Ok(mut slot) = HELD.lock() else {
        return Err("derm run: the account chat's state is unreadable (RCHK4-2)".into());
    };
    let Some(h) = slot.as_mut() else {
        return Ok(());
    };
    let (socket, token) = (h.socket.clone(), h.daemon_token.clone());
    let read = || read_running(&socket, &token);
    let mut seam = RealSeam {
        state: h.state.clone(),
        running: &read,
        wait: chat::LOCK_WAIT,
        dropped: Some((h.uid, sudo_pid, DROP_WAIT)),
        sweep: &sweep_on_system,
    };
    let (account, chat_id) = (h.account.clone(), h.chat.clone());
    let released = chat::confirm_and_release(&mut seam, &mut h.prepared, &account, &chat_id)?;
    // G2b-F3: a chat that already ended keeps the lock until its end, with
    // nothing to say.
    if !released && !exited_unreaped(sudo_pid) {
        eprintln!(
            "derm run: {account}'s helper was not seen past its sweep within {} s, so the \
             account stays held by this chat until it ends (another chat of the project waits)",
            DROP_WAIT.as_secs()
        );
    }
    Ok(())
}

/// The chat ended (`run_io`, after the harness): the plan file goes, then
/// C2 (6)'s end-of-chat hygiene (P3B-R1, [`chat::finish`]: the daemon's
/// list read again under the account's lock, `--sweep-only` when no other
/// chat of the account is listed), then the lock.
pub(crate) fn finish() {
    let held = HELD.lock().ok().and_then(|mut s| s.take());
    if let Some(h) = held {
        let (socket, token) = (h.socket.clone(), h.daemon_token.clone());
        let read = || read_running(&socket, &token);
        let mut seam = RealSeam {
            state: h.state,
            running: &read,
            wait: chat::LOCK_WAIT,
            dropped: None,
            sweep: &sweep_on_system,
        };
        chat::finish(&mut seam, h.prepared);
    }
}

/// `derm run` exits on an error path before its chat's end: the plan file
/// goes, then the lock ([`chat::release`]); no sweep is started from an
/// exit handler (the account's next idle start sweeps, C2 (6)).
pub(crate) extern "C" fn finish_at_exit() {
    let held = HELD.lock().ok().and_then(|mut s| s.take());
    if let Some(h) = held {
        let read = || Err("not read at exit".to_string());
        let mut seam = RealSeam {
            state: h.state,
            running: &read,
            wait: chat::LOCK_WAIT,
            dropped: None,
            sweep: &|_, _| Err(chat::SweepFail::Failed("no sweep at exit".to_string())),
        };
        chat::release(&mut seam, h.prepared);
    }
}

/// How long `derm run` waits for the end-of-chat sweep's helper (P3B-R1):
/// the sweep's own bounds are 2 s of rounds and 1 s of list reads
/// (`sweep.rs`), plus `launchctl bootout` and the folders' removal.
pub(crate) const SWEEP_WAIT: Duration = Duration::from_secs(60);

/// [`chat::Seam::sweep_only`] on the system (P3B-R1): `/usr/bin/sudo -n --
/// <helper> --sweep-only --account <a> --home <h>` ([`super::sweep_only_argv`],
/// the helper's existing mode under C5's rule, unchanged), bounded by
/// [`SWEEP_WAIT`].
pub(crate) fn sweep_on_system(account: &str, home: &str) -> Result<(), chat::SweepFail> {
    let argv = super::sweep_only_argv(HELPER, account, home).map_err(chat::SweepFail::Failed)?;
    run_bounded(&argv, SWEEP_WAIT)
}

/// Runs `argv` (an argument list, never a shell) with no environment,
/// stdin and stdout on `/dev/null` (the helper writes its result to the
/// system log itself: I-6) and stderr on the person's terminal (the sweep's line,
/// as at the start), for at most `limit`; past it, SIGTERM (sudo passes a
/// signal from its caller on to the command, C2 (5)'s sources), its
/// result said, and a short wait. `Ok` on exit 0;
/// [`chat::SweepFail::Left`] on the helper's [`super::helper::SWEPT_LEFT`]
/// (swept, entries left); [`chat::SweepFail::Running`] when it is still
/// running after the grace (the caller keeps the account's lock until
/// `derm run` exits; p5e); else [`chat::SweepFail::Failed`].
pub(crate) fn run_bounded(argv: &[String], limit: Duration) -> Result<(), chat::SweepFail> {
    use chat::SweepFail;
    use std::process::{Command, Stdio};
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| SweepFail::Failed("nothing to run".to_string()))?;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| SweepFail::Failed(format!("{program}: {e}")))?;
    let until = std::time::Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(match status.code() {
                    Some(c) if c == i32::from(super::helper::SWEPT_LEFT) => {
                        SweepFail::Left(format!("{program} exited {c}"))
                    }
                    Some(c) => SweepFail::Failed(format!("{program} exited {c}")),
                    None => SweepFail::Failed(format!("{program} ended by a signal ({status})")),
                })
            }
            Ok(None) if std::time::Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) => break,
            Err(e) => return Err(SweepFail::Failed(format!("{program}: {e}"))),
        }
    }
    let sent = sigterm(child.id());
    // No SIGKILL: sudo cannot pass it on, and the helper would run on
    // without it; one still running after the grace is left to end alone.
    let grace = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < grace {
        if let Ok(Some(_)) = child.try_wait() {
            return Err(SweepFail::Failed(format!(
                "{program} did not finish within {} s; {sent}, and it ended",
                limit.as_secs_f32()
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(SweepFail::Running(format!(
        "{program} did not finish within {} s; {sent}, and it is still running",
        limit.as_secs_f32()
    )))
}

/// `kill(pid, SIGTERM)` and what came of it, for the terminal (p5e,
/// review 2 L1): `EPERM` when the process is root's (sudo ran the helper
/// in place), so the sweep is not stopped and the caller says so.
pub(crate) fn sigterm(pid: u32) -> String {
    let Ok(p) = libc::pid_t::try_from(pid) else {
        return format!("SIGTERM could not be sent to pid {pid}: not a pid");
    };
    // SAFETY: kill(2) with a positive pid and a plain signal.
    if unsafe { libc::kill(p, libc::SIGTERM) } == 0 {
        "it was sent SIGTERM".to_string()
    } else {
        format!(
            "SIGTERM could not be sent to it: {}",
            std::io::Error::last_os_error()
        )
    }
}

/// `RealSeam::helper_dropped` on the system: polls the account's processes
/// until [`dropped_in`] holds or `wait` passes.
pub(crate) fn wait_dropped(uid: u32, sudo_pid: u32, wait: Duration) -> bool {
    let until = std::time::Instant::now() + wait;
    loop {
        if let Ok(procs) = derm_core::kinfo::processes_of(uid) {
            if dropped_in(&procs, &parent_on_system, &image_is_sudo, sudo_pid, uid) {
                return true;
            }
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// G2b-F3: `pid` is a child of this process that has exited and is not yet
/// reaped. `waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)` looks only at
/// this process's own children and leaves the child waitable (XNU
/// `bsd/kern/kern_exit.c` `waitid_nocancel` at xnu-12377.121.6: it walks
/// `PCHILDREN_FOREACH`, fills `si_pid` for `SZOMB` and reaps only without
/// `WNOWAIT`; a pid that is not a child is `ECHILD`; with `WNOHANG` and
/// the child still running it returns 0 and leaves the siginfo untouched,
/// so `si_pid` is zeroed first and checked after, as its comment says).
/// While it is unreaped the pid cannot be given to another process.
pub(crate) fn exited_unreaped(pid: u32) -> bool {
    let Ok(p) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: a zeroed siginfo_t is valid; waitid writes at most into it.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: waitid with WNOWAIT reaps nothing; P_PID names one pid.
    let r = unsafe {
        libc::waitid(
            libc::P_PID,
            p as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    // SAFETY: si_pid of the siginfo waitid filled (0 when it left it).
    r == 0 && unsafe { info.si_pid() } == p
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
