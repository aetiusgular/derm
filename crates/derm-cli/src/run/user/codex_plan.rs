//! G4 v3, item 1: Codex's plan check for a chat a program drives on an agent
//! account (line 5, route B; `docs/auto_G4_build.md`, "v3 plan").
//!
//! derm asks OpenAI, through the account's own sign-in tunnel, which plan the
//! account's Codex sign-in is on. Codex's own app-server asks, as the account:
//! `account/read` with `refreshToken: true`, which renews the sign-in at
//! auth.openai.com and reads the workspace at chatgpt.com (probe
//! `r-20261213-0601`: `planType = free` from Codex 0.167.2 in 1.9 s). derm
//! reads two fields of the answer, `account.type` and `account.planType`,
//! and never the stored sign-in. The sign that OpenAI answered, and the plan is
//! not Codex's cached one, is that the stored `auth.json` was rewritten (its
//! size or modification time, by lstat; planlive's sign). Codex writes it only
//! after a refresh reply (`login/src/auth/manager.rs:1726-1775`, V by read).
//!
//! The account-side half is `derm codex-plan -- <codex> <sign-in folder>`, run
//! as the account through sudo; the person's half is [`check`]. A chat only
//! starts after a passing check once C47's refusal of driven Codex chats is
//! lifted (its own commit); until then `derm agents plan <slug>` runs it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The account-side subcommand.
pub(crate) const SUBCOMMAND: &str = "codex-plan";

/// How long Codex gets to answer, as planlive gives it.
pub(crate) const LIMIT_SECS: u64 = 120;

/// Codex 0.167.2's plans that are a person's own, by their wire names
/// (`codex-rs/protocol/src/account.rs:12-49`, lowercase or renamed).
pub(crate) const PERSONAL: &[&str] = &["free", "go", "plus", "pro", "prolite", "promax"];

/// Codex 0.167.2's workspace plans: everything `is_workspace_account()`
/// covers (`account.rs:88-93`): team-like (`:66-71`), business-like
/// (`:73-81`), education (`:84-86`), and Enterprise (raw `hc` maps to it,
/// `protocol/src/auth.rs:91`), Sci and Sci Plus. Codex loads a company's
/// cloud config for some of these (`cloud-config/src/chatgpt.rs:33-43`); G4's
/// line 5 refuses Team and Enterprise, and the vendor can widen that set, so
/// every workspace plan is refused.
pub(crate) const WORKSPACE: &[&str] = &[
    "team",
    "self_serve_business_prolite",
    "self_serve_business_usage_based",
    "business",
    "ent26",
    "enterprise_cbp_automation",
    "enterprise_cbp_usage_based",
    "enterprise",
    "edu",
    "edu_plus",
    "edu_pro",
    "sci",
    "sci_plus",
];

/// What the account-side half reports: two fields of Codex's answer, whether
/// the stored sign-in was rewritten, or why there was no answer. Nothing else
/// of the answer is kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Reading {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    #[serde(rename = "planType")]
    pub plan: Option<String>,
    pub rewritten: bool,
    pub error: Option<String>,
    /// Review H-1: the sign-in's ChatGPT account id, from the answer's
    /// `workspaceRouting.chatgptAccountId`, which is `auth.get_account_id()`
    /// (`app-server/src/request_processors/account_processor/workspace_routing.rs`).
    #[serde(rename = "accountId", default)]
    pub account: Option<String>,
}

/// Review H-1: what root's Codex file pins, from the check: the login method,
/// and for a ChatGPT sign-in its account id. Both are local-only requirements
/// a company's cloud config cannot set (Codex 0.167.2
/// `config/src/requirements_layers/layer.rs:14-19, 296-301`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pin {
    pub login: &'static str,
    pub workspace: Option<String>,
}

impl Pin {
    /// A ChatGPT sign-in pinned to `account`, a plain id only.
    pub(crate) fn chatgpt(account: &str) -> Option<Pin> {
        let plain = !account.is_empty()
            && account.len() <= 64
            && account
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        plain.then(|| Pin {
            login: "chatgpt",
            workspace: Some(account.to_string()),
        })
    }

    pub(crate) fn api_key() -> Pin {
        Pin {
            login: "api",
            workspace: None,
        }
    }

    /// The pin's lines, top-level keys of `requirements.toml`.
    pub(crate) fn lines(&self) -> String {
        let mut t = format!("allowed_login_methods = [\"{}\"]\n", self.login);
        if let Some(w) = &self.workspace {
            t.push_str(&format!("allowed_chatgpt_workspaces = [\"{w}\"]\n"));
            // Review M-2 of H-1: the backend too, Codex's default, also a
            // local-only requirement (`layer.rs:18`;
            // `model-provider/src/chatgpt_base_url.rs:6`).
            t.push_str(&format!("chatgpt_base_url = \"{CHATGPT_BASE_URL}\"\n"));
        }
        t
    }
}

/// Codex 0.167.2's default ChatGPT backend (`model-provider/src/
/// chatgpt_base_url.rs:6`). A FedRAMP account's (`:7`) is not taken.
pub(crate) const CHATGPT_BASE_URL: &str = "https://chatgpt.com/backend-api/";

/// A passing check: the plan's name and what root's file must pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    pub plan: String,
    pub pin: Pin,
}

/// Review H-1: the pin a reading that [`judge`] passed gives.
pub(crate) fn pin_of(r: &Reading) -> Result<Pin, String> {
    match r.kind.as_deref() {
        Some("apiKey") => Ok(Pin::api_key()),
        _ => r.account.as_deref().and_then(Pin::chatgpt).ok_or_else(|| {
            "Codex named no plain account id for its sign-in, so derm cannot pin it".to_string()
        }),
    }
}

/// The account id of an `account/read` result, from its workspace routing.
pub(crate) fn account_id(result: &Value) -> Option<String> {
    result
        .get("workspaceRouting")
        .and_then(|w| w.get("chatgptAccountId"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Whether a driven chat may start on the plan read: the plan's name, or why
/// not.
pub(crate) fn judge(r: &Reading) -> Result<String, String> {
    if let Some(e) = &r.error {
        return Err(format!(
            "the plan could not be asked of OpenAI ({})",
            plain(e, 120)
        ));
    }
    let plan = r.plan.as_deref().map(|p| plain(p, 40));
    match r.kind.as_deref() {
        None => Err("Codex has no sign-in on this account, so there is no plan to ask about".into()),
        // An API key has no plan, and Codex loads a company's cloud config
        // only for a ChatGPT sign-in (`cloud-config/src/chatgpt.rs:34`).
        Some("apiKey") => Ok("an API key".into()),
        Some("chatgpt") if !r.rewritten => Err("the plan could not be asked of OpenAI: Codex's stored sign-in was not renewed, so its answer may be the plan it kept from an earlier sign-in".into()),
        Some("chatgpt") => match plan.as_deref() {
            Some(p) if PERSONAL.contains(&p) => Ok(p.to_string()),
            Some(p) if WORKSPACE.contains(&p) => Err(format!(
                "the account's Codex sign-in is on the ChatGPT plan {p}, a workspace whose company settings can outrank derm's gate; sign the account in with a personal plan"
            )),
            other => Err(format!(
                "Codex named a plan derm does not know ({}), so derm cannot tell whether a company's settings apply",
                other.unwrap_or("none")
            )),
        },
        Some(k) => Err(format!(
            "the account's Codex sign-in is {}, not a ChatGPT sign-in or an API key",
            plain(k, 40)
        )),
    }
}

/// `s` with no control characters, cut at `max` characters.
fn plain(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// The two fields of an `account/read` result.
pub(crate) fn fields(result: &Value) -> (Option<String>, Option<String>) {
    let account = result.get("account").filter(|a| a.is_object());
    let field = |k: &str| {
        account
            .and_then(|a| a.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    (field("type"), field("planType"))
}

/// The account-side half's one line, read back: its last line.
pub(crate) fn parse_line(out: &str) -> Reading {
    out.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str::<Reading>(l).ok())
        .unwrap_or_else(|| Reading {
            error: Some("derm's account-side check gave no readable line".into()),
            ..Reading::default()
        })
}

/// The account-side half's work: Codex's app-server at `program`, in a
/// Codex home of its own that links `auth.json` and `auth.lock` to the
/// sign-in folder, asked once; `env` is the proxy and nothing else secret.
pub(crate) fn read_plan(
    program: &std::path::Path,
    signin: &std::path::Path,
    env: &[(String, String)],
    limit: std::time::Duration,
) -> Reading {
    read_plan_in(&std::env::temp_dir(), program, signin, env, limit, &STOP)
}

/// Set by the account-side half's signal handler (review L-3).
pub(crate) static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How long Codex gets to end by itself once its input is closed, before the
/// kill (review L-2): a save after a renewal is not cut off.
const GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// [`read_plan`], with its own Codex home under `base`, ended early when
/// `stop` is set; the home goes either way.
pub(crate) fn read_plan_in(
    base: &std::path::Path,
    program: &std::path::Path,
    signin: &std::path::Path,
    env: &[(String, String)],
    limit: std::time::Duration,
    stop: &std::sync::atomic::AtomicBool,
) -> Reading {
    let failed = |why: String| Reading {
        error: Some(why),
        ..Reading::default()
    };
    // Condition 4 of the C47 lift: one check at a time on a sign-in folder.
    // Codex's own lock covers its write of auth.json only
    // (`login/src/auth/storage.rs:195-213`), and its refresh lock is one
    // process's (`login/src/auth/manager.rs:2216, 3348`), so two checks at
    // once would both renew with the same refresh token. The lock is on the
    // folder itself (flock), which Codex does not lock; it ends with `_held`.
    let _held = match hold(signin, limit) {
        Ok(f) => f,
        Err(why) => return failed(why),
    };
    let home = base.join(format!(
        "derm-codex-plan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    {
        use std::os::unix::fs::DirBuilderExt;
        if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&home) {
            return failed(format!("its own Codex home: {e}"));
        }
    }
    let r = (|| {
        for n in ["auth.json", "auth.lock"] {
            std::os::unix::fs::symlink(signin.join(n), home.join(n))
                .map_err(|e| format!("its own Codex home: {e}"))?;
        }
        let before = stored(&signin.join("auth.json"));
        let answer = ask(program, &home, env, limit, stop)?;
        let after = stored(&signin.join("auth.json"));
        if !answer.is_object() {
            return Err("account/read gave no account".to_string());
        }
        let (kind, plan) = fields(&answer);
        Ok(Reading {
            kind,
            plan,
            rewritten: before.is_some() && after.is_some() && before != after,
            error: None,
            account: account_id(&answer),
        })
    })();
    // Our own folder, made above: Codex's files in it, then it.
    let _ = std::fs::remove_dir_all(&home);
    r.unwrap_or_else(failed)
}

/// An exclusive flock on the folder `dir`, waited for up to `limit`.
fn hold(dir: &std::path::Path, limit: std::time::Duration) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| format!("the sign-in folder: {e}"))?;
    let until = std::time::Instant::now() + limit;
    loop {
        // SAFETY: flock(2) on a descriptor this function owns.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(f);
        }
        if std::time::Instant::now() >= until {
            return Err(format!(
                "another plan check on this account did not finish in {} s",
                limit.as_secs()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// `auth.json`'s size and modification time, by lstat; never its content.
fn stored(p: &std::path::Path) -> Option<(u64, i64, i64, u64)> {
    use std::os::unix::fs::MetadataExt;
    // Review L-7: and its inode, since Codex saves by renaming a new file over it.
    std::fs::symlink_metadata(p)
        .ok()
        .map(|m| (m.size(), m.mtime(), m.mtime_nsec(), m.ino()))
}

/// The answer, or why none came in `limit`, looking at `stop` as it waits.
fn wait_answer(
    rx: &std::sync::mpsc::Receiver<Result<Value, String>>,
    limit: std::time::Duration,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<Value, String> {
    let until = std::time::Instant::now() + limit;
    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("stopped by a signal".into());
        }
        let left = until.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(format!(
                "no answer to account/read in {} s",
                limit.as_secs()
            ));
        }
        match rx.recv_timeout(left.min(std::time::Duration::from_millis(100))) {
            Ok(r) => return r,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("Codex ended with no answer to account/read".into())
            }
        }
    }
}

/// Codex's app-server, asked `account/read` with a renewal; its `result`.
fn ask(
    program: &std::path::Path,
    home: &std::path::Path,
    env: &[(String, String)],
    limit: std::time::Duration,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<Value, String> {
    use std::io::{BufRead, Write};
    use std::os::unix::process::CommandExt;
    let off = [
        "check_for_update_on_startup",
        "features.plugins",
        "features.apps",
        "analytics.enabled",
    ];
    let mut cmd = std::process::Command::new(program);
    cmd.arg("app-server");
    for k in off {
        cmd.args(["-c", &format!("{k}=false")]);
    }
    cmd.env_clear()
        .env("HOME", home)
        .env("CODEX_HOME", home)
        .env("PATH", super::project::PATH)
        .env("LANG", "C.UTF-8")
        .envs(env.iter().map(|(k, v)| (k, v)))
        .current_dir(home)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Codex did not start: {e}"))?;
    let pid = child.id() as i32;
    let mut stdin = child.stdin.take().ok_or("Codex's input")?;
    let stdout = child.stdout.take().ok_or("Codex's output")?;
    let info = serde_json::json!({"clientInfo": {"name": "derm-plan-check", "title": null, "version": env!("CARGO_PKG_VERSION")}});
    let msgs = [
        serde_json::json!({"id": 1, "method": "initialize", "params": info}),
        serde_json::json!({"method": "initialized"}),
        serde_json::json!({"id": 2, "method": "account/read", "params": {"refreshToken": true}}),
    ];
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v.get("id") == Some(&Value::from(2)) && v.get("method").is_none() {
                let _ = tx.send(match v.get("result") {
                    Some(r) => Ok(r.clone()),
                    None => Err("account/read gave an error".to_string()),
                });
                return;
            }
        }
        let _ = tx.send(Err("Codex ended with no answer to account/read".to_string()));
    });
    let wrote = msgs
        .iter()
        .try_for_each(|m| writeln!(stdin, "{m}"))
        .and_then(|_| stdin.flush());
    let got = match wrote {
        Err(e) => Err(format!("Codex's input: {e}")),
        Ok(()) => wait_answer(&rx, limit, stop),
    };
    // Review L-2: its input closed first, and a moment to end by itself.
    drop(stdin);
    let until = std::time::Instant::now() + GRACE;
    while std::time::Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // SAFETY: kill(2) on our own child's process group, made above.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.wait();
    got
}

/// `derm codex-plan -- <codex> <sign-in folder>`, as the account: one
/// line, the [`Reading`]. The proxy comes from the environment sudo kept.
pub(crate) fn helper_main(args: &[String]) -> u8 {
    let [dash, program, signin] = args else {
        eprintln!("usage: derm {SUBCOMMAND} -- <codex> <sign-in folder>  (run by derm as an agent account)");
        return 2;
    };
    if dash != "--" || !program.starts_with('/') || !signin.starts_with('/') {
        eprintln!("usage: derm {SUBCOMMAND} -- <codex> <sign-in folder>  (absolute paths)");
        return 2;
    }
    // Review L-3: a signal ends the check, and its own home goes with it.
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic, which is
        // async-signal-safe.
        unsafe {
            libc::signal(
                sig,
                on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
            );
        }
    }
    let env: Vec<(String, String)> = PROXY_VARS
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
        .collect();
    let r = read_plan(
        std::path::Path::new(program),
        std::path::Path::new(signin),
        &env,
        std::time::Duration::from_secs(LIMIT_SECS),
    );
    match serde_json::to_string(&r) {
        Ok(line) => {
            println!("{line}");
            0
        }
        Err(_) => 1,
    }
}

/// The person's half: the account-side half through sudo as `user`, with
/// the proxy variables `proxy` in its environment (names only on argv), and
/// its line judged.
pub(crate) fn check(
    sudo: &str,
    helper: &str,
    user: &str,
    program: &str,
    signin: &str,
    proxy: &[(String, String)],
) -> Result<Checked, String> {
    use std::io::Read;
    let mut cmd = std::process::Command::new(sudo);
    cmd.args(["-n", "-u", user])
        .arg(format!("--preserve-env={}", PROXY_VARS.join(",")))
        .args(["--", helper, SUBCOMMAND, "--", program, signin])
        .env_clear()
        .env("PATH", super::project::PATH)
        .envs(
            proxy
                .iter()
                .filter(|(k, _)| PROXY_VARS.contains(&k.as_str()))
                .map(|(k, v)| (k, v)),
        )
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let r = match cmd.spawn() {
        Err(e) => Reading {
            error: Some(format!("derm's account-side check did not start: {e}")),
            ..Reading::default()
        },
        Ok(mut child) => {
            // The account-side half has its own limit; this bounds the read.
            let mut out = String::new();
            let read = child
                .stdout
                .take()
                .map(|o| o.take(64 * 1024).read_to_string(&mut out));
            let _ = child.wait();
            match read {
                Some(Ok(_)) => parse_line(&out),
                _ => parse_line(""),
            }
        }
    };
    let plan = judge(&r)?;
    Ok(Checked {
        plan,
        pin: pin_of(&r)?,
    })
}

/// The proxy variables a check passes on, from a chat's environment.
pub(crate) const PROXY_VARS: &[&str] = &["HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"];

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reading(kind: Option<&str>, plan: Option<&str>, rewritten: bool) -> Reading {
        Reading {
            kind: kind.map(str::to_string),
            plan: plan.map(str::to_string),
            rewritten,
            error: None,
            account: None,
        }
    }

    /// The two lists are Codex 0.167.2's 19 known plans, once each.
    #[test]
    fn v3_1_the_lists_hold_codexs_known_plans_once_each() {
        let mut all: Vec<&str> = PERSONAL.iter().chain(WORKSPACE).copied().collect();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 19);
        assert_eq!(PERSONAL.len() + WORKSPACE.len(), 19);
    }

    /// A personal plan that OpenAI answered starts; each workspace plan, an
    /// unknown one, and a plan not renewed do not, and the text says why.
    #[test]
    fn v3_1_only_a_personal_plan_that_openai_answered_passes() {
        for p in PERSONAL {
            assert_eq!(
                judge(&reading(Some("chatgpt"), Some(p), true)),
                Ok(p.to_string())
            );
            let why = judge(&reading(Some("chatgpt"), Some(p), false)).unwrap_err();
            assert!(
                why.contains("not renewed") && why.contains("OpenAI"),
                "{why}"
            );
        }
        for p in WORKSPACE {
            let why = judge(&reading(Some("chatgpt"), Some(p), true)).unwrap_err();
            for w in [*p, "workspace", "personal plan"] {
                assert!(why.contains(w), "{w}: {why}");
            }
        }
        for p in ["unknown", "hc2", "Plus", ""] {
            let why = judge(&reading(Some("chatgpt"), Some(p), true)).unwrap_err();
            assert!(why.contains("does not know"), "{p}: {why}");
        }
        let why = judge(&reading(Some("chatgpt"), None, true)).unwrap_err();
        assert!(why.contains("does not know"), "{why}");
    }

    /// No sign-in, another account type, and no answer are refused; an API
    /// key has no plan and no company cloud config (`chatgpt.rs:34`), so it
    /// passes without a renewal.
    #[test]
    fn v3_1_no_answer_no_sign_in_and_other_types_are_refused_an_api_key_passes() {
        let why = judge(&reading(None, None, true)).unwrap_err();
        assert!(why.contains("no sign-in"), "{why}");
        for k in ["amazonBedrock", "gcp", "other"] {
            let why = judge(&reading(Some(k), None, true)).unwrap_err();
            assert!(why.contains("not a ChatGPT sign-in"), "{k}: {why}");
        }
        assert_eq!(
            judge(&reading(Some("apiKey"), None, false)),
            Ok("an API key".into())
        );
        let r = Reading {
            error: Some("no answer to account/read in 120 s".into()),
            ..Reading::default()
        };
        let why = judge(&r).unwrap_err();
        assert!(
            why.contains("could not be asked of OpenAI") && why.contains("120 s"),
            "{why}"
        );
    }

    /// A name Codex sends is shown plain: no control characters, at most 40.
    #[test]
    fn v3_1_a_plan_name_is_shown_plain() {
        let why = judge(&reading(Some("chatgpt"), Some("x\u{1b}[2Jy\n"), true)).unwrap_err();
        assert!(!why.chars().any(char::is_control), "{why:?}");
        let long = "a".repeat(200);
        let why = judge(&reading(Some("chatgpt"), Some(&long), true)).unwrap_err();
        assert!(!why.contains(&"a".repeat(41)), "{why}");
    }

    /// Only `account.type` and `account.planType` are taken from the answer.
    #[test]
    fn v3_1_only_two_fields_of_the_answer_are_kept() {
        let answer = json!({"account": {"type": "chatgpt", "planType": "plus", "email": "s3cret@x.invalid"},
                            "requiresOpenaiAuth": true});
        assert_eq!(
            fields(&answer),
            (Some("chatgpt".into()), Some("plus".into()))
        );
        assert_eq!(fields(&json!({"account": null})), (None, None));
        // Changed for review H-1: `Reading` has an `account` too.
        let r = Reading {
            kind: Some("chatgpt".into()),
            plan: Some("plus".into()),
            rewritten: true,
            error: None,
            account: None,
        };
        let line = serde_json::to_string(&r).unwrap();
        assert!(!line.contains("s3cret"), "{line}");
        assert_eq!(parse_line(&format!("noise\n{line}\n")), r);
        let bad = parse_line("not json");
        assert!(bad.error.is_some() && bad.plan.is_none(), "{bad:?}");
    }

    /// A stand-in for Codex's app-server: it answers `account/read` with
    /// `answer` (or never, for `None`) and, with `rewrite`, appends to the
    /// `auth.json` its Codex home links to, as a renewal does.
    fn stand_in(dir: &std::path::Path, answer: Option<&str>, rewrite: bool) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("codex");
        let reply = match answer {
            Some(a) => format!("printf '%s\\n' '{{\"id\":2,\"result\":{a}}}'"),
            None => "sleep 30".to_string(),
        };
        // Review L-7: as Codex 0.167.2 saves (`login/src/auth/storage_file.rs:
        // 10-32`): a new file in the link's own folder, renamed over it.
        let renew = if rewrite { SAVE } else { ":" };
        std::fs::write(
            &p,
            format!(
                "#!/bin/bash\n[ \"$1\" = app-server ] || exit 3\n[ -L \"$CODEX_HOME/auth.json\" ] || exit 4\nread a; read b; read c\ncase \"$c\" in *'\"refreshToken\":true'*) ;; *) exit 5;; esac\n{renew}\nprintf '%s\\n' '{{\"id\":1,\"result\":{{}}}}'\n{reply}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// Review L-7: Codex's save, in the stand-ins: resolve the link, write a
    /// new file beside its target, rename it over the target.
    const SAVE: &str = "t=$(readlink -f \"$CODEX_HOME/auth.json\"); printf '{\"saved\":%s}' \"$$\" > \"${t%/*}/.auth-$$\" && mv \"${t%/*}/.auth-$$\" \"$t\"";

    fn signin_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("v3-1-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("signin")).unwrap();
        std::fs::write(d.join("signin/auth.json"), "{}").unwrap();
        d
    }

    /// The account-side half asks once, with a renewal, keeps two fields,
    /// and sees whether the stored sign-in was rewritten.
    #[test]
    fn v3_1_the_account_side_reads_two_fields_and_the_renewal() {
        let limit = std::time::Duration::from_secs(10);
        let answer =
            r#"{"account":{"type":"chatgpt","planType":"plus","email":"s3cret@x.invalid"}}"#;
        for (rewrite, tag) in [(true, "yes"), (false, "no")] {
            let d = signin_dir(tag);
            let codex = stand_in(&d, Some(answer), rewrite);
            let r = read_plan(&codex, &d.join("signin"), &[], limit);
            // Changed for review H-1: `Reading` has an `account` too; this
            // answer names none, so it is `None`.
            assert_eq!(
                r,
                Reading {
                    kind: Some("chatgpt".into()),
                    plan: Some("plus".into()),
                    rewritten: rewrite,
                    error: None,
                    account: None,
                },
                "{tag}"
            );
            // Its own Codex home is gone; the sign-in folder holds its file.
            let left: Vec<_> = std::fs::read_dir(d.join("signin")).unwrap().collect();
            assert_eq!(left.len(), 1, "{tag}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// No answer in the limit, an error answer, and a program that exits are
    /// each an error, with no plan.
    #[test]
    fn v3_1_no_answer_is_an_error_with_no_plan() {
        let d = signin_dir("none");
        let codex = stand_in(&d, None, false);
        let t = std::time::Instant::now();
        let r = read_plan(
            &codex,
            &d.join("signin"),
            &[],
            std::time::Duration::from_secs(2),
        );
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        assert!(
            r.error.is_some() && r.plan.is_none() && r.kind.is_none(),
            "{r:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
        let d = signin_dir("err");
        let codex = stand_in(&d, Some("null"), true);
        let r = read_plan(
            &codex,
            &d.join("signin"),
            &[],
            std::time::Duration::from_secs(10),
        );
        assert!(r.error.is_some() && r.plan.is_none(), "{r:?}");
        let _ = std::fs::remove_dir_all(&d);
        let r = read_plan(
            std::path::Path::new("/bin/false"),
            std::path::Path::new("/nonexistent-v3-1"),
            &[],
            std::time::Duration::from_secs(5),
        );
        assert!(r.error.is_some() && r.plan.is_none(), "{r:?}");
    }

    /// The account-side subcommand takes `-- <codex> <sign-in folder>`, both
    /// absolute, and prints one line, which [`parse_line`] reads.
    #[test]
    fn v3_1_the_account_side_subcommand_takes_two_absolute_paths() {
        for bad in [
            &[][..],
            &["--"],
            &["--", "/bin/codex"],
            &["/bin/codex", "/s"],
            &["--", "codex", "/s"],
            &["--", "/bin/codex", "s"],
            &["--", "/bin/codex", "/s", "x"],
        ] {
            let a: Vec<String> = bad.iter().map(|w| w.to_string()).collect();
            assert_eq!(helper_main(&a), 2, "{bad:?}");
        }
    }

    /// The person's half refuses with the account-side half's reason, and a
    /// sudo that cannot run gives "could not be asked".
    #[test]
    fn v3_1_the_persons_half_judges_the_line_and_a_failed_sudo_refuses() {
        let why = check(
            "/nonexistent-sudo",
            "/bin/true",
            "nobody",
            "/bin/codex",
            "/s",
            &[],
        )
        .unwrap_err();
        assert!(why.contains("could not be asked of OpenAI"), "{why}");
        // `/bin/echo` stands in for sudo: its line is no Reading.
        let why = check("/bin/echo", "/bin/true", "nobody", "/bin/codex", "/s", &[]).unwrap_err();
        assert!(why.contains("could not be asked of OpenAI"), "{why}");
    }

    /// Condition 4 of the C47 lift: Codex's own lock covers its write of
    /// `auth.json` (`login/src/auth/storage.rs:195-213`) and its refresh lock
    /// is one process's (`login/src/auth/manager.rs:2216, 3348`), so two
    /// checks at once would both renew. derm's checks on one sign-in folder
    /// run one at a time: the second waits for the first.
    #[test]
    fn v3_1_two_checks_on_one_sign_in_run_one_at_a_time() {
        use std::os::unix::fs::PermissionsExt;
        let d = signin_dir("two");
        let log = d.join("times.log");
        let p = d.join("codex");
        std::fs::write(
            &p,
            format!(
                "#!/bin/bash\nread a; read b; read c\necho \"start $(date +%s%N)\" >> '{log}'\nsleep 1\n{SAVE}\necho \"end $(date +%s%N)\" >> '{log}'\nprintf '%s\\n' '{{\"id\":2,\"result\":{{\"account\":{{\"type\":\"chatgpt\",\"planType\":\"plus\"}}}}}}'\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let signin = d.join("signin");
        let limit = std::time::Duration::from_secs(20);
        let (a, b) = std::thread::scope(|sc| {
            let a = sc.spawn(|| read_plan(&p, &signin, &[], limit));
            let b = sc.spawn(|| read_plan(&p, &signin, &[], limit));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_eq!(
            (a.plan.as_deref(), b.plan.as_deref()),
            (Some("plus"), Some("plus")),
            "{a:?} {b:?}"
        );
        assert!(a.rewritten && b.rewritten, "{a:?} {b:?}");
        let text = std::fs::read_to_string(&log).unwrap();
        let marks: Vec<&str> = text.lines().map(|l| l.split(' ').next().unwrap()).collect();
        assert_eq!(marks, ["start", "end", "start", "end"], "{text}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review H-1: the account id the check keeps is the routing's, which is
    /// the sign-in's own (`app-server/.../workspace_routing.rs`, `auth.get_account_id()`).
    #[test]
    fn v3_h1_the_check_keeps_the_sign_ins_account_id_and_pins_it() {
        let answer = json!({"account": {"type": "chatgpt", "planType": "plus"},
                            "workspaceRouting": {"chatgptAccountId": "acct-1234abcd", "backendOrigin": "x"}});
        assert_eq!(account_id(&answer), Some("acct-1234abcd".into()));
        assert_eq!(account_id(&json!({"account": null})), None);
        let mut r = Reading {
            kind: Some("chatgpt".into()),
            plan: Some("plus".into()),
            rewritten: true,
            ..Reading::default()
        };
        assert!(pin_of(&r).unwrap_err().contains("account"));
        r.account = Some("acct-1234abcd".into());
        assert_eq!(pin_of(&r), Ok(Pin::chatgpt("acct-1234abcd").unwrap()));
        r.account = Some("bad id\n".into());
        assert!(pin_of(&r).is_err());
        let k = Reading {
            kind: Some("apiKey".into()),
            ..Reading::default()
        };
        assert_eq!(pin_of(&k), Ok(Pin::api_key()));
    }

    /// Review L-2: at the limit the check first closes Codex's input and
    /// gives it a moment, so a save after a renewal is not cut off; only
    /// then the kill.
    #[test]
    fn v3_l2_at_the_limit_codex_gets_its_input_closed_before_the_kill() {
        use std::os::unix::fs::PermissionsExt;
        let d = signin_dir("l2");
        let mark = d.join("closed");
        let p = d.join("codex");
        std::fs::write(
            &p,
            format!(
                "#!/bin/bash\nread a; read b; read c\nwhile read -r more; do :; done\nsleep 0.3\ntouch '{}'\n",
                mark.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = read_plan(
            &p,
            &d.join("signin"),
            &[],
            std::time::Duration::from_secs(1),
        );
        assert!(r.error.is_some(), "{r:?}");
        assert!(
            mark.exists(),
            "Codex was killed before it saw its input close"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review L-3: a stop (the helper's signal) ends the check at once, and
    /// its own Codex home goes with it.
    #[test]
    fn v3_l3_a_stop_removes_the_checks_own_home() {
        let d = signin_dir("l3");
        let base = d.join("base");
        std::fs::create_dir(&base).unwrap();
        let codex = stand_in(&d, None, false);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let t = std::time::Instant::now();
        let r = std::thread::scope(|sc| {
            sc.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(500));
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            read_plan_in(
                &base,
                &codex,
                &d.join("signin"),
                &[],
                std::time::Duration::from_secs(20),
                &stop,
            )
        });
        assert!(
            t.elapsed() < std::time::Duration::from_secs(8),
            "{:?}",
            t.elapsed()
        );
        assert!(
            r.error.as_deref().is_some_and(|e| e.contains("stopped")),
            "{r:?}"
        );
        assert_eq!(
            std::fs::read_dir(&base).unwrap().count(),
            0,
            "its own home is left"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
