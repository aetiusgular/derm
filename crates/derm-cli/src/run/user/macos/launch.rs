//! The launch line and the chat's environment (contract C5; call B-C4),
//! and how the plan's values reach the root helper (lane B1's open design,
//! settled here, part 2). The doc of each step is on its public wrapper in
//! `super` ([`super::launch_argv`], [`super::chat_env`]).
//!
//! **The plan's values reach the helper by a file named by path** (I,
//! design; fail safe). Not on argv: every chat of the account reads argv (B0
//! step 6). Not in sudo's environment: the rule has no `SETENV`, and sudo
//! 1.9.17p2 refuses `--preserve-env` outside `env_keep` (contract C5). Not
//! by an inherited descriptor: sudo closes every descriptor from 3 up before
//! it runs the command (`closefrom` defaults to `STDERR_FILENO + 1`,
//! `plugins/sudoers/defaults.c:549`, `def_data.in:190-192`; passed to the
//! front end as `closefrom=`, `src/sudo.c:724-730`, applied by
//! `closefrom_except`, `src/exec.c:66-81`; V by read at tag `v1.9.17p2`),
//! and stdin is the chat's terminal. So `derm run` writes the plan's values
//! to a 0600 file of the person's (its state folder) and names it with
//! `--plan <path>` ([`super::launch_argv_with_plan`]); a path is not a
//! secret. The helper, as root, opens it without following a link, and
//! takes it only when [`plan_file_verdict`] passes: a regular 0600 file,
//! at most [`PLAN_MAX`] bytes, owned by **the person as the kernel names
//! them** (the caller's uid the helper reads from the kernel, never from
//! an argument or the environment it ignores; on macOS the audit session's
//! user, `getaudit_addr`'s `ai_auid`, read before `SessionCreate`: I, M1
//! step to confirm), never root's and never the account's. So the person
//! cannot make root read another user's file into a chat (a confused
//! deputy), and a chat (the account) cannot plant one. [`decode_plan`]
//! reads it; [`super::chat_env`] keeps only the 39 names.

use std::fmt::Write as _;

/// The root-owned folders on a chat's `PATH` (contract C6).
pub(crate) const CHAT_PATH: &str = "/usr/local/lib/derm/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const SHELL: &str = "/bin/zsh";
const LANG: &str = "en_US.UTF-8";
const TERM: &str = "xterm-256color";
/// The chat token's file in the chat's own folder (B-C4 (ii)).
pub(super) const TOKEN_FILE: &str = "token";
/// The largest plan file the helper reads.
pub(super) const PLAN_MAX: u64 = 64 * 1024;

/// The names `derm run`'s plan may hand the chat (Revise 4's table less
/// the constants, which the helper sets and which win).
const PLAN_NAMES: [&str; 28] = [
    "DERM_DAEMON_SOCKET",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "NODE_USE_ENV_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "CODEX_CA_CERTIFICATE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "ANTHROPIC_BASE_URL",
    "DERM_TAP_ROUTE",
    "DERM_HARNESS",
    "DERM_BOUNDARY",
    "DERM_FULL_ACCESS",
    "DERM_ASKS",
    "DERM_OTLP_ENDPOINT",
    "CLAUDE_CODE_ENABLE_TELEMETRY",
    "OTEL_LOGS_EXPORTER",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_LOGS_EXPORT_INTERVAL",
    "OTEL_LOG_TOOL_DETAILS",
    "OTEL_LOG_USER_PROMPTS",
];

/// Names whose presence in the plan refuses the chat (case 286).
const REFUSED_NAMES: [&str; 1] = ["CLAUDE_CODE_OAUTH_TOKEN"];

/// `derm-` and a slug of lower-case letters, digits and `-`.
pub(super) fn account_name_ok(account: &str) -> bool {
    account.strip_prefix("derm-").is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub(super) fn chat_id_ok(chat: &str) -> bool {
    !chat.is_empty()
        && chat.len() <= 128
        && chat
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An absolute path with no `.` or `..` part, no empty part, no NUL and
/// no newline: what the helper checks again by real path.
pub(super) fn plain_abs(p: &str) -> bool {
    p.starts_with('/')
        && p.len() > 1
        && !p.ends_with('/')
        && !p.contains('\0')
        && !p.contains('\n')
        && p[1..]
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

pub(super) fn inside(child: &str, parent: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Contract C10: the store is `<home>/signin/<harness>`, one plain part.
pub(super) fn store_ok(store: &str, home: &str) -> bool {
    plain_abs(store)
        && store
            .strip_prefix(home)
            .and_then(|r| r.strip_prefix("/signin/"))
            .is_some_and(|name| {
                !name.is_empty()
                    && !name.contains('/')
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
}

pub(super) fn launch_argv(
    spec: &super::LaunchSpec<'_>,
    plan: Option<&str>,
) -> Result<Vec<String>, String> {
    launch_argv_inner(spec, plan, None, false)
}

/// The line the helper ([`super::helper`]) takes: `--plan`, `--store`
/// and, when the daemon's list shows the account idle, `--idle` (part 3).
pub(super) fn helper_argv(
    spec: &super::LaunchSpec<'_>,
    plan: &str,
    store: &str,
    idle: bool,
) -> Result<Vec<String>, String> {
    launch_argv_inner(spec, Some(plan), Some(store), idle)
}

fn launch_argv_inner(
    spec: &super::LaunchSpec<'_>,
    plan: Option<&str>,
    store: Option<&str>,
    idle: bool,
) -> Result<Vec<String>, String> {
    let bad = |what: &str, v: &str| Err(format!("derm run: the launch's {what} {v:?} is refused"));
    if !account_name_ok(spec.account) {
        return bad("account", spec.account);
    }
    if !chat_id_ok(spec.chat) {
        return bad("chat id", spec.chat);
    }
    for (what, p) in [
        ("home", spec.home),
        ("chat folder", spec.chat_dir),
        ("helper", spec.helper),
        ("harness", spec.harness),
    ] {
        if !plain_abs(p) {
            return bad(what, p);
        }
    }
    if !inside(spec.chat_dir, spec.home) {
        return bad("chat folder (not inside the account's home)", spec.chat_dir);
    }
    // Contract C6: the root-owned copies only.
    for (what, p) in [("helper", spec.helper), ("harness", spec.harness)] {
        if !p.starts_with("/usr/local/lib/derm/") {
            return bad(&format!("{what} (not under /usr/local/lib/derm/)"), p);
        }
    }
    let mut v: Vec<String> = ["/usr/bin/sudo", "-n", "--", spec.helper]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut flag = |k: &str, val: &str| {
        v.push(k.to_string());
        v.push(val.to_string());
    };
    flag("--account", spec.account);
    flag("--home", spec.home);
    flag("--chat", spec.chat);
    flag("--chat-dir", spec.chat_dir);
    flag("--profile", spec.profile);
    if let Some(p) = plan {
        if !plain_abs(p) {
            return bad("plan file", p);
        }
        flag("--plan", p);
    }
    if let Some(st) = store {
        if !store_ok(st, spec.home) {
            return bad("sign-in store (not <home>/signin/<harness>)", st);
        }
        flag("--store", st);
    }
    if idle {
        v.push("--idle".into());
    }
    v.push("--".into());
    v.push(spec.harness.to_string());
    v.extend(spec.harness_args.iter().cloned());
    Ok(v)
}

pub(super) fn chat_env(spec: &super::ChatEnvSpec<'_>) -> Result<Vec<(String, String)>, String> {
    let refuse = |why: String| Err(format!("derm run: the chat is refused: {why}"));
    if !account_name_ok(spec.account) {
        return refuse(format!("{:?} is not an agent account", spec.account));
    }
    if !chat_id_ok(spec.chat) {
        return refuse(format!("{:?} is not a chat id", spec.chat));
    }
    for (what, p) in [
        ("home", spec.home),
        ("chat folder", spec.chat_dir),
        ("sign-in store", spec.store),
    ] {
        if !plain_abs(p) {
            return refuse(format!("its {what} {p:?} is not a plain absolute path"));
        }
    }
    for (what, p) in [
        ("chat folder", spec.chat_dir),
        ("sign-in store", spec.store),
    ] {
        if !inside(p, spec.home) {
            return refuse(format!("its {what} {p:?} is not inside {}", spec.home));
        }
    }
    // The token is what is never let through; an empty one would match
    // every value, a short one too much: refuse both (fail safe).
    if spec.token.len() < 16 {
        return refuse("its chat token is missing or too short to check for".into());
    }
    let mut env: Vec<(String, String)> = vec![
        ("HOME".into(), spec.home.into()),
        ("USER".into(), spec.account.into()),
        ("LOGNAME".into(), spec.account.into()),
        ("PATH".into(), CHAT_PATH.into()),
        ("SHELL".into(), SHELL.into()),
        ("TMPDIR".into(), format!("{}/tmp", spec.chat_dir)),
        ("LANG".into(), LANG.into()),
        ("TERM".into(), TERM.into()),
        ("DERM_CHAT_ID".into(), spec.chat.into()),
        (
            "DERM_CHAT_TOKEN_FILE".into(),
            format!("{}/{TOKEN_FILE}", spec.chat_dir),
        ),
        ("CLAUDE_SECURESTORAGE_CONFIG_DIR".into(), spec.store.into()),
    ];
    for (n, _) in spec.plan_env {
        if REFUSED_NAMES.contains(&n.as_str()) {
            return refuse(format!(
                "its plan carries {n}, a subscription token (rules case 286)"
            ));
        }
    }
    let mut kept: Vec<(String, String)> = Vec::new();
    for (n, val) in spec.plan_env {
        if !PLAN_NAMES.contains(&n.as_str()) {
            continue;
        }
        if val.contains(spec.token) {
            return refuse(format!("{n}'s value holds the chat token"));
        }
        if val.contains('\0') || val.contains('\n') {
            return refuse(format!("{n}'s value holds a NUL or a newline"));
        }
        if let Some((_, was)) = kept.iter().find(|(k, _)| k == n) {
            if was != val {
                return refuse(format!("its plan sets {n} twice, to two values"));
            }
            continue;
        }
        kept.push((n.clone(), val.clone()));
    }
    env.extend(kept);
    Ok(env)
}

/// What the helper read of the plan file with `fstat` on the descriptor it
/// opened (`O_NOFOLLOW`), and the uid the kernel names as its caller.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PlanFile {
    /// `S_ISREG` (a link refuses at `open` with `O_NOFOLLOW`).
    pub regular: bool,
    pub owner: u32,
    pub mode: u32,
    pub size: u64,
}

/// `Ok` only for a regular file of at most [`PLAN_MAX`] bytes, mode 0600
/// or stricter, owned by `caller` (the person as the kernel names them),
/// with `caller` neither root nor the account. Every other reading refuses,
/// naming it (fail safe).
pub(crate) fn plan_file_verdict(f: PlanFile, caller: u32, account_uid: u32) -> Result<(), String> {
    let refuse = |why: String| Err(format!("derm: the plan file is refused: {why}"));
    if caller == 0 || caller == account_uid || caller == u32::MAX {
        return refuse(format!(
            "the caller the kernel names (uid {caller}) is root, the account or unset"
        ));
    }
    if !f.regular {
        return refuse("not a regular file".into());
    }
    if f.owner != caller {
        return refuse(format!(
            "owned by uid {}, not the caller's uid {caller}",
            f.owner
        ));
    }
    if f.mode & 0o077 != 0 {
        return refuse(format!(
            "mode {:o}: others can read or write it",
            f.mode & 0o7777
        ));
    }
    if f.size > PLAN_MAX {
        return refuse(format!("{} bytes, more than {PLAN_MAX}", f.size));
    }
    Ok(())
}

/// The plan file's text: one `NAME=value` per line, each value with `\`
/// and newline escaped (`\\`, `\n`). Only names of letters, digits and `_`.
pub(crate) fn encode_plan(env: &[(String, String)]) -> Result<String, String> {
    let mut s = String::new();
    for (n, v) in env {
        if !name_ok(n) {
            return Err(format!("derm run: {n:?} is not a variable name"));
        }
        if v.contains('\0') {
            return Err(format!("derm run: {n}'s value holds a NUL"));
        }
        let _ = write!(s, "{n}=");
        for c in v.chars() {
            match c {
                '\\' => s.push_str("\\\\"),
                '\n' => s.push_str("\\n"),
                c => s.push(c),
            }
        }
        s.push('\n');
    }
    Ok(s)
}

/// The plan file's one line that carries the chat token (part 3): the
/// helper takes it out before [`super::chat_env`] and writes it to
/// `DERM_CHAT_TOKEN_FILE` as the account; it never reaches the chat's
/// environment (`PLAN_NAMES` does not hold it, and `chat_env` refuses any
/// kept value that holds the token).
pub(crate) const PLAN_TOKEN: &str = "DERM_CHAT_TOKEN";

/// The plan file's text for `derm run` to write: [`encode_plan`] of `env`
/// with the chat token on its own [`PLAN_TOKEN`] line. Refuses an `env`
/// that already names [`PLAN_TOKEN`].
pub(crate) fn encode_plan_with_token(
    env: &[(String, String)],
    token: &str,
) -> Result<String, String> {
    if env.iter().any(|(n, _)| n == PLAN_TOKEN) {
        return Err(format!("derm run: the plan already names {PLAN_TOKEN}"));
    }
    let mut all = env.to_vec();
    all.push((PLAN_TOKEN.to_string(), token.to_string()));
    encode_plan(&all)
}

/// The helper's split of a decoded plan: the chat token (exactly one
/// [`PLAN_TOKEN`] line, else refused) and every other line.
pub(crate) fn split_token(
    plan: Vec<(String, String)>,
) -> Result<(String, Vec<(String, String)>), String> {
    let (tok, rest): (Vec<_>, Vec<_>) = plan.into_iter().partition(|(n, _)| n == PLAN_TOKEN);
    match tok.as_slice() {
        [(_, t)] => Ok((t.clone(), rest)),
        [] => Err(format!(
            "derm: the plan file is refused: it has no {PLAN_TOKEN} line"
        )),
        _ => Err(format!(
            "derm: the plan file is refused: it has more than one {PLAN_TOKEN} line"
        )),
    }
}

/// [`encode_plan`]'s reverse; any line it would not write refuses.
pub(crate) fn decode_plan(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let bad = || format!("derm: the plan file's line {} is not NAME=value", i + 1);
        let (n, raw) = line.split_once('=').ok_or_else(bad)?;
        if !name_ok(n) || raw.contains('\0') {
            return Err(bad());
        }
        let mut v = String::new();
        let mut it = raw.chars();
        while let Some(c) = it.next() {
            if c != '\\' {
                v.push(c);
                continue;
            }
            match it.next() {
                Some('\\') => v.push('\\'),
                Some('n') => v.push('\n'),
                _ => return Err(bad()),
            }
        }
        out.push((n.to_string(), v));
    }
    Ok(out)
}

fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/private/var/lib/derm/agents/max";
    const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
    const TOKEN: &str = "c0ffee00c0ffee00c0ffee00c0ffee00";

    fn launch<'a>(
        args: &'a [String],
        helper: &'a str,
        dir: &'a str,
    ) -> super::super::LaunchSpec<'a> {
        super::super::LaunchSpec {
            account: "derm-max",
            home: HOME,
            chat: "c1",
            chat_dir: dir,
            helper,
            harness: "/usr/local/lib/derm/harness/claude-code/claude",
            harness_args: args,
            profile: "(version 1)",
        }
    }

    #[test]
    fn the_line_names_the_plan_by_path_and_refuses_paths_outside_derms_copies() {
        let a = vec!["-p".to_string()];
        let h = "/usr/local/lib/derm/bin/derm-macos-account";
        let v = super::super::launch_argv_with_plan(
            &launch(&a, h, DIR),
            "/Users/p/.local/state/derm/plans/c1",
        )
        .unwrap();
        let end = v.iter().position(|x| x == "--").unwrap();
        let plan = v.iter().position(|x| x == "--plan").unwrap();
        assert!(plan > end && v[plan + 1].ends_with("/plans/c1"), "{v:?}");
        let inner_end = v.iter().rposition(|x| x == "--").unwrap();
        assert!(plan < inner_end, "{v:?}");
        assert!(launch_argv(&launch(&a, "/opt/homebrew/bin/derm", DIR), None).is_err());
        assert!(launch_argv(
            &launch(&a, h, "/private/var/lib/derm/agents/other/c1"),
            None
        )
        .is_err());
        assert!(launch_argv(
            &launch(&a, h, "/private/var/lib/derm/agents/max/../x"),
            None
        )
        .is_err());
        assert!(super::super::launch_argv_with_plan(&launch(&a, h, DIR), "plans/c1").is_err());
    }

    fn spec<'a>(plan: &'a [(String, String)], store: &'a str) -> super::super::ChatEnvSpec<'a> {
        super::super::ChatEnvSpec {
            account: "derm-max",
            home: HOME,
            chat: "c1",
            chat_dir: DIR,
            store,
            token: TOKEN,
            plan_env: plan,
        }
    }

    #[test]
    fn the_constants_win_and_unknown_or_twice_set_names_are_handled() {
        let store = "/private/var/lib/derm/agents/max/signin/claude-code";
        let plan: Vec<(String, String)> = [
            ("TERM", "dumb"),
            ("DERM_GATEWAY_URL", "https://u:p@gw"),
            ("DERM_HARNESS", "claude-code"),
            ("DERM_HARNESS", "claude-code"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let env = chat_env(&spec(&plan, store)).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("TERM"), Some(TERM));
        assert_eq!(get("DERM_GATEWAY_URL"), None);
        assert_eq!(get("TMPDIR"), Some(&*format!("{DIR}/tmp")));
        assert_eq!(env.iter().filter(|(n, _)| n == "DERM_HARNESS").count(), 1);
        let mut twice = plan.clone();
        twice.push(("DERM_HARNESS".into(), "codex".into()));
        assert!(chat_env(&spec(&twice, store))
            .unwrap_err()
            .contains("twice"));
        // A store outside the account's home, or a short token, refuses.
        assert!(chat_env(&spec(&plan, "/Users/p/store")).is_err());
        let mut s = spec(&plan, store);
        s.token = "";
        assert!(chat_env(&s).is_err());
    }

    #[test]
    fn the_plan_file_round_trips_and_a_bad_line_refuses() {
        let env: Vec<(String, String)> = vec![
            ("A".into(), "x=y\\z\nw".into()),
            ("HTTPS_PROXY".into(), "http://derm:pw@127.0.0.1:1".into()),
            ("EMPTY".into(), String::new()),
        ];
        let text = encode_plan(&env).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert_eq!(decode_plan(&text).unwrap(), env);
        for bad in ["NOEQUALS\n", "1A=x\n", "A B=x\n", "A=x\\q\n", "A=x\\\n"] {
            assert!(decode_plan(bad).is_err(), "{bad:?}");
        }
        assert!(encode_plan(&[("A=B".into(), "x".into())]).is_err());
    }

    #[test]
    fn only_the_callers_own_0600_file_is_read() {
        let ok = PlanFile {
            regular: true,
            owner: 501,
            mode: 0o100600,
            size: 10,
        };
        assert!(plan_file_verdict(ok, 501, 480).is_ok());
        let cases = [
            (PlanFile { owner: 502, ..ok }, 501, "owned by uid 502"),
            (
                PlanFile {
                    mode: 0o100640,
                    ..ok
                },
                501,
                "others can",
            ),
            (
                PlanFile {
                    regular: false,
                    ..ok
                },
                501,
                "regular",
            ),
            (
                PlanFile {
                    size: PLAN_MAX + 1,
                    ..ok
                },
                501,
                "bytes",
            ),
            (PlanFile { owner: 0, ..ok }, 0, "root"),
            (PlanFile { owner: 480, ..ok }, 480, "the account"),
            (ok, u32::MAX, "unset"),
        ];
        for (f, caller, want) in cases {
            let e = plan_file_verdict(f, caller, 480).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
    }
}
