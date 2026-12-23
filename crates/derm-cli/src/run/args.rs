//! `derm run <harness> --boundary sbx|srt|none [options] [-- harness args]`,
//! or `derm run --boundary sbx|srt|none [options] -- <program> [args]` for a
//! command line derm has no preset for (rules case 80; toolkit plan T2.9).
//! A program whose name is a preset's command (`claude`, `codex`) is that
//! harness; any other is `other`, with the outside shape only.
//!
//! Every value is taken literally; nothing is split or expanded. The
//! harness's own arguments go after `--` and reach it as separate argv
//! items (rules section 5, item 3).

use super::harness::{self, Harness};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    Sbx,
    Srt,
    None,
}

impl Boundary {
    pub fn name(self) -> &'static str {
        match self {
            Boundary::Sbx => "sbx",
            Boundary::Srt => "srt",
            Boundary::None => "none",
        }
    }
}

/// `--tier` (wave 6; `contracts/sandbox.md` section 1). `Whole` is srt or
/// sbx around the agent, chosen as lane T chooses it; `Standard` is the
/// agent's own sandbox from derm's policy (lane 6A).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    Standard,
    Whole,
}

impl Tier {
    // Lane 6A writes it into `run.start`'s `tier` record.
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Standard => "standard",
            Tier::Whole => "whole",
        }
    }
}

/// `--taint` (wave 6; `contracts/policy.md` section 9): what this chat's
/// tainted calls get. Chosen per chat by the person who starts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaintVerdict {
    Ask,
    Deny,
    Record,
}

impl TaintVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            TaintVerdict::Ask => "ask",
            TaintVerdict::Deny => "deny",
            TaintVerdict::Record => "record",
        }
    }
}

#[derive(Debug)]
pub struct Args {
    pub harness: &'static Harness,
    pub boundary: Boundary,
    pub chat: Option<String>,
    pub cwd: Option<String>,
    pub gateway_url: Option<String>,
    pub model_url: Option<String>,
    pub allow_hosts: Vec<String>,
    pub kit: Option<String>,
    pub no_daemon: bool,
    /// `--no-tap`: this chat runs untapped (case 127); its gate and the OS
    /// feed still record it.
    pub no_tap: bool,
    /// `--asks allow` (E1-14): this chat runs unattended inside a boundary
    /// of the user's own (a benchmark's container, a CI job's VM), so in
    /// full access the gate allows and records what it would ask. Under
    /// `--boundary sbx` that is so without the flag.
    pub asks_allow: bool,
    pub dry_run: bool,
    /// `--tier`; `None` means the setting's default (`tier.default`).
    pub tier: Option<Tier>,
    /// `--taint`; `None` means the setting's default (`taint.verdict`).
    pub taint: Option<TaintVerdict>,
    /// `--account <slug>`: the agent account this chat runs as (the accounts
    /// build, request L1-2); `None` means `agents.default`.
    pub account: Option<String>,
    /// `--ungated`: this one account chat runs with no derm gate (Tony's
    /// calls 6a and C33 (a)); `run.start` records it. Only with `--boundary
    /// none`, and read from this command line alone: no setting, variable or
    /// file turns it on.
    pub ungated: bool,
    pub rest: Vec<String>,
    /// The program from `-- <program> ...` (case 80), when no harness id was
    /// given; or its path, where one of derm's shims came before it on `PATH`.
    /// `None` means the harness's own command.
    pub program: Option<String>,
}

pub const USAGE: &str =
    "usage: derm run <harness> --boundary sbx|srt|none [--chat ID] [--cwd DIR] \
[--gateway-url URL] [--model-url URL] [--allow-host HOST:PORT]... [--kit REF] [--no-daemon] \
[--no-tap] [--asks allow] [--tier standard|whole] [--taint ask|deny|record] [--account SLUG] [--ungated] [--dry-run] [-- harness args...]
       derm run --boundary sbx|srt|none [options] -- <program> [args...]";

/// A program named after `--` (case 80): an absolute path, or a bare name
/// looked up on PATH. Never a relative path (it would name a file in
/// whatever folder the chat starts in), an option, or anything with a
/// control character.
pub fn valid_program(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('-')
        && !p.chars().any(char::is_control)
        && (rooted(p) || !p.chars().any(separator))
        && p != "/"
}

/// Whether a program path starts at a root, not at the folder the chat
/// starts in: a leading `/` on Unix; on Windows any path with a root
/// (`C:\x`, `\x`, `/x`, a UNC path), never `sub\x.exe`, `.\x.exe` or
/// the drive-relative `C:x.exe` (std 1.97.0 `Path::has_root`, `path.rs:2586-2589`). A path rooted
/// on the current drive names no file in the chat's folder, and was taken
/// before (three tests on Windows pass `/opt/...` programs).
fn rooted(p: &str) -> bool {
    std::path::Path::new(p).has_root()
}

/// Whether `p` is an absolute path on this OS: a leading `/` on Unix; on
/// Windows a drive or UNC prefix and a root (`C:\Users\u`), never `\temp`,
/// `/Users/u` or `C:temp` (std 1.97.0 `library/std/src/path.rs:2539-2540`).
/// The Windows test w5 found every `derm run` refused there because the home
/// was held to a leading `/` (WW5-4).
pub fn absolute(p: &str) -> bool {
    std::path::Path::new(p).is_absolute()
}

/// A path separator on this OS: `/` everywhere; on Windows `\\` too, and
/// `:`, which makes `C:x.exe` a path relative to the folder of drive C.
fn separator(c: char) -> bool {
    c == '/' || (cfg!(windows) && matches!(c, '\\' | ':'))
}

/// A chat id: 1 to 64 of `[A-Za-z0-9._-]`, not starting with `-` or `.`.
pub fn valid_chat(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with(['-', '.'])
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `host:port` for srt's allow list: a host name or IPv4 literal, or a
/// bracketed IPv6 literal, then a port. No wildcard: `derm run` widens srt's
/// network by named destinations only.
pub fn valid_host_port(s: &str) -> bool {
    let (host, port, v6) = if let Some(rest) = s.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (h, p, true),
            None => return false,
        }
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h, p, false),
            None => return false,
        }
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && if v6 {
            // BW6-12: any IPv6 literal, as srt 0.0.82 takes it.
            host.parse::<std::net::Ipv6Addr>().is_ok()
        } else {
            host.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        };
    host_ok && port.parse::<u16>().is_ok_and(|p| p > 0) && port.bytes().all(|b| b.is_ascii_digit())
}

/// Codex's `-c` is a clap global argument, and clap 4.5.58 keeps one side
/// of it: given both before and after a subcommand, the root's are dropped
/// (`clap_builder` `parser/arg_matcher.rs:53-78`; run against Codex 0.163.0,
/// Mac test w5 retest 4, MW5-15). derm's own `-c` pairs go right after a
/// session subcommand that is the first word, and first otherwise; so a
/// session subcommand later in the words with a `-c` after it would drop
/// derm's pairs and the chat would run untapped and unrecorded without a
/// word. That command line is refused, with the way to write it.
fn codex_config_split(rest: &[String]) -> Option<String> {
    // Where derm's own `-c` pairs sit: after a leading session subcommand,
    // else at the root (`wire_export`, the tap's pairs). clap keeps a global
    // `-c` from the deepest level that has one, so a user's `-c` after any
    // subcommand below that level drops derm's (fix pass 4's review,
    // FP4-S1: `exec resume`, `agents`). Any deeper level lives under one of
    // these names, so naming the next level is enough.
    let lead = rest
        .first()
        .filter(|w| super::tap::CODEX_SESSION_SUBCOMMANDS.contains(&w.as_str()))
        .map(String::as_str);
    let below: &[&str] = match lead {
        None => CODEX_ROOT_SUBCOMMANDS,
        Some("exec" | "e") => CODEX_EXEC_SUBCOMMANDS,
        Some("app-server") => CODEX_APP_SERVER_SUBCOMMANDS,
        Some(_) => &[],
    };
    let from = usize::from(lead.is_some());
    let config = |w: &String| {
        w == "-c"
            || w == "--config"
            || w.starts_with("--config=")
            || (w.starts_with("-c") && !w.starts_with("--") && w.len() > 2)
    };
    let sub = (from..rest.len())
        .find(|&i| below.contains(&rest[i].as_str()) && rest[i + 1..].iter().any(config))?;
    let word = &rest[sub];
    Some(match lead {
        None if super::tap::CODEX_SESSION_SUBCOMMANDS.contains(&word.as_str()) => format!(
            "codex: put {word:?} first (derm run codex -- {word} ...): Codex keeps `-c` from \
             one side of a subcommand only, so a `-c` after {word:?} would drop derm's own and \
             this chat would run untapped and unrecorded"
        ),
        _ => format!(
            "codex: put your `-c` before {word:?}: Codex keeps `-c` from the deepest \
             subcommand that has one, so a `-c` after {word:?} would drop derm's own and this \
             chat would run untapped and unrecorded"
        ),
    })
}

/// Codex 0.163.0's subcommands at its root, with their aliases and the
/// hidden ones (`codex-rs/cli/src/main.rs:147-237`, `codex --help`; the
/// re-review's R1 added `cloud-tasks`, `responses-api-proxy` and
/// `stdio-to-uds`; `migrate-nfs-db` from 0.167.2, `main.rs:219-220`).
pub(crate) const CODEX_ROOT_SUBCOMMANDS: &[&str] = &[
    "agents",
    "tcp-tunnel",
    "exec",
    "e",
    "review",
    "login",
    "logout",
    "mcp",
    "plugin",
    "app-server",
    "remote-control",
    "app",
    "completion",
    "update",
    "doctor",
    "sandbox",
    "debug",
    "execpolicy",
    "apply",
    "a",
    "resume",
    "queue",
    "archive",
    "delete",
    "migrate-rollouts",
    "migrate-nfs-db",
    "unarchive",
    "fork",
    "cloud",
    "cloud-tasks",
    "exec-server",
    "features",
    "responses-api-proxy",
    "stdio-to-uds",
    "help",
];

/// `codex exec`'s own subcommands (`codex-rs/exec/src/cli.rs:172-182`).
const CODEX_EXEC_SUBCOMMANDS: &[&str] = &["resume", "fork", "review", "help"];

/// `codex app-server`'s own subcommands (`codex app-server --help`, 0.163.0,
/// and the hidden `generate-internal-json-schema`, `main.rs:642-643`).
pub(crate) const CODEX_APP_SERVER_SUBCOMMANDS: &[&str] = &[
    "daemon",
    "proxy",
    "generate-ts",
    "generate-json-schema",
    "generate-internal-json-schema",
    "help",
];

pub fn parse(args: &[String]) -> Result<Args, String> {
    let Some(id) = args.first() else {
        return Err(USAGE.to_string());
    };
    // No harness id: options first, the program after `--` (case 80).
    let by_argv = id.starts_with("--");
    let harness = match harness::find(id) {
        _ if by_argv => &harness::OTHER,
        Some(h) => h,
        None if harness::NOT_RUN.contains(&id.as_str()) => {
            return Err(format!(
                "derm run does not start {id}: its preset names no agent command line to wrap"
            ))
        }
        None => {
            return Err(format!(
                "unknown harness {id:?}; for a command line derm has no preset for, \
                 give it after --: derm run --boundary <b> -- {id} ...\n{USAGE}"
            ))
        }
    };
    let mut out = Args {
        harness,
        boundary: Boundary::None,
        chat: None,
        cwd: None,
        gateway_url: None,
        model_url: None,
        allow_hosts: Vec::new(),
        kit: None,
        no_daemon: false,
        no_tap: false,
        asks_allow: false,
        dry_run: false,
        tier: None,
        taint: None,
        account: None,
        ungated: false,
        rest: Vec::new(),
        program: None,
    };
    let mut boundary = None;
    let mut i = if by_argv { 0 } else { 1 };
    while i < args.len() {
        let a = args[i].as_str();
        let mut take = |name: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match a {
            "--" => {
                out.rest = args[i + 1..].to_vec();
                break;
            }
            "--boundary" => {
                boundary = Some(match take("--boundary")?.as_str() {
                    "sbx" => Boundary::Sbx,
                    "srt" => Boundary::Srt,
                    "none" => Boundary::None,
                    other => return Err(format!("--boundary is sbx, srt or none, not {other:?}")),
                })
            }
            "--chat" => {
                let v = take("--chat")?;
                if !valid_chat(&v) {
                    return Err(format!("--chat {v:?}: 1 to 64 of A-Z a-z 0-9 . _ -"));
                }
                out.chat = Some(v);
            }
            "--cwd" => out.cwd = Some(take("--cwd")?),
            "--gateway-url" => out.gateway_url = Some(take("--gateway-url")?),
            "--model-url" => out.model_url = Some(take("--model-url")?),
            "--allow-host" => {
                let v = take("--allow-host")?;
                if !valid_host_port(&v) {
                    return Err(format!("--allow-host {v:?}: give HOST:PORT, no wildcard"));
                }
                out.allow_hosts.push(v);
            }
            "--kit" => out.kit = Some(take("--kit")?),
            "--no-daemon" => out.no_daemon = true,
            "--no-tap" => out.no_tap = true,
            "--asks" => {
                let v = take("--asks")?;
                if v != "allow" {
                    return Err(format!("--asks {v:?}: the one value is allow"));
                }
                out.asks_allow = true;
            }
            "--dry-run" => out.dry_run = true,
            // Wave 6 (the wave 6 base): the two choices a person makes per
            // chat. Their effect is lanes 6A's and 6D's.
            "--tier" => {
                out.tier = Some(match take("--tier")?.as_str() {
                    "standard" => Tier::Standard,
                    "whole" => Tier::Whole,
                    other => return Err(format!("--tier is standard or whole, not {other:?}")),
                })
            }
            "--taint" => {
                out.taint = Some(match take("--taint")?.as_str() {
                    "ask" => TaintVerdict::Ask,
                    "deny" => TaintVerdict::Deny,
                    "record" => TaintVerdict::Record,
                    other => return Err(format!("--taint is ask, deny or record, not {other:?}")),
                })
            }
            "--ungated" => out.ungated = true,
            "--account" => {
                let v = take("--account")?;
                if !super::user::slug::plain_slug(&v) {
                    return Err(format!(
                        "--account {v:?}: a slug is 1 to {} of a-z, 0-9 and -, and not agent, agents or agent-*",
                        super::user::slug::SLUG_MAX
                    ));
                }
                if out.account.replace(v).is_some() {
                    return Err("--account given twice".into());
                }
            }
            other => {
                return Err(format!(
                    "unknown option {other:?}; harness arguments go after --\n{USAGE}"
                ))
            }
        }
        i += 1;
    }
    // The boundary is never assumed: running a harness with no sandbox is a
    // choice the command line states.
    out.boundary = boundary.ok_or("--boundary is required: sbx, srt or none")?;
    if by_argv {
        let Some(program) = out.rest.first().cloned() else {
            return Err(format!("no program after --\n{USAGE}"));
        };
        if !valid_program(&program) {
            return Err(format!(
                "{program:?}: give the program as an absolute path or a bare name on PATH"
            ));
        }
        out.rest.remove(0);
        // A preset's own command is that harness, with what derm knows of it.
        if let Some(h) = harness::by_command(&program) {
            out.harness = h;
        }
        out.program = Some(program);
    }
    if out.harness.id == "codex" {
        if let Some(why) = codex_config_split(&out.rest) {
            return Err(why);
        }
    }
    if out.boundary != Boundary::Srt && (!out.allow_hosts.is_empty() || out.model_url.is_some()) {
        return Err(
            "--allow-host and --model-url shape srt's allow list; they need --boundary srt".into(),
        );
    }
    if out.kit.is_some() && out.boundary != Boundary::Sbx {
        return Err("--kit needs --boundary sbx".into());
    }
    // An agent account is the chat's whole boundary on Linux (the accounts
    // build); under srt or sbx it would be a second one nobody asked for.
    if out.account.is_some() && out.boundary != Boundary::None {
        return Err("--account runs the chat as an agent account; it needs --boundary none".into());
    }
    if out.ungated && out.boundary != Boundary::None {
        return Err("--ungated is for an agent account's chat; it needs --boundary none".into());
    }
    // P3B-R4: macOS agent accounts start through the root helper (contract
    // C5); Windows has none.
    if out.account.is_some() && !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(
            "--account: agent accounts are Linux and macOS only (plans/toolkit_agent_accounts_plan.md, steps B and C)"
                .into(),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// WW5-4 (Windows test w5, 3.1): `derm run` held the home, `DERM_POLICY`,
    /// `CODEX_HOME` and `CLAUDE_CONFIG_DIR` to a leading `/`, so on Windows it
    /// refused every start ("HOME is not set to an absolute path") and read
    /// no Codex file. Fails on `2ce607d` on Windows, where `absolute` did not
    /// exist and the checks were `starts_with('/')`.
    /// The VM step planlive's line for C48 (tests/vm/planlive.py `C48_ARGV`,
    /// on wip/g4-plan; the two are kept the same by hand): an account chat
    /// with no boundary, so derm takes the account path. Without
    /// `--boundary none` the line names no boundary, and on the VM derm went
    /// for sbx (r-20261213-0738: "sbx is not installed").
    #[test]
    fn v3_planlives_c48_line_is_an_account_chat_with_no_boundary() {
        let words = s(&[
            "claude-code",
            "--boundary",
            "none",
            "--account",
            "box",
            "--cwd",
            "/srv/agents/pa",
            "--",
            "-p",
            "--input-format",
            "stream-json",
        ]);
        let a = parse(&words).unwrap();
        assert_eq!(a.harness.id, "claude-code");
        assert!(matches!(a.boundary, Boundary::None));
        assert_eq!(a.account.as_deref(), Some("box"));
        assert_eq!(a.cwd.as_deref(), Some("/srv/agents/pa"));
        // Without the flag the line names no boundary here, so it is not
        // the account path's own line.
        let without = s(&[
            "claude-code",
            "--account",
            "box",
            "--cwd",
            "/srv/agents/pa",
            "--",
            "-p",
        ]);
        assert!(!matches!(
            parse(&without).map(|a| a.boundary),
            Ok(Boundary::None)
        ));
    }

    #[test]
    fn ww5_4_an_absolute_path_is_one_for_this_os() {
        if cfg!(windows) {
            for p in [
                r"C:\Users\usern",
                r"C:\",
                r"\\?\C:\derm",
                r"\\server\share\x",
            ] {
                assert!(absolute(p), "{p}");
            }
            for p in ["/Users/usern", r"\temp", "C:temp", "usern", ""] {
                assert!(!absolute(p), "{p}");
            }
        } else {
            assert!(absolute("/home/u"));
            for p in [r"C:\Users\u", "home/u", ""] {
                assert!(!absolute(p), "{p}");
            }
        }
    }

    /// WW5-4's class on case 80's program: on Windows `sub\x.exe` holds no
    /// `/`, so it passed as a bare name, though it names a file in the chat's
    /// folder, which the agent writes.
    #[test]
    fn ww5_4_a_program_path_relative_on_this_os_is_refused() {
        assert!(valid_program("node"));
        assert!(!valid_program("sub/x"));
        assert!(!valid_program("./x"));
        if cfg!(windows) {
            for p in [
                r"C:\Program Files\nodejs\node.exe",
                "/opt/agent/bin/aider",
                r"\\srv\share\x.exe",
            ] {
                assert!(valid_program(p), "{p}");
            }
            for p in [
                r"sub\x.exe",
                r".\x.exe",
                r"..\x.exe",
                "C:x.exe",
                "x.exe:stream",
            ] {
                assert!(!valid_program(p), "{p}");
            }
        } else {
            assert!(valid_program("/usr/bin/node"));
        }
    }

    #[test]
    fn the_harness_args_after_the_separator_are_kept_whole() {
        let a = parse(&s(&[
            "pi",
            "--boundary",
            "srt",
            "--",
            "-c",
            "--model",
            "a b; rm -rf ~",
        ]))
        .unwrap();
        assert_eq!(a.harness.id, "pi");
        assert_eq!(a.boundary, Boundary::Srt);
        assert_eq!(a.rest, s(&["-c", "--model", "a b; rm -rf ~"]));
    }

    #[test]
    fn the_boundary_is_required_and_checked() {
        assert!(parse(&s(&["pi"])).unwrap_err().contains("required"));
        assert!(parse(&s(&["pi", "--boundary", "docker"])).is_err());
        assert!(parse(&s(&["pi", "--boundary"])).is_err());
    }

    #[test]
    fn a_command_line_with_no_preset_runs_as_other() {
        let a = parse(&s(&[
            "--boundary",
            "none",
            "--",
            "/opt/agent/bin/aider",
            "--model",
            "x",
        ]))
        .unwrap();
        assert_eq!(a.harness.id, "other");
        assert_eq!(a.program.as_deref(), Some("/opt/agent/bin/aider"));
        assert_eq!(a.rest, s(&["--model", "x"]));
        assert_eq!(a.boundary, Boundary::None);
        // A preset's command is that harness from a bare name only; a path
        // is an unknown program (security review L15; this test asserted
        // the opposite before).
        let c = parse(&s(&[
            "--boundary",
            "srt",
            "--",
            "/usr/bin/claude",
            "-p",
            "hi",
        ]))
        .unwrap();
        assert_eq!(c.harness.id, "other");
        let c2 = parse(&s(&["--boundary", "srt", "--", "claude"])).unwrap();
        assert_eq!(c2.harness.id, "claude-code");
        assert_eq!(c.program.as_deref(), Some("/usr/bin/claude"));
        assert_eq!(c.rest, s(&["-p", "hi"]));
        // The boundary is still required, and a program must follow `--`.
        assert!(parse(&s(&["--", "aider"]))
            .unwrap_err()
            .contains("required"));
        assert!(parse(&s(&["--boundary", "none", "--"]))
            .unwrap_err()
            .contains("no program"));
        assert!(parse(&s(&["--boundary", "none"]))
            .unwrap_err()
            .contains("no program"));
        // Relative paths, options and control characters are refused.
        for bad in ["./agent", "bin/agent", "-x", "", "/", "a\nb"] {
            assert!(
                parse(&s(&["--boundary", "none", "--", bad])).is_err(),
                "{bad:?}"
            );
        }
        // An unknown id names the form to use.
        assert!(parse(&s(&["aider", "--boundary", "none"]))
            .unwrap_err()
            .contains("-- aider"));
    }

    #[test]
    fn unknown_harnesses_and_options_are_refused() {
        assert!(parse(&s(&["vim", "--boundary", "none"]))
            .unwrap_err()
            .contains("unknown harness"));
        assert!(parse(&s(&["zed", "--boundary", "none"]))
            .unwrap_err()
            .contains("derm run does not start"));
        // Cursor's CLI is started since fix pass 1 for the Mac test w4
        // (MW4-8); it was refused here with Zed until then.
        assert_eq!(
            parse(&s(&["cursor", "--boundary", "none"]))
                .unwrap()
                .harness
                .command,
            "cursor-agent"
        );
        assert!(parse(&s(&["pi", "--boundary", "none", "--model", "x"]))
            .unwrap_err()
            .contains("after --"));
        assert!(parse(&s(&[])).is_err());
    }

    #[test]
    fn chat_ids_and_hosts_are_shaped() {
        assert!(valid_chat("chat-b_1.2"));
        for bad in ["", "-x", ".x", "a/b", "a b", &"a".repeat(65)] {
            assert!(!valid_chat(bad), "{bad:?}");
        }
        for ok in [
            "127.0.0.1:8811",
            "localhost:8080",
            "[::1]:4318",
            "api.example.com:443",
            // Box test w6, BW6-12: srt 0.0.82 takes any bracketed IPv6
            // literal (`domain-pattern.js:38-136`, node's `isIP`), the
            // IPv4-mapped form with its dotted tail too.
            "[::ffff:169.254.169.254]:443",
            "[64:ff9b::a9fe:a9fe]:443",
        ] {
            assert!(valid_host_port(ok), "{ok}");
        }
        for bad in [
            "*.example.com:443",
            "127.0.0.1",
            "h:0",
            "h:99999",
            "a b:1",
            "[::1]",
            "::1:443",
            "[::1.2]:443",
            "[a.b]:443",
            "[]:443",
            "[::ffff:1.2.3.4.5]:443",
        ] {
            assert!(!valid_host_port(bad), "{bad}");
        }
        assert!(parse(&s(&["pi", "--boundary", "srt", "--allow-host", "*:443"])).is_err());
    }

    /// The wave 6 base: `--tier` and `--taint`, each checked, each optional.
    #[test]
    fn tier_and_taint_are_read_and_checked() {
        let a = parse(&s(&[
            "claude-code",
            "--boundary",
            "srt",
            "--tier",
            "whole",
            "--taint",
            "record",
        ]))
        .unwrap();
        assert_eq!(a.tier, Some(Tier::Whole));
        assert_eq!(a.taint, Some(TaintVerdict::Record));
        let b = parse(&s(&["claude-code", "--boundary", "none"])).unwrap();
        assert_eq!((b.tier, b.taint), (None, None));
        for (flag, bad) in [
            ("--tier", "vendor"),
            ("--taint", "allow"),
            ("--taint", "ASK"),
        ] {
            let e = parse(&s(&["claude-code", "--boundary", "none", flag, bad])).unwrap_err();
            assert!(e.starts_with(flag), "{e}");
        }
        assert!(parse(&s(&["claude-code", "--boundary", "none", "--taint"])).is_err());
        // After `--` they are the harness's words, not derm's.
        let c = parse(&s(&[
            "claude-code",
            "--boundary",
            "none",
            "--",
            "--taint",
            "x",
        ]))
        .unwrap();
        assert_eq!(c.taint, None);
    }

    /// The accounts build, request L1-2: `--account` names a slug, once,
    /// with no boundary, on Linux.
    #[test]
    fn the_account_flag_is_a_slug_with_no_boundary() {
        let r = parse(&s(&[
            "claude-code",
            "--boundary",
            "none",
            "--account",
            "max",
        ]));
        // P3B-R4: macOS takes it too (contract C5's root helper).
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert_eq!(r.unwrap().account.as_deref(), Some("max"));
        } else {
            assert!(r.unwrap_err().contains("Linux and macOS only"));
        }
        assert_eq!(
            parse(&s(&["claude-code", "--boundary", "none"]))
                .unwrap()
                .account,
            None
        );
        for bad in [
            "MAX",
            "../x",
            "abcdefghijklmnop",
            "agent",
            "agents",
            "agent-x",
            "",
        ] {
            assert!(
                parse(&s(&["claude-code", "--boundary", "none", "--account", bad])).is_err(),
                "{bad}"
            );
        }
        assert!(parse(&s(&[
            "claude-code",
            "--boundary",
            "srt",
            "--account",
            "max"
        ]))
        .unwrap_err()
        .contains("needs --boundary none"));
        assert!(parse(&s(&[
            "claude-code",
            "--boundary",
            "none",
            "--account",
            "a",
            "--account",
            "b"
        ]))
        .is_err());
        assert!(parse(&s(&["claude-code", "--boundary", "none", "--account"])).is_err());
    }

    #[test]
    fn srt_and_sbx_options_need_their_boundary() {
        assert!(parse(&s(&["pi", "--boundary", "none", "--allow-host", "h:1"])).is_err());
        assert!(parse(&s(&["pi", "--boundary", "srt", "--kit", "x"])).is_err());
        assert!(parse(&s(&["pi", "--boundary", "sbx", "--kit", "x"])).is_ok());
    }

    /// MW5-15's Codex half: clap keeps one side of a global `-c` (Codex
    /// 0.163.0, clap 4.5.58), so a session subcommand that is not the first
    /// word, with `-c` after it, would drop every `-c` derm puts first: the
    /// chat would run untapped and unrecorded without a word. Refused.
    #[test]
    fn codex_with_config_on_both_sides_of_a_later_subcommand_is_refused() {
        for rest in [
            &["-m", "gpt", "exec", "-c", "a=1", "hi"][..],
            &["--full-auto", "exec", "--config", "a=1"][..],
            &["--full-auto", "exec", "--config=a=1"][..],
            &["-p", "work", "app-server", "-ca=1"][..],
        ] {
            let mut argv = s(&["codex", "--boundary", "none", "--"]);
            argv.extend(s(rest));
            let e = parse(&argv).unwrap_err();
            assert!(
                e.contains("first") && e.contains("untapped"),
                "{rest:?}: {e}"
            );
        }
        for rest in [
            &["exec", "-c", "a=1", "hi"][..],
            &["-c", "a=1", "fix the tests"][..],
            &["-m", "gpt", "exec", "hi"][..],
            &["-c", "a=1", "exec", "hi"][..],
            &["app-server"][..],
        ] {
            let mut argv = s(&["codex", "--boundary", "none", "--"]);
            argv.extend(s(rest));
            assert!(parse(&argv).is_ok(), "{rest:?}");
        }
        // Another harness's words are its own.
        let argv = s(&[
            "pi",
            "--boundary",
            "none",
            "--",
            "-m",
            "x",
            "exec",
            "-c",
            "a",
        ]);
        assert!(parse(&argv).is_ok());
    }

    /// Fix pass 4's review, FP4-S1: Codex keeps a global `-c` from the
    /// deepest level only, so a `-c` below derm's level is refused at every
    /// depth (`exec resume`, `e fork`, `exec review`, `agents`; run against
    /// the real 0.163.0 binary by the reviewer).
    #[test]
    fn fp4_s1_codex_nested_session_subcommand_with_config_is_refused() {
        for rest in [
            &["exec", "resume", "--last", "-c", "a=1"][..],
            &["e", "fork", "abc", "--config=a=1", "go"][..],
            &["exec", "review", "--uncommitted", "-ca=1"][..],
            &["agents", "-c", "a=1"][..],
            &["exec", "-m", "x", "resume", "--last", "--config", "a=1"][..],
            &["mcp", "list", "-c", "a=1"][..],
            &["app-server", "proxy", "-c", "a=1"][..],
            &["cloud-tasks", "-c", "a=1"][..],
            &["stdio-to-uds", "/x.sock", "-c", "a=1"][..],
            &["app-server", "generate-internal-json-schema", "-c", "a=1"][..],
        ] {
            let mut argv = s(&["codex", "--boundary", "none", "--"]);
            argv.extend(s(rest));
            let err = parse(&argv).expect_err(&format!("{rest:?} was accepted"));
            assert!(err.contains("untapped"), "{err}");
        }
        // A `-c` at derm's own level, or none below it, still runs.
        for rest in [
            &["exec", "-c", "a=1", "resume", "--last"][..],
            &["exec", "resume", "--last"][..],
            &["-c", "a=1", "exec", "hi"][..],
            &["exec", "-c", "a=1", "fix the review"][..],
            &["mcp", "list"][..],
        ] {
            let mut argv = s(&["codex", "--boundary", "none", "--"]);
            argv.extend(s(rest));
            assert!(parse(&argv).is_ok(), "{rest:?} was refused");
        }
    }

    /// Tony's call 6a: `--ungated` is read, and only with `--boundary none`.
    #[test]
    fn call_6a_ungated_needs_boundary_none() {
        let s = |w: &[&str]| w.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(
            parse(&s(&["pi", "--boundary", "none", "--ungated"]))
                .unwrap()
                .ungated
        );
        assert!(!parse(&s(&["pi", "--boundary", "none"])).unwrap().ungated);
        assert!(parse(&s(&["pi", "--boundary", "srt", "--ungated"]))
            .unwrap_err()
            .contains("--boundary none"));
    }
}
