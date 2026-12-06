//! F-1 (PG-F2, medium; wave A3, lane a3g): Codex's own stdio MCP servers
//! start through derm's tool shell.
//!
//! Codex 0.167.2 starts a stdio MCP server itself, as
//! `Command::new(<command>)` with the server's `args`, `env` and `cwd` and
//! no shell (`rmcp-client/src/stdio_server_launcher.rs:450-472` at
//! `rust-v0.167.2`), so before this a server named in Codex's config ran in
//! the chat's own domain, with the sign-in store in reach. Here the helper's
//! inner stage (after the chat's domain, before the harness) asks Codex for
//! its merged server list (`codex mcp list --json`, `cli/src/mcp_cmd.rs:
//! 690-778`) and puts two `-c` pairs per stdio server on Codex's line, after
//! derm's own: `mcp_servers.<name>.command=<tool dir>/prefix` and
//! `mcp_servers.<name>.args=["exec '<command>' '<arg>'…"]`. The prefix is a
//! tool entry whose interpreter is derm (F-2, condition C2-1), so derm makes
//! the tool domain before any shell starts, and only then runs
//! `/bin/bash -c` with that one string; the server's `env` and `cwd` are
//! Codex's to set on the prefix's process, and a `BASH_ENV` there is read
//! only inside the tool domain (review condition C1-1).
//!
//! The listing (research `auto_A3_f1r.md`, run 4, V by running 0.167.2):
//! - runs as the chat, in its domain and layer, with the harness's own
//!   `env` words, every `-c` pair on the line and the chat's folder (or
//!   Codex's `-C`), so Codex merges the same layers it will at start (R4);
//! - does network I/O when let: OAuth discovery for every HTTP server, up
//!   to 8 GETs of 5 s each (36 s seen), and a refresh of a stale sign-in
//!   (a POST seen; R1 to R5). So its one child runs under a further
//!   Landlock ruleset that handles TCP bind and connect and allows neither
//!   (ABI 4): 0.09 s, the same names and transports, no request, `auth.json`
//!   unchanged (R5, R8). A kernel below ABI 4 lists nothing;
//! - has a limit ([`LIMIT_SECS`]) as a backstop, then its process group is
//!   killed.
//!
//! Fail safe: a server not routed (its name is not a bare TOML key, its
//! words cannot be passed, or the listing failed) starts as before, and
//! the helper names it at the start ("PG-F2"). A quoted dotted key stops
//! every Codex start (R4 H), so derm never writes one.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::sys;

/// The listing's backstop: its process group is killed after this many
/// seconds, and every server stays on its start line.
pub(crate) const LIMIT_SECS: u64 = 10;
/// The most of the listing's output read (Codex prints one small object per
/// server).
const MAX_OUTPUT: u64 = 4 * 1024 * 1024;

/// What `derm run` tells the helper's inner stage, in the chat's spec.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CodexMcp {
    /// The tool shell's prefix inside the layer (`<tool dir>/prefix`).
    pub prefix: String,
    /// Where Codex's program is on the helper's argv: after `env` and its
    /// assignments.
    pub program: usize,
    /// Where the route pairs go on the helper's argv: right after derm's own
    /// `-c` pairs, past Codex's session subcommand.
    pub at: usize,
    /// derm's own servers, pinned on the line by derm (`derm_project`):
    /// left as derm pins them.
    #[serde(default)]
    pub own: Vec<String>,
    /// The listing's limit, in seconds.
    pub limit_secs: u64,
}

/// What the listing gives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Routes {
    /// `-c`, `<pair>`, … in order, for Codex's line.
    pub pairs: Vec<String>,
    /// The servers routed through the prefix.
    pub routed: Vec<String>,
    /// The stdio servers left on Codex's own start, with why.
    pub left: Vec<(String, &'static str)>,
}

/// Whether `name` is a bare TOML key (`A-Za-z0-9_-`, toml.io v1.0.0 "Keys"):
/// Codex splits a `-c` key on every `.` and reads no quotes
/// (`config/src/overrides.rs:18-22`), and a quoted dotted key stops every
/// Codex start (research R4 H). No `.` and no `=` either, so the key is the
/// one Codex reads.
pub(crate) fn bare_key(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `word` as one single-quoted POSIX shell word (`'` as `'\''`).
pub(crate) fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The prefix's one command string for a server: `exec '<command>'
/// '<arg>'…`, or `None` when a word holds a NUL (it cannot be an argument).
pub(crate) fn command_line(command: &str, args: &[String]) -> Option<String> {
    if command.is_empty() || command.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return None;
    }
    let mut line = format!("exec {}", quote(command));
    for a in args {
        line.push(' ');
        line.push_str(&quote(a));
    }
    Some(line)
}

/// A TOML value as Codex reads a `-c` value (`_x_ = <value>`,
/// `utils/cli/src/config_override.rs:96-100`), written by `toml_edit`
/// (derm's own Codex pins are written the same way, `project::codex_pins`).
fn toml_string(s: &str) -> String {
    toml_edit::Value::from(s).to_string().trim().to_string()
}

fn toml_strings(v: &[String]) -> String {
    let mut a = toml_edit::Array::new();
    for s in v {
        a.push(s.as_str());
    }
    toml_edit::Value::Array(a).to_string().trim().to_string()
}

/// The pure part: from `codex mcp list --json`'s text, the `-c` pairs that
/// start every stdio server through `prefix`, and the servers left out.
/// HTTP servers start no process and are skipped; disabled stdio servers are
/// routed too (a pair sets no `enabled`), so one enabled later still starts
/// through the prefix. `own` are derm's own servers, left as derm pins them.
pub(crate) fn routes(list_json: &str, prefix: &str, own: &[String]) -> Result<Routes, String> {
    let v: serde_json::Value = serde_json::from_str(list_json)
        .map_err(|e| format!("Codex's server list is not JSON ({e})"))?;
    let entries = v
        .as_array()
        .ok_or("Codex's server list is not a JSON array")?;
    let mut r = Routes::default();
    for e in entries {
        let name = e
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or("an entry in Codex's server list has no name")?;
        let t = e.get("transport");
        let kind = t
            .and_then(|t| t.get("type"))
            .and_then(serde_json::Value::as_str);
        if kind != Some("stdio") || own.iter().any(|o| o == name) {
            continue;
        }
        if !bare_key(name) {
            r.left.push((
                name.to_string(),
                "its name is not a bare TOML key, which a -c pair cannot name",
            ));
            continue;
        }
        let command = t
            .and_then(|t| t.get("command"))
            .and_then(serde_json::Value::as_str);
        // `args` may be absent or null (`env` and `cwd` are null when unset,
        // the fixture's `env: null`).
        let args: Option<Vec<String>> = match t.and_then(|t| t.get("args")) {
            None | Some(serde_json::Value::Null) => Some(Vec::new()),
            Some(serde_json::Value::Array(a)) => {
                a.iter().map(|x| x.as_str().map(str::to_string)).collect()
            }
            Some(_) => None,
        };
        let Some(line) = command.zip(args).and_then(|(c, a)| command_line(c, &a)) else {
            r.left.push((
                name.to_string(),
                "its command or arguments cannot be passed as words",
            ));
            continue;
        };
        r.pairs.extend([
            "-c".to_string(),
            format!("mcp_servers.{name}.command={}", toml_string(prefix)),
            "-c".to_string(),
            format!("mcp_servers.{name}.args={}", toml_strings(&[line])),
        ]);
        r.routed.push(name.to_string());
    }
    Ok(r)
}

/// Every `-c` pair on Codex's line, in order, as `-c`, `<value>`: clap takes
/// `-c V`, `--config V`, `--config=V` and `-cV` (`config_override.rs:28-35`,
/// a global argument); nothing after `--`.
pub(crate) fn config_pairs(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        let value = match a {
            "-c" | "--config" => {
                i += 1;
                args.get(i).cloned()
            }
            _ => a
                .strip_prefix("--config=")
                .or_else(|| a.strip_prefix("-c").filter(|r| !r.is_empty()))
                .map(str::to_string),
        };
        if let Some(v) = value {
            out.extend(["-c".to_string(), v]);
        }
        i += 1;
    }
    out
}

/// The listing's argv, from the helper's (`env K=V… <codex> <words>`):
/// the same `env` words and program, every `-c` pair on the line, then
/// `mcp list --json`.
pub(crate) fn listing_argv(argv: &[String], m: &CodexMcp) -> Result<Vec<String>, String> {
    if m.program >= argv.len() || m.at <= m.program || m.at > argv.len() {
        return Err(format!(
            "the line has {} words, not Codex at {} and derm's pairs before {}",
            argv.len(),
            m.program,
            m.at
        ));
    }
    let mut out: Vec<String> = argv[..=m.program].to_vec();
    out.extend(config_pairs(&argv[m.program + 1..]));
    out.extend(["mcp".into(), "list".into(), "--json".into()]);
    Ok(out)
}

/// Why the listing does not run on a kernel at `abi`, or `None`.
pub(crate) fn not_listed_at(abi: i64) -> Option<String> {
    (abi < sys::NET_ABI).then(|| {
        format!(
            "Landlock ABI {abi} has no network rights (ABI {}, Linux 6.7), and derm does not run the listing with its network on",
            sys::NET_ABI
        )
    })
}

/// In the listing's child, before its exec: one more Landlock ruleset,
/// stacked on the chat's domain, that handles TCP bind and connect and
/// allows neither (the research's `llnet`, R8). Only raw syscalls, as a
/// `pre_exec` needs.
fn deny_tcp() -> std::io::Result<()> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let abi = sys::abi();
    if abi < sys::NET_ABI {
        return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
    }
    let attr = sys::RulesetAttr {
        handled_access_fs: 0,
        handled_access_net: sys::NET_BIND_TCP | sys::NET_CONNECT_TCP,
        scoped: 0,
    };
    // SAFETY: `attr` lives across the call; the size is the part of it the
    // kernel at this ABI reads (at least 16 from ABI 4).
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const sys::RulesetAttr,
            sys::attr_size(abi),
            0u32,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a new descriptor the kernel returned and nothing else owns.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    // SAFETY: prctl with integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a ruleset descriptor and no flags.
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            std::os::fd::AsRawFd::as_raw_fd(&ruleset),
            0u32,
        )
    };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Runs the listing: no TCP ([`deny_tcp`]), stdin null, stderr dropped,
/// stdout read, its own process group, killed whole at `limit` or when it
/// ends. `Err` says why there is no list.
pub(crate) fn list(
    argv: &[String],
    cwd: Option<&std::path::Path>,
    limit: Duration,
) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_remove(super::SPEC_VAR)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    // SAFETY: `deny_tcp` makes raw syscalls only, as a child between fork
    // and exec may.
    unsafe {
        cmd.pre_exec(deny_tcp);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{} could not start without TCP: {e}", argv[0]))?;
    let pid = child.id() as i32;
    let out = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(o) = out {
            let _ = o.take(MAX_OUTPUT).read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    let deadline = std::time::Instant::now() + limit;
    // Waited for with WNOWAIT, so the child stays a zombie, and its group's
    // id cannot be reused, until the group is killed below.
    let ended = loop {
        // SAFETY: a zeroed siginfo the kernel fills; the child's own pid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if r != 0 {
            break Err(format!("waitid: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: the kernel filled `info`, or left it zeroed (WNOHANG).
        if unsafe { info.si_pid() } != 0 {
            break Ok(true);
        }
        if std::time::Instant::now() >= deadline {
            break Ok(false);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // SAFETY: SIGKILL to the listing's own group (its pid, `process_group(0)`).
    unsafe {
        libc::killpg(pid, libc::SIGKILL);
    }
    let status = child.wait().map_err(|e| format!("waiting for it: {e}"))?;
    if !ended? {
        return Err(format!("no answer within {}s", limit.as_secs()));
    }
    if !status.success() {
        return Err(format!("it ended with {status}"));
    }
    let buf = rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| "its output did not end".to_string())?;
    String::from_utf8(buf).map_err(|_| "its output is not UTF-8".to_string())
}

/// What the helper's inner stage runs: the listing, then the helper's argv
/// with the route pairs at `m.at`, and the line it says. On any failure the
/// argv is unchanged and the line says every server starts directly.
pub(crate) fn route(m: &CodexMcp, argv: &[String], abi: i64) -> (Vec<String>, String) {
    let unchanged = |why: String| {
        (
            argv.to_vec(),
            format!(
                "derm {}: Codex's MCP servers were not listed ({why}); each stdio server Codex starts from its config starts directly in this chat's domain, with the sign-in store in reach (PG-F2)",
                super::SUBCOMMAND
            ),
        )
    };
    if let Some(why) = not_listed_at(abi) {
        return unchanged(why);
    }
    if !crate::run::mount::plain(&m.prefix) {
        return unchanged(format!("{:?} is not a plain absolute path", m.prefix));
    }
    let largv = match listing_argv(argv, m) {
        Ok(a) => a,
        Err(why) => return unchanged(why),
    };
    let cwd =
        crate::run::user::chat::codex_cd(&argv[m.program + 1..]).map(std::path::PathBuf::from);
    let text = match list(&largv, cwd.as_deref(), Duration::from_secs(m.limit_secs)) {
        Ok(t) => t,
        Err(why) => return unchanged(format!("codex mcp list: {why}")),
    };
    let r = match routes(&text, &m.prefix, &m.own) {
        Ok(r) => r,
        Err(why) => return unchanged(why),
    };
    let mut out = argv.to_vec();
    out.splice(m.at..m.at, r.pairs.iter().cloned());
    (out, line(&r))
}

/// The start's line for what [`routes`] found.
pub(crate) fn line(r: &Routes) -> String {
    let mut s = format!("derm {}: ", super::SUBCOMMAND);
    if r.routed.is_empty() {
        s.push_str("Codex's config names no stdio MCP server derm routes");
    } else {
        s.push_str(&format!(
            "Codex's stdio MCP servers start through derm's tool shell, without the sign-in store: {}",
            r.routed.join(", ")
        ));
    }
    if !r.left.is_empty() {
        let left: Vec<String> = r
            .left
            .iter()
            .map(|(n, why)| format!("{n:?} ({why})"))
            .collect();
        s.push_str(&format!(
            "; started directly in this chat's domain, with the store in reach (PG-F2): {}",
            left.join(", ")
        ));
    }
    s
}

#[cfg(test)]
mod tests;
