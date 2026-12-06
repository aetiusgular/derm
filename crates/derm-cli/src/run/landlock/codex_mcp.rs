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
//! 690-778`) and puts two `-c` pairs per stdio server on Codex's line, last
//! ([`route_at`]): `mcp_servers.<name>.command=<tool dir>/prefix` and
//! `mcp_servers.<name>.args=["exec '<command>' '<arg>'…"]`. The prefix is a
//! tool entry whose interpreter is derm (F-2, condition C2-1), so derm makes
//! the tool domain before any shell starts, and only then runs
//! `/bin/bash -c` with that one string; the server's `env` and `cwd` are
//! Codex's to set on the prefix's process, and a `BASH_ENV` there is read
//! only inside the tool domain (review condition C1-1). The dynamic
//! loader's variables in that `env` would reach a dynamically linked derm
//! before its domain, so they are set empty on the line and set again in
//! the one string ([`loader_var`], fix round 1, review R1-1).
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
//! What a config chooses cannot opt a server out (fix round 2, review
//! RR-2): a project's `.codex/config.toml` is tool-writable once the
//! project is trusted, so every reason a server could not be routed that
//! such a config can cause either turns the server off on Codex's line
//! (`-c mcp_servers.<name>.enabled=false`, for a bare name: its words
//! cannot be passed, or an `env` name derm cannot check, [`routes`]) or
//! refuses the start (an enabled server whose name holds a `.`, which a
//! `-c` pair can neither route nor turn off, fix round 3, RR2-2; a listing
//! that failed, timed out or is not Codex's list, [`route`]). A name Codex
//! never starts is only named. Only what the person's own line or the
//! machine decides still leaves every server on Codex's own start, named at
//! the start ("PG-F2"): Landlock below ABI 4, a line the listing cannot
//! follow ([`scan_line`]). A quoted dotted key stops every Codex start (R4
//! H), so derm never writes one.
//!
//! This holds for the config Codex has at the chat's start, which is when
//! derm lists. Codex reads its config files again for a new thread, a `/cd`
//! and an MCP reload in the same process, keeping only the `-c` pairs
//! (review RR2-1, V by read and run); a server added or changed after the
//! listing is neither routed nor checked. Fix round 3 keeps the tool
//! commands from making that change: the Codex home is out of their reach
//! (N-1 (d)), and the project `.codex` on Codex's folder chain is
//! read-only in the layer for the chat's life (`mount::config_args`).
//!
//! Codex's trust in a project can change after the listing (finding R7-F1,
//! high): the listing leaves out an untrusted project's servers, and
//! `thread/start`, so `codex exec` and a TUI's `/new`, then trusts the
//! folder by itself, reads the config again and starts them
//! (`app-server/src/request_processors/thread_processor.rs:1478-1533`; a
//! TUI's trust prompt does the same on the person's yes). So derm does not
//! guess Codex's trust: it lists once more from each folder whose
//! `.codex/config.toml` could become a project layer
//! (`codex_project::layer_candidates`), with that folder's whole chain
//! trusted for that listing alone ([`trusted_pair`]). A server only such a
//! listing names is defined on Codex's line and off for the chat
//! ([`routes_with`]): a route alone would define it, and so start it, in a
//! project the person never trusted.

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
    /// R7-F1: the folders of Codex's chain this chat's commands write in,
    /// by real path (`Layer::config_dirs`): a command can make any of them
    /// the project's root, with a `.git`.
    #[serde(default)]
    pub covered: Vec<String>,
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
    /// Of those, the ones Codex lists as disabled: routed the same, so one
    /// enabled later still starts through the prefix, but they do not start
    /// now (review R1-6).
    pub off: Vec<String>,
    /// The stdio servers left on Codex's own start, with why: since fix
    /// round 2 only disabled ones no `-c` pair can name, since round 3
    /// (RR2-2) those whose name holds a `.` (they do not start; an enabled
    /// one refuses the start, [`routes`]).
    pub left: Vec<(String, &'static str)>,
    /// Fix round 3, review RR2-2: the stdio servers whose name Codex itself
    /// never starts ([`codex_starts`]): nothing to route, turn off or
    /// refuse; named at the start.
    pub never: Vec<String>,
    /// The stdio servers turned off on Codex's line
    /// (`-c mcp_servers.<name>.enabled=false`), with why: what the config
    /// gives derm cannot be passed or checked (fix round 2, RR-1, RR-2).
    pub stopped: Vec<(String, &'static str)>,
    /// Per server, the dynamic loader's variables in its `env` that derm
    /// empties until the tool domain ([`loader_var`], review R1-1).
    pub emptied: Vec<(String, Vec<String>)>,
    /// R7-F1: the stdio servers only a project config Codex does not use
    /// now names: defined on Codex's line and off for this chat.
    pub waiting: Vec<String>,
}

/// glibc's own list of the variables its loader and libc read that it
/// removes for a set-user-ID program (`UNSECURE_ENVVARS`,
/// `sysdeps/generic/unsecvars.h`): the variables that must not reach a
/// program running with rights its caller should not lend, which is derm
/// as the prefix's interpreter before it makes the tool domain (review
/// R1-1). The 34 names of glibc-2.39 (CI's and the cloud's ubuntu-24.04),
/// with `LD_PROFILE_OUTPUT`, which the 2.43 line adds (it drops
/// `LD_HWCAP_MASK`, kept here; Ubuntu 26.04, the VM's, ships 2.43), and the
/// tunable alias `MALLOC_CHECK_` (`elf/dl-tunables.list:32`), which glibc
/// does not list (fix round 2, review RR-5). Every `LD_` name is treated
/// the same ([`loader_var`]).
pub(crate) const LOADER_VARS: &[&str] = &[
    "GCONV_PATH",
    "GETCONF_DIR",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LD_AUDIT",
    "LD_BIND_NOT",
    "LD_BIND_NOW",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_DYNAMIC_WEAK",
    "LD_HWCAP_MASK",
    "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH",
    "LD_PRELOAD",
    "LD_PROFILE",
    "LD_PROFILE_OUTPUT",
    "LD_SHOW_AUXV",
    "LD_VERBOSE",
    "LD_WARN",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_ARENA_MAX",
    "MALLOC_ARENA_TEST",
    "MALLOC_CHECK_",
    "MALLOC_MMAP_MAX_",
    "MALLOC_MMAP_THRESHOLD_",
    "MALLOC_PERTURB_",
    "MALLOC_TOP_PAD_",
    "MALLOC_TRACE",
    "MALLOC_TRIM_THRESHOLD_",
    "NIS_PATH",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "TMPDIR",
    "TZDIR",
];

/// Whether a server's `env` variable `name` is one the dynamic loader or
/// libc may act on in derm before its domain: glibc's list above, or any
/// `LD_` name. Codex sets a server's `env` on the prefix's process, whose
/// interpreter is derm, so for a dynamically linked derm `ld.so` reads
/// these first (`LD_PRELOAD`, `LD_AUDIT` and `LD_LIBRARY_PATH` load code;
/// `elf/rtld.c` `process_envvars_default` at glibc-2.39; V, run:
/// `preloadRead=1` from derm before the fix). derm sets each one found to
/// the empty string on Codex's line (`-c mcp_servers.<n>.env.<NAME>=""`):
/// glibc loads nothing for an empty `LD_PRELOAD` (`handle_preload_list`,
/// `while (*p != '\0')`), `LD_AUDIT` (`audit_list_add_string`, "Empty
/// strings do not load anything") or `LD_LIBRARY_PATH` (`_dl_init_paths`,
/// `*llp != '\0'`); and sets it again inside the tool domain, for the
/// server alone ([`command_line`]).
/// Only a name `export` takes is one of these; a name it does not take is
/// never left as inert: glibc's loader ends a name at its first `=`
/// (`process_envvars_default`, `while (envline[len] != '\0' && envline[len]
/// != '=')`), so the key `LD_PRELOAD=/p/x.so:` is `LD_PRELOAD` to it (fix
/// round 2, review RR-1, run). Such a server is not started ([`env_check`]).
pub(crate) fn loader_var(name: &str) -> bool {
    shell_name(name) && (name.starts_with("LD_") || LOADER_VARS.contains(&name))
}

/// A name `export` takes as it is (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn shell_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The server names Codex 0.167.2 starts: `^[a-zA-Z0-9_:@/.-]+$`, checked
/// before every start of a server from its config, and a name that does
/// not match fails ("Invalid MCP server name", `validate_mcp_server_name`,
/// `codex-mcp/src/rmcp_client.rs:347-349, 1106-1115` at `rust-v0.167.2`;
/// V by run in review RR2-2: `"x y"` and `"é"` never started).
pub(crate) fn codex_starts(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:@/.-".contains(&b))
}

/// Fix round 3, review RR2-2: whether a `-c` pair can name the server
/// `name`, among the names Codex starts ([`codex_starts`]). Codex splits a
/// `-c` word at its first `=` and trims the key
/// (`utils/cli/src/config_override.rs:51-66`), then splits the key on
/// every `.` and reads no quotes (`config/src/overrides.rs:18-22`), and a
/// quoted dotted key stops every Codex start (research R4 H). Of the
/// characters Codex allows, only `.` breaks that: `:`, `@` and `/` are
/// taken as they are (V by run in RR2-2: `-c mcp_servers.a:b.enabled=false`
/// and `mcp_servers.u@h/p.enabled=false` stopped those servers).
pub(crate) fn pair_key(name: &str) -> bool {
    codex_starts(name) && !name.contains('.')
}

/// `word` as one single-quoted POSIX shell word (`'` as `'\''`).
pub(crate) fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The prefix's one command string for a server: `export <NAME>='<value>';`
/// for each loader variable derm emptied on Codex's line (set again here,
/// inside the tool domain, for the server alone), then `exec '<command>'
/// '<arg>'…`; `None` when a word or a value holds a NUL (it cannot be an
/// argument or a variable) or a name is not one `export` takes.
pub(crate) fn command_line(
    command: &str,
    args: &[String],
    restore: &[(String, String)],
) -> Option<String> {
    if command.is_empty() || command.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return None;
    }
    let mut line = String::new();
    for (k, v) in restore {
        if !shell_name(k) || v.contains('\0') {
            return None;
        }
        line.push_str(&format!("export {k}={}; ", quote(v)));
    }
    line.push_str(&format!("exec {}", quote(command)));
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

/// Why a server's `env` or `env_vars` cannot be checked, said at the start.
const ENV_NAME: &str = "an env name derm cannot check";
const ENV_SHAPE: &str = "its env or env_vars is not the shape Codex lists";

/// The names to empty on Codex's line, and the `env` ones with their
/// values to set again in the tool domain.
type LoaderEnv = (Vec<String>, Vec<(String, String)>);

/// The loader variables ([`loader_var`]) a listed stdio server's `env`
/// and `env_vars` name: the names to empty on Codex's line, and the `env`
/// ones with their values, to set again inside the tool domain (an
/// `env_vars` one takes its value from Codex's own environment, which derm
/// does not read here, so the server gets it empty). `Err` with why when
/// a name is not a plain shell name ([`shell_name`]; review RR-1: one with
/// a `=` is a loader variable to glibc, and a `-c` pair cannot name it), or
/// `env` or `env_vars` is not the shape Codex lists (`env`: an object of
/// strings or null; `env_vars`: names, or objects with a `name`).
fn env_check(t: Option<&serde_json::Value>) -> Result<LoaderEnv, &'static str> {
    use serde_json::Value;
    let mut empty: Vec<String> = Vec::new();
    let mut restore = Vec::new();
    match t.and_then(|t| t.get("env")) {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            for (k, v) in m {
                if !shell_name(k) {
                    return Err(ENV_NAME);
                }
                let v = v.as_str().ok_or(ENV_SHAPE)?;
                if loader_var(k) {
                    empty.push(k.clone());
                    restore.push((k.clone(), v.to_string()));
                }
            }
        }
        Some(_) => return Err(ENV_SHAPE),
    }
    match t.and_then(|t| t.get("env_vars")) {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) => {
            for x in a {
                let n = match x {
                    Value::String(n) => n.as_str(),
                    Value::Object(o) => o.get("name").and_then(Value::as_str).ok_or(ENV_SHAPE)?,
                    _ => return Err(ENV_SHAPE),
                };
                if !shell_name(n) {
                    return Err(ENV_NAME);
                }
                if loader_var(n) && !empty.iter().any(|e| e == n) {
                    empty.push(n.to_string());
                }
            }
        }
        Some(_) => return Err(ENV_SHAPE),
    }
    Ok((empty, restore))
}

/// The entries of `codex mcp list --json`'s text.
fn entries_of(list_json: &str) -> Result<Vec<serde_json::Value>, String> {
    let v: serde_json::Value = serde_json::from_str(list_json)
        .map_err(|e| format!("Codex's server list is not JSON ({e})"))?;
    match v {
        serde_json::Value::Array(a) => Ok(a),
        _ => Err("Codex's server list is not a JSON array".into()),
    }
}

fn name_of(e: &serde_json::Value) -> Result<&str, String> {
    e.get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "an entry in Codex's server list has no name".to_string())
}

fn kind_of(e: &serde_json::Value) -> Option<&str> {
    e.get("transport")?.get("type")?.as_str()
}

fn is_on(e: &serde_json::Value) -> bool {
    e.get("enabled").and_then(serde_json::Value::as_bool) != Some(false)
}

/// [`routes_with`] for a chat with no project config.
#[cfg(test)]
pub(crate) fn routes(list_json: &str, prefix: &str, own: &[String]) -> Result<Routes, String> {
    routes_with(list_json, &[], prefix, own)
}

/// The pure part: from `codex mcp list --json`'s text, the `-c` pairs that
/// start every stdio server through `prefix`, and the servers left out or
/// turned off. HTTP servers start no process and are skipped; disabled
/// stdio servers are routed too (a pair sets no `enabled`), so one enabled
/// later still starts through the prefix. `own` are derm's own servers,
/// left as derm pins them but for the loader variables in their `env`,
/// which are emptied too (review R1-1: derm pins no `env` for
/// `derm_project`).
///
/// The config at the start cannot opt a server out (fix round 2, RR-1,
/// RR-2): a server whose words cannot be passed or whose `env` names derm
/// cannot check is turned off (`-c mcp_servers.<name>.enabled=false`, which
/// the real Codex 0.167.2 honours over the config's own `enabled = true`,
/// V by run); an enabled server whose name holds a `.` can be neither
/// routed nor turned off ([`pair_key`]), so `Err` refuses the start, naming
/// it. A name with `:`, `@` or `/` is routed like any other, and a name
/// Codex never starts ([`codex_starts`]) is only named (fix round 3,
/// RR2-2). `Err` too for a text that is not Codex's list.
///
/// `trusted` are the listings with the project trusted (R7-F1). A server
/// in `list_json` keeps that listing's command, since the project may stay
/// untrusted, and the loader variables any of them adds are emptied too:
/// Codex merges a server's `env` key by key, so a project trusted later
/// would add its `LD_PRELOAD` to the person's own routed server. A stdio
/// server only `trusted` names is defined and off ([`Routes::waiting`]),
/// with nothing of its config on the line.
pub(crate) fn routes_with(
    list_json: &str,
    trusted: &[String],
    prefix: &str,
    own: &[String],
) -> Result<Routes, String> {
    let entries = &entries_of(list_json)?;
    let mut later: std::collections::BTreeMap<String, Vec<serde_json::Value>> = Default::default();
    for t in trusted {
        for e in entries_of(t)? {
            later.entry(name_of(&e)?.to_string()).or_default().push(e);
        }
    }
    let mut r = Routes::default();
    let mut refuse: Vec<String> = Vec::new();
    let empty_pairs = |name: &str, names: &[String], pairs: &mut Vec<String>| {
        for k in names {
            pairs.extend([
                "-c".to_string(),
                format!("mcp_servers.{name}.env.{k}={}", toml_string("")),
            ]);
        }
    };
    let stop = |name: &str, why: &'static str, r: &mut Routes| {
        r.pairs.extend([
            "-c".to_string(),
            format!("mcp_servers.{name}.enabled=false"),
        ]);
        r.stopped.push((name.to_string(), why));
    };
    for e in entries {
        let name = name_of(e)?;
        let t = e.get("transport");
        let others = later.remove(name).unwrap_or_default();
        one_kind(name, std::iter::once(e).chain(&others))?;
        if kind_of(e) != Some("stdio") {
            continue;
        }
        let enabled = is_on(e);
        if !codex_starts(name) {
            // Fix round 3, RR2-2: Codex never starts it, so there is
            // nothing to route, turn off or refuse.
            r.never.push(name.to_string());
            continue;
        }
        if !pair_key(name) {
            // A `.`: no `-c` pair can name it, neither a route nor
            // `enabled=false`.
            if enabled || others.iter().any(is_on) {
                refuse.push(format!("{name:?}"));
            } else {
                r.left.push((
                    name.to_string(),
                    "disabled, and its name holds a '.', which no -c pair can name",
                ));
            }
            continue;
        }
        let env = env_check(t).and_then(|(empty, restore)| {
            // R7-F1: the loader variables a project config adds when it is
            // trusted later.
            let mut added: Vec<String> = Vec::new();
            for o in &others {
                for k in env_check(o.get("transport"))?.0 {
                    if !empty.contains(&k) && !added.contains(&k) {
                        added.push(k);
                    }
                }
            }
            Ok((empty, restore, added))
        });
        let (mut empty, restore, added) = match env {
            Ok(env) => env,
            Err(why) => {
                stop(name, why, &mut r);
                continue;
            }
        };
        empty.extend(added.iter().cloned());
        if own.iter().any(|o| o == name) {
            // derm's own server starts directly (it reads no store), so
            // nothing is set again for it.
            if !empty.is_empty() {
                empty_pairs(name, &empty, &mut r.pairs);
                r.emptied.push((name.to_string(), empty));
            }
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
        let Some(line) = command
            .zip(args)
            .and_then(|(c, a)| command_line(c, &a, &restore))
        else {
            stop(
                name,
                "its command or arguments cannot be passed as words",
                &mut r,
            );
            continue;
        };
        // Not in the server's own env: gone again before it starts.
        let line = added
            .iter()
            .fold(line, |line, k| format!("unset {k}; {line}"));
        r.pairs.extend([
            "-c".to_string(),
            format!("mcp_servers.{name}.command={}", toml_string(prefix)),
            "-c".to_string(),
            format!("mcp_servers.{name}.args={}", toml_strings(&[line])),
        ]);
        empty_pairs(name, &empty, &mut r.pairs);
        if !empty.is_empty() {
            r.emptied.push((name.to_string(), empty));
        }
        r.routed.push(name.to_string());
        if !enabled {
            r.off.push(name.to_string());
        }
    }
    // R7-F1: what only a project config Codex does not use now names.
    for (name, es) in &later {
        one_kind(name, es.iter())?;
        if !es.iter().any(|e| kind_of(e) == Some("stdio")) {
            continue;
        }
        if !codex_starts(name) {
            r.never.push(name.clone());
        } else if pair_key(name) {
            r.pairs.extend([
                "-c".to_string(),
                format!("mcp_servers.{name}.command={}", toml_string(prefix)),
                "-c".to_string(),
                format!(
                    "mcp_servers.{name}.args={}",
                    toml_strings(&["exit 1".to_string()])
                ),
                "-c".to_string(),
                format!("mcp_servers.{name}.enabled=false"),
            ]);
            r.waiting.push(name.clone());
        } else if es.iter().any(is_on) {
            refuse.push(format!("{name:?}"));
        } else {
            r.left.push((
                name.clone(),
                "disabled, and its name holds a '.', which no -c pair can name",
            ));
        }
    }
    if !refuse.is_empty() {
        return Err(format!(
            "Codex's config, or a project's .codex/config.toml that Codex would read once it trusts the project, names the enabled stdio MCP server {}, whose name holds a '.', which Codex reads in a -c key as a step into a table (it splits a -c key on every '.' and reads no quotes), so derm can neither start it through its tool shell nor turn it off on Codex's line, and it would start in this chat's domain with the sign-in store in reach; rename it without the '.' (letters, digits, _, -, :, @ and / are fine), or set enabled = false for it, in the Codex config that names it (codex mcp list shows it)",
            refuse.join(", ")
        ));
    }
    Ok(r)
}

/// R7-F1: `Err` when the listings of one server disagree on its kind: a
/// `command` on derm's line beside a `url` is a config Codex cannot load.
fn one_kind<'a>(
    name: &str,
    mut es: impl Iterator<Item = &'a serde_json::Value>,
) -> Result<(), String> {
    let first = es.next().and_then(kind_of);
    if es.all(|e| kind_of(e) == first) {
        return Ok(());
    }
    Err(format!(
        "the MCP server {name:?} starts a command in one Codex config and is a URL in another, so derm cannot route it; rename one of them"
    ))
}

/// R7-F1: the `-c` value that gives each of `dirs` the trust level
/// "trusted" for one Codex process. The paths are keys of the TOML value,
/// not of the dotted `-c` key, so any path can be named, dots and quotes
/// too. Codex builds the same value itself when it cannot write its config
/// (`thread_processor.rs:1500-1518` at `rust-v0.167.2`). It replaces an
/// earlier `projects` pair on the line (`config/src/overrides.rs:57`) and
/// wins over the config files' entries for these folders.
pub(crate) fn trusted_pair<'a>(
    dirs: impl Iterator<Item = &'a std::path::Path>,
) -> Result<String, String> {
    let mut projects = toml_edit::InlineTable::new();
    for d in dirs {
        let key = d
            .to_str()
            .ok_or_else(|| format!("{} is not UTF-8", d.display()))?;
        let mut level = toml_edit::InlineTable::new();
        level.insert("trust_level", "trusted".into());
        projects.insert(key, level.into());
    }
    Ok(format!(
        "projects={}",
        toml_edit::Value::InlineTable(projects).to_string().trim()
    ))
}

/// R7-F1: the most folders with a project config listed for one chat.
const MAX_LAYERS: usize = 16;

/// R7-F1: one listing from each folder in `layers`, its whole chain
/// trusted ([`trusted_pair`]). `Err` refuses the start: a listing that
/// fails, or one that leaves out a server the folder's own config names,
/// so a Codex whose trust works another way stops the chat instead of
/// starting that server unrouted.
fn trusted_listings(
    layers: &[std::path::PathBuf],
    largv: &[String],
    limit: Duration,
) -> Result<Vec<String>, String> {
    if layers.len() > MAX_LAYERS {
        return Err(format!(
            "{} folders above this chat's have a .codex/config.toml, more than the {MAX_LAYERS} derm lists; start the chat nearer the top",
            layers.len()
        ));
    }
    let mut out = Vec::new();
    for dir in layers {
        let file = dir.join(".codex/config.toml");
        let at = |why: String| {
            format!(
                "{}: {why}; Codex reads this project config once it trusts the project, which codex exec does by itself, so derm must know its MCP servers first; fix or move it, then start the chat again",
                file.display()
            )
        };
        let text = std::fs::read_to_string(&file).map_err(|e| at(e.to_string()))?;
        let doc: toml_edit::DocumentMut = text
            .parse()
            .map_err(|_| at("it is not TOML derm can read".into()))?;
        // `mcp list --json` are the last three words; the pair goes before.
        let mut argv = largv.to_vec();
        let end = argv.len() - 3;
        let pair = trusted_pair(dir.ancestors()).map_err(at)?;
        argv.splice(end..end, ["-c".to_string(), pair]);
        let listed = list(&argv, Some(dir), limit)
            .map_err(|e| at(format!("codex mcp list with the project trusted: {e}")))?;
        let entries = entries_of(&listed).map_err(at)?;
        let names = doc
            .get("mcp_servers")
            .and_then(|i| i.as_table_like())
            .map(|t| t.iter().map(|(k, _)| k.to_string()).collect::<Vec<_>>())
            .unwrap_or_default();
        if let Some(n) = names
            .iter()
            .find(|n| !entries.iter().any(|e| name_of(e) == Ok(n.as_str())))
        {
            return Err(at(format!(
                "it names the MCP server {n:?}, which codex mcp list leaves out with the project trusted"
            )));
        }
        out.push(listed);
    }
    Ok(out)
}

/// R7-F1: F-1's empty `.codex` (`mount::ready_config_dir`) makes a plain
/// folder a project to Codex (`is_projectless`, `config/src/loader/mod.rs:
/// 407-409`), so Codex wrote lasting trust for it at the first `codex
/// exec`, and the TUI asked about it. This gives `cwd` (a real path) the
/// same trust on the line, for this chat alone, so neither happens. Only
/// where it opens nothing: no repository on the chain, and a `.codex` that
/// is empty and read-only for the chat's commands. `None` as well when the
/// line or a config file may already decide this folder's trust.
fn plain_folder_pair(
    cwd: &std::path::Path,
    covered: &[String],
    line: &LineScan,
    codex_home: Option<&std::path::Path>,
) -> Option<String> {
    let key = cwd.to_str()?;
    let empty = std::fs::read_dir(cwd.join(".codex")).is_ok_and(|mut d| d.next().is_none());
    let on_line = line.pairs.iter().skip(1).step_by(2).any(|p| {
        let k = p.split_once('=').map_or(p.as_str(), |(k, _)| k).trim();
        k == "projects" || k.starts_with("projects.")
    });
    if !covered.iter().any(|c| c == key)
        || !empty
        || on_line
        || !line.profile.is_empty()
        || cwd
            .ancestors()
            .any(crate::run::user::codex_project::is_root)
    {
        return None;
    }
    for f in [
        codex_home?.join("config.toml"),
        "/etc/codex/config.toml".into(),
    ] {
        let text = match std::fs::read_to_string(&f) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let doc: toml_edit::DocumentMut = text.parse().ok()?;
        if let Some(p) = doc.get("projects") {
            // FR-4: under a link's spelling of the folder too.
            let here = |k: &str| k == key || std::fs::canonicalize(k).is_ok_and(|r| r == cwd);
            if p.as_table_like()?.iter().any(|(k, _)| here(k)) {
                return None;
            }
        }
    }
    trusted_pair(std::iter::once(cwd)).ok()
}

/// What the listing takes from Codex's line (the words after Codex), read
/// as clap reads Codex 0.167.2's (`cli/src/main.rs`, `utils/cli/src/
/// shared_options.rs`, `exec/src/cli.rs` at `rust-v0.167.2`), up to `--`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LineScan {
    /// Every `-c` pair, in order, as `-c`, `<value>`.
    pub pairs: Vec<String>,
    /// `--enable`/`--disable` words as written (global; "Equivalent to
    /// `-c features.<name>=true`", `FeatureToggles`, `main.rs:957-966`).
    pub toggles: Vec<String>,
    /// The last `-p`/`--profile` words as written: the v2 profile, "Layer
    /// $CODEX_HOME/<name>.config.toml on top of the base user config"
    /// (`shared_options.rs:34-36`; a subcommand's wins over the root's,
    /// `apply_subcommand_overrides`), which can add and change
    /// `mcp_servers` (review R2-1, V by run).
    pub profile: Vec<String>,
    /// Where Codex's options end: the index of the first `--` that is not a
    /// `-c` value, or the line's length.
    pub end: usize,
}

/// Reads `args` (Codex's words) for [`LineScan`]. `Err` names a word that
/// changes Codex's servers in a way `codex mcp list` cannot be told, so
/// nothing is listed and every server stays on Codex's own start, named:
/// `--ignore-user-config` (exec only; `mcp` takes no such flag, review
/// R2-6), `--worktree` (Codex moves the session into a new worktree, whose
/// project config the listing does not read), `--remote` (the servers start
/// in another app server), and `--enable`/`--disable` beside a `-c
/// features…` pair (Codex orders the toggles after the root's `-c` pairs
/// and before a subcommand's, `main.rs:1070-1072`, which the listing's one
/// level cannot keep).
pub(crate) fn scan_line(args: &[String]) -> Result<LineScan, String> {
    let mut s = LineScan {
        end: args.len(),
        ..LineScan::default()
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => {
                s.end = i;
                break;
            }
            // clap takes `-c V`, `--config V`, `--config=V` and `-cV`
            // (`config_override.rs:28-35`, a global argument).
            "-c" | "--config" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    s.pairs.extend(["-c".to_string(), v.clone()]);
                }
            }
            "--enable" | "--disable" | "-p" | "--profile" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{a} has no value on Codex's line"))?;
                let words = vec![a.to_string(), v.clone()];
                if a.starts_with("--") && a != "--profile" {
                    s.toggles.extend(words);
                } else {
                    s.profile = words;
                }
                i += 1;
            }
            _ => {
                let flag = a.split_once('=').map_or(a, |(f, _)| f);
                if matches!(
                    flag,
                    "--ignore-user-config" | "--worktree" | "--remote" | "--remote-auth-token-env"
                ) {
                    return Err(format!(
                        "{flag} is on Codex's line, which codex mcp list does not take"
                    ));
                }
                // clap reads `-c=K=V` as `K=V`: one `=` after a short flag
                // is dropped (fix round 2, review RR-4; V by run).
                if let Some(v) = a.strip_prefix("--config=").or_else(|| {
                    a.strip_prefix("-c")
                        .filter(|r| !r.is_empty())
                        .map(|r| r.strip_prefix('=').unwrap_or(r))
                }) {
                    s.pairs.extend(["-c".to_string(), v.to_string()]);
                } else if a.starts_with("--enable=") || a.starts_with("--disable=") {
                    s.toggles.push(a.to_string());
                } else if a.starts_with("--profile=") || (a.starts_with("-p") && a.len() > 2) {
                    s.profile = vec![a.to_string()];
                }
            }
        }
        i += 1;
    }
    let features = s.pairs.iter().skip(1).step_by(2).any(|p| {
        let k = p.split_once('=').map_or(p.as_str(), |(k, _)| k).trim();
        k == "features" || k.starts_with("features.")
    });
    if !s.toggles.is_empty() && features {
        return Err(
            "--enable or --disable is on Codex's line beside a -c features pair, whose order the listing cannot keep"
                .to_string(),
        );
    }
    Ok(s)
}

/// The listing's argv, from the helper's (`env K=V… <codex> <words>`):
/// the same `env` words and program, every `-c` pair on the line, its
/// `--enable`/`--disable` words and its profile (all before `mcp`: `codex
/// mcp -p` is refused, "unexpected argument '-p'", V by run), then `mcp
/// list --json`. `Err` when the line cannot be listed ([`scan_line`]).
pub(crate) fn listing_argv(argv: &[String], m: &CodexMcp) -> Result<Vec<String>, String> {
    if m.program >= argv.len() || m.at <= m.program || m.at > argv.len() {
        return Err(format!(
            "the line has {} words, not Codex at {} and derm's pairs before {}",
            argv.len(),
            m.program,
            m.at
        ));
    }
    let s = scan_line(&argv[m.program + 1..])?;
    let mut out: Vec<String> = argv[..=m.program].to_vec();
    out.extend(s.pairs);
    out.extend(s.toggles);
    out.extend(s.profile);
    out.extend(["mcp".into(), "list".into(), "--json".into()]);
    Ok(out)
}

/// Where the route pairs go on the helper's argv: where Codex's options
/// end (before `--`, after every word of the person's). Codex applies the
/// `-c` pairs of each level in order, root first and a subcommand's after
/// (`collect_config_overrides`, `utils/cli/src/config_override.rs:108-121`;
/// `prepend_root_overrides`, `:41-45`), and the later pair wins (V by run:
/// `codex -c …command="/derm" mcp get … -c …command="/person"` gives
/// `/person`, the other order `/derm`). So derm's pairs, last on the
/// deepest level, win over a person's own `-c mcp_servers.<n>.…` (reviews
/// R1-2, R2-3). After `--` a `-c` is not an option ("unexpected argument
/// '-c'", V by run).
pub(crate) fn route_at(argv: &[String], m: &CodexMcp) -> Result<usize, String> {
    let end = m.program + 1 + scan_line(&argv[m.program + 1..])?.end;
    if end < m.at {
        return Err(format!(
            "the line ends Codex's options at {end}, before derm's pairs"
        ));
    }
    Ok(end)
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
    let parent = std::process::id() as libc::pid_t;
    // SAFETY: raw syscalls only, as a child between fork and exec may. The
    // listing is in its own process group, so a Ctrl-C at the terminal
    // does not reach it: it dies with the helper instead (review R1-7; the
    // same as the layer's launcher, `mount::run`), and not at all if the
    // helper is already gone.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::getppid() != parent
            {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            deny_tcp()
        });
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
/// with the route pairs where Codex's options end ([`route_at`]), and the
/// line it says. Where the machine or the person's own line stops the
/// listing (Landlock below ABI 4, a line it cannot follow, derm's own
/// prefix path), the argv is unchanged and the line says every server
/// starts directly (PG-F2). `Err` refuses the start (fix round 2, review
/// RR-2): a listing that fails, times out or is not Codex's list, which a
/// config tools can write can cause (V by run: a 5 MiB server entry makes
/// the real Codex 0.167.2's listing longer than derm reads, while Codex
/// starts the other servers), or an enabled server derm can neither route
/// nor turn off ([`routes`]).
pub(crate) fn route(
    m: &CodexMcp,
    argv: &[String],
    abi: i64,
) -> Result<(Vec<String>, String), String> {
    let unchanged = |why: String| {
        Ok((
            argv.to_vec(),
            format!(
                "derm {}: Codex's MCP servers were not listed ({why}); each stdio server Codex starts from its config starts directly in this chat's domain, with the sign-in store in reach (PG-F2)",
                super::SUBCOMMAND
            ),
        ))
    };
    // R7-F1: what Codex reads if it trusts the project after this. First,
    // since a link or a refused key there stops the start (FR-1 to FR-3)
    // also where nothing is listed.
    let words = argv.get(m.program + 1..).unwrap_or_default();
    let cwd = crate::run::user::chat::codex_cd(words).map(std::path::PathBuf::from);
    let here = std::env::current_dir()
        .map_err(|e| format!("the chat's folder: {e}"))?
        .join(cwd.clone().unwrap_or_default());
    let home = argv
        .iter()
        .take(m.program)
        .find_map(|w| w.strip_prefix("CODEX_HOME="))
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("CODEX_HOME").map(Into::into));
    let layers =
        crate::run::user::codex_project::layer_candidates(&here, &m.covered, home.as_deref())?;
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
    let at = match route_at(argv, m) {
        Ok(at) => at,
        Err(why) => return unchanged(why),
    };
    let text = list(&largv, cwd.as_deref(), Duration::from_secs(m.limit_secs)).map_err(|why| {
        format!(
            "codex mcp list: {why}; without Codex's server list derm cannot start its stdio MCP servers through its tool shell, and a Codex config can make the listing fail; check that codex mcp list --json lists your servers, then start the chat again"
        )
    })?;
    let trusted = trusted_listings(&layers, &largv, Duration::from_secs(m.limit_secs))?;
    let r = routes_with(&text, &trusted, &m.prefix, &m.own)?;
    let mut pairs = r.pairs.clone();
    if let (true, Ok(real)) = (layers.is_empty(), std::fs::canonicalize(&here)) {
        let scan = scan_line(&argv[m.program + 1..])?;
        if let Some(p) = plain_folder_pair(&real, &m.covered, &scan, home.as_deref()) {
            pairs.extend(["-c".to_string(), p]);
        }
    }
    let mut out = argv.to_vec();
    out.splice(at..at, pairs);
    Ok((out, line(&r)))
}

/// The start's line for what [`routes`] found.
pub(crate) fn line(r: &Routes) -> String {
    let mut s = format!("derm {}: ", super::SUBCOMMAND);
    let on: Vec<&str> = r
        .routed
        .iter()
        .filter(|n| !r.off.contains(n))
        .map(String::as_str)
        .collect();
    if on.is_empty() {
        s.push_str("Codex's config names no enabled stdio MCP server derm routes");
    } else {
        s.push_str(&format!(
            "Codex's stdio MCP servers start through derm's tool shell, without the sign-in store: {}",
            on.join(", ")
        ));
    }
    if !r.off.is_empty() {
        s.push_str(&format!(
            "; disabled, and routed the same if enabled: {}",
            r.off.join(", ")
        ));
    }
    if !r.emptied.is_empty() {
        let e: Vec<String> = r
            .emptied
            .iter()
            .map(|(n, v)| format!("{n} ({})", v.join(", ")))
            .collect();
        s.push_str(&format!(
            "; the dynamic loader's variables in their env are empty until the tool domain: {}",
            e.join(", ")
        ));
    }
    if !r.stopped.is_empty() {
        let stopped: Vec<String> = r
            .stopped
            .iter()
            .map(|(n, why)| format!("{n} ({why})"))
            .collect();
        s.push_str(&format!("; not started: {}", stopped.join(", ")));
    }
    if !r.waiting.is_empty() {
        s.push_str(&format!(
            "; off for this chat, since only a project .codex/config.toml that Codex did not use when derm listed names them (R7-F1; once Codex trusts the project, a new chat starts them through the tool shell): {}",
            r.waiting.join(", ")
        ));
    }
    if !r.left.is_empty() {
        let left: Vec<String> = r
            .left
            .iter()
            .map(|(n, why)| format!("{n:?} ({why})"))
            .collect();
        s.push_str(&format!(
            "; left on Codex's own start, so in this chat's domain with the store in reach if Codex starts it during the chat (PG-F2): {}",
            left.join(", ")
        ));
    }
    if !r.never.is_empty() {
        let never: Vec<String> = r.never.iter().map(|n| format!("{n:?}")).collect();
        s.push_str(&format!(
            "; Codex starts no server of these names (they must match ^[a-zA-Z0-9_:@/.-]+$), so derm routes none: {}",
            never.join(", ")
        ));
    }
    s
}

#[cfg(test)]
mod tests;
