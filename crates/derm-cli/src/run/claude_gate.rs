//! `derm run claude-code` registers derm's own gate (fix pass 6; note BE
//! section 1.5, option (e), Tony's call of 15 Nov 2026).
//!
//! Until now a Claude Code chat under `derm run` was gated by derm's plugin,
//! whose hooks file starts `/bin/sh` on `hooks/derm-gate.sh`. On Windows
//! there is no `/bin/sh`: Claude Code 2.1.322's exec form spawns the command
//! with `child_process.spawn` and no shell, gets ENOENT, and with
//! `onFailure: "block"` blocks every call (note BE section 1.1, run on the
//! box). Now `derm run` puts derm's gate in its own `--settings` block, by
//! the absolute path of the derm that runs the chat, in exec form, with
//! `onFailure: "block"`, and turns derm's plugin off for the chat
//! (`enabledPlugins: {"derm@derm": false}`), on every system:
//!
//! - one gate per call: a plugin's hooks and a settings file's are two
//!   hooks (Claude Code's hooks docs: a handler that appears in several
//!   settings files runs once, a plugin's copy stays separate), and with
//!   the plugin off a call made one approval record (a cloud probe against
//!   the real 2.1.322 on Linux, note BE section 1.2);
//! - the gate is the derm that runs the chat, never one found on PATH or a
//!   copy that went stale (note BE section 1.4);
//! - no launcher and no shell.
//!
//! Claude Code reads one `--settings`, the last on its command line (case
//! 246). So the block derm adds last holds everything a chat's `--settings`
//! held before it: the user's own (when it is JSON; a file path is refused,
//! since derm would have to read and merge it), the OTel export's
//! `otelHeadersHelper` and the Standard tier's sandbox block, in their order,
//! then derm's hooks. A user's hooks are kept beside derm's.
//!
//! Not under sbx: the harness runs in the VM, where this host's derm does
//! not exist, and the sbx kit's hook is the gate (wave 5b's 5bF).

use serde_json::{json, Map, Value};

use super::plan::Plan;

/// derm's plugin, as `claude plugin install derm@derm` names it.
pub const PLUGIN: &str = "derm@derm";

/// derm's plugin's hooks file, as this derm ships it.
const PLUGIN_HOOKS: &str = include_str!("../../../../packages/derm-claude-plugin/hooks/hooks.json");

/// The word before derm's block (C41 review, F-1). Claude Code gives a flag
/// that needs a value the next word whatever it is, `--settings` and `--`
/// too, so after `--append-system-prompt` with its text forgotten derm's
/// block was no setting and the chat ran with no gate (run against 2.1.339).
/// This word is whole in itself: such a flag takes it, and the block after
/// it counts. Else it is an empty `--settings`, which the block replaces,
/// since Claude Code reads the last. It also makes a user's `--` after the
/// block end the options always, so the words behind it are the prompt.
pub(crate) const GUARD: &str = "--settings={}";

/// Where Claude Code's own arguments start in `plan.args`: 0 when the plan
/// starts Claude Code itself, after `-- <command>` under srt.
fn start(plan: &Plan) -> usize {
    if plan.program == "srt" {
        if let Some(p) = plan.args.iter().position(|a| a == "--") {
            return (p + 2).min(plan.args.len());
        }
    }
    0
}

/// Claude Code's own words: up to a user's `--`, after which every word is
/// the prompt (fix pass 6's re-review).
fn options(words: &[String]) -> &[String] {
    let end = words.iter().position(|w| w == "--").unwrap_or(words.len());
    &words[..end]
}

/// Every `--settings` value in `words`, in order, before a `--`.
fn settings_values(words: &[String]) -> Vec<&str> {
    let words = options(words);
    let mut out = Vec::new();
    let mut i = 0;
    while i < words.len() {
        if words[i] == "--settings" {
            if let Some(v) = words.get(i + 1) {
                out.push(v.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(v) = words[i].strip_prefix("--settings=") {
            out.push(v);
        }
        i += 1;
    }
    out
}

/// Refuses, before anything starts, a `--settings` among the user's own
/// words that is not a JSON object: derm adds the last `--settings`, and
/// Claude Code reads only that one, so the user's must be merged into it.
///
/// Refused too: words that start Claude Code with no hook at all, derm's
/// gate included, so the chat would run ungated while `derm run` says it is
/// gated (fix pass 6's review): `--bare` ("skip hooks (those defined in
/// settings and by installed plugins ...)") and `--safe-mode` ("all
/// customizations (... hooks ...) disabled"), as `claude --help` of 2.1.322
/// says, and a `--settings` that sets `disableAllHooks` true or, in its
/// `env`, a variable those two flags set.
///
/// And `--managed-settings`, whole (C41; not in `claude --help`). Claude Code
/// takes it as policy, above derm's block: run against 2.1.339, each of
/// `disableAllHooks`, `allowManagedHooksOnly` and
/// `strictPluginOnlyCustomization` there ran a chat with no derm hook, a
/// value of the wrong type included. Which keys do that is Claude Code's to
/// change, so derm does not pick them out. `--managed-settings-in-initialize`
/// takes the same settings from the first message of the program that starts
/// the chat, which derm does not see.
pub fn check_user_settings(rest: &[String]) -> Result<(), String> {
    for w in options(rest) {
        let flag = w.split('=').next().unwrap_or(w);
        if flag == "--bare" || flag == "--safe-mode" {
            return Err(format!(
                "{flag} starts Claude Code with no hooks, so derm's gate would not run; derm run does not start a chat it says is gated with no gate"
            ));
        }
        if flag == "--managed-settings" || flag == "--managed-settings-in-initialize" {
            return Err(format!(
                "{flag} gives Claude Code settings that outrank derm's and can leave derm's gate out; start the chat without it, and put what you need in --settings or ~/.claude/settings.json"
            ));
        }
    }
    for v in settings_values(rest) {
        let parsed = serde_json::from_str::<Value>(v);
        if !matches!(parsed, Ok(Value::Object(_))) {
            return Err(format!(
                "Claude Code reads only the last --settings on its command line, and derm adds its gate there; a --settings that is not JSON ({} characters) cannot be merged into it: pass the settings as JSON, or put them in ~/.claude/settings.json",
                v.chars().count()
            ));
        }
        if let Some(name) = parsed.as_ref().ok().and_then(hooks_off_env) {
            return Err(format!(
                "a --settings sets {name} in its env, which starts Claude Code with no hooks, so derm's gate would not run; remove it"
            ));
        }
        if parsed.is_ok_and(|o| o.get("disableAllHooks") == Some(&Value::Bool(true))) {
            return Err(
                "a --settings that sets disableAllHooks turns every hook off, derm's gate included; derm run does not start a chat it says is gated with no gate"
                    .into(),
            );
        }
    }
    Ok(())
}

/// 0.2.1 (home collision research, option 1 (a), 6.2; review round 1, M-1,
/// L-1, L-2): an account Claude Code chat's line starts with derm's
/// `--setting-sources=`, `--strict-mcp-config` and `--mcp-config=<derm's
/// entry>` (`run/user/project.rs` `harness_gate`, `claude_mcp_config`), and
/// Claude Code takes the last value of an option, so the person's own words
/// may not name these. Refused, in any form and in any position (Claude
/// Code reads a `--` that is an option's value as that value, its early
/// reader `hy` and commander alike; derm's guard word before the first
/// `--` makes that `--` real, run with 2.1.322, and the refusal holds
/// without it):
/// - the flags in [`ACCOUNT_REFUSED_FLAGS`]: the sources, derm's MCP
///   choice, the ones that leave derm's gate out, and plugins from a folder
///   or URL (a plugin's hooks run with the sources off, run by the review);
/// - a `--settings` after the first `--`, which derm neither merges nor
///   reads (`check_user_settings` reads those before it);
/// - an `--agents` that is not inline JSON: a file a chat could write, as
///   R3-L2's MCP file;
/// - in the person's `--settings` env, the variables in
///   [`ACCOUNT_CONFIG_VARS`], which move the folders derm gives Claude Code
///   or its policy sources (research 6.2; `CLAUDE_CODE_MANAGED_SETTINGS_PATH`
///   names "this machine's policy folder (or the one ... names)", 2.1.322's
///   text at offset 287974325; `CLAUDE_CODE_REMOTE_SETTINGS_PATH` is an
///   "override" of the remote settings' storage, offset 284093127). derm
///   pins the first two in its block anyway (`pin_account_env`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn account_words_refusal(rest: &[String]) -> Result<(), String> {
    account_words_refusal_with(rest, &[])
}

/// G2b L-F (design `g2b_settings_port_design.md` 2.5; M9): the variables a
/// person's `--settings` env may not set in a macOS account Claude Code
/// chat besides [`ACCOUNT_CONFIG_VARS`]: `ZDOTDIR` (PA-4's constant, where
/// zsh reads its start-up files), `BASH_ENV` (each hook runs as `/bin/sh
/// -c`, design PR-3), `CLAUDE_ENV_FILE` (each command sources it; home
/// collision 11.1, V on linux-x64), and `HOME` and `PATH`, which derm's
/// block pins as well (`pin_block_env`). Linux keeps its list.
pub const MACOS_ACCOUNT_CONFIG_VARS: &[&str] =
    &["ZDOTDIR", "BASH_ENV", "CLAUDE_ENV_FILE", "HOME", "PATH"];

/// [`account_words_refusal`], with `extra` refused in the person's
/// `--settings` env beside [`ACCOUNT_CONFIG_VARS`] (macOS:
/// [`MACOS_ACCOUNT_CONFIG_VARS`]).
pub fn account_words_refusal_with(rest: &[String], extra: &[&str]) -> Result<(), String> {
    let end = rest.iter().position(|w| w == "--");
    let refused = |flag: &str, why: &str| {
        Err(format!(
            "{flag}: {why}; an agent account's Claude Code chat does not take it, so start the chat without it"
        ))
    };
    for (i, w) in rest.iter().enumerate() {
        let flag = w.split('=').next().unwrap_or(w);
        if let Some((_, why)) = ACCOUNT_REFUSED_FLAGS.iter().find(|(f, _)| *f == flag) {
            return refused(flag, why);
        }
        if flag == "--settings" && end.is_some_and(|e| i > e) {
            return refused(
                flag,
                "after a -- derm neither merges nor reads it, and Claude Code may still take it",
            );
        }
        if flag == "--agents" {
            let value = w
                .strip_prefix("--agents=")
                .or_else(|| rest.get(i + 1).map(String::as_str))
                .unwrap_or("");
            if !value.trim_start().starts_with('{') {
                return refused(
                    flag,
                    "a file of agents is one a chat can write; give them as inline JSON",
                );
            }
        }
    }
    for v in settings_values(rest) {
        let Ok(Value::Object(m)) = serde_json::from_str::<Value>(v) else {
            continue;
        };
        if let Some(env) = m.get("env").and_then(Value::as_object) {
            if let Some(name) = ACCOUNT_CONFIG_VARS
                .iter()
                .chain(extra)
                .find(|n| env.contains_key(**n))
            {
                return refused(
                    &format!("--settings env {name}"),
                    "it moves a folder or the shell derm gives Claude Code, or its policy settings",
                );
            }
        }
    }
    Ok(())
}

/// The flags [`account_words_refusal`] refuses, with why.
pub const ACCOUNT_REFUSED_FLAGS: &[(&str, &str)] = &[
    (
        "--setting-sources",
        "derm sets the settings sources: none of the files a chat can write",
    ),
    (
        "--mcp-config",
        "derm's own MCP server is the only one, and a config file is one a chat can write",
    ),
    ("--strict-mcp-config", "derm sets it"),
    (
        "--bare",
        "it starts Claude Code with no hooks, derm's gate included",
    ),
    (
        "--safe-mode",
        "it starts Claude Code with no hooks, derm's gate included",
    ),
    (
        "--managed-settings",
        "it gives settings that outrank derm's",
    ),
    (
        "--managed-settings-in-initialize",
        "it gives settings that outrank derm's",
    ),
    (
        "--plugin-dir",
        "a plugin's hooks run, and its folder is one a chat can write",
    ),
    (
        "--plugin-dir-no-mcp",
        "a plugin's hooks run, and its folder is one a chat can write",
    ),
    ("--plugin-url", "a plugin's hooks run"),
];

/// The variables a person's `--settings` env may not set in an account
/// chat ([`account_words_refusal`]).
pub const ACCOUNT_CONFIG_VARS: &[&str] = &[
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_SECURESTORAGE_CONFIG_DIR",
    "CLAUDE_CODE_MANAGED_SETTINGS_PATH",
    "CLAUDE_CODE_REMOTE_SETTINGS_PATH",
    // H-1 (research section 11): derm names Claude Code's shell, the tool
    // shell's `bash` entry (`run/user/project.rs` `tool_shell_env`).
    "CLAUDE_CODE_SHELL",
    "SHELL",
];

/// 0.2.1, review round 1, L-3: the chat folder's old Claude Code settings
/// ([`chat_folder_settings_refusal`]'s files: `.claude/settings.json`,
/// `settings.local.json` and `.mcp.json` up the folder chain), which an
/// account chat's Claude Code no longer reads (option 1 (a); VM run
/// r-20261215-1121), as a note and not a stop: a chat could write one to
/// stop every later start. Kept as a tripwire, since a file there with a
/// refused name was most likely written by a chat for an older derm.
/// `None` when the reader finds nothing.
#[cfg(target_os = "linux")]
pub fn old_settings_note(cwd: &std::path::Path) -> Option<String> {
    let why = chat_folder_settings_refusal(cwd).err()?;
    let what = why
        .rsplit_once("; ")
        .filter(|(_, tail)| tail.contains("start the chat"))
        .map_or(why.as_str(), |(head, _)| head);
    Some(format!(
        "derm run: a note, not a stop: {what}. Since derm 0.2.1 an agent account's Claude Code does not read a project's settings files or .mcp.json, so the chat starts; a chat may have written it"
    ))
}

/// The variables `--bare` and `--safe-mode` set, which start Claude Code
/// with no hooks on their own too. derm keeps them from the chat's
/// environment and sets them empty in its block ([`block`]).
const HOOKS_OFF_VARS: [&str; 2] = ["CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE"];

/// The variable in a settings object's `env` that starts Claude Code with no
/// hooks: the two `--bare` and `--safe-mode` set (C41, run against 2.1.339
/// from a `--settings`, the user's file and a managed one). "1" and "true"
/// turn them on, a number or a boolean too; the values that are off are
/// known, and any other is taken as on.
pub(crate) fn hooks_off_env(v: &Value) -> Option<&'static str> {
    let env = v.get("env")?.as_object()?;
    HOOKS_OFF_VARS.into_iter().find(|name| {
        env.iter().any(|(k, v)| {
            let text = match v {
                Value::Null => String::new(),
                Value::String(t) => t.to_ascii_lowercase(),
                other => other.to_string(),
            };
            k.eq_ignore_ascii_case(name)
                && !matches!(text.as_str(), "" | "0" | "false" | "no" | "off")
        })
    })
}

/// Claude Code's managed settings files in `dir`, in its order:
/// `managed-settings.json`, then `managed-settings.d/*.json` by name,
/// skipping dot files.
fn managed_files(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>, Stop> {
    let drop_ins = dir.join("managed-settings.d");
    let unread = |e: std::io::Error| unreadable(&format!("{}: {e}", drop_ins.display()));
    let mut more = Vec::new();
    match std::fs::read_dir(&drop_ins) {
        Ok(entries) => {
            for e in entries {
                more.push(e.map_err(unread)?.path());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(unread(e)),
    }
    more.retain(|p| {
        p.extension().is_some_and(|x| x == "json")
            && !p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'))
    });
    more.sort();
    more.insert(0, dir.join("managed-settings.json"));
    Ok(more)
}

/// What a settings file of Claude Code's does to derm's gate, and what to do about it.
#[derive(Debug, PartialEq)]
pub enum Stop {
    /// It leaves derm's gate out.
    Off(String),
    /// derm cannot read it, and cannot tell.
    Unread(String),
}

impl Stop {
    fn text(self) -> String {
        match self {
            Stop::Off(why) | Stop::Unread(why) => why,
        }
    }
}

/// `why` names the file.
fn unreadable(why: &str) -> Stop {
    Stop::Unread(format!(
        "{why}, so derm cannot tell whether it turns hooks off; fix it or move it"
    ))
}

/// A settings file's JSON, or `None` when there is no such file. One that
/// is there and that derm cannot read is an error, since Claude Code may
/// still read it: it took the `env` of a file with a byte that is not UTF-8
/// (C41 review, F-4; run against 2.1.339).
fn settings_file(f: &std::path::Path) -> Result<Option<Value>, Stop> {
    let Some(text) = crate::watch::register::read(f).map_err(|why| unreadable(&why))? else {
        return Ok(None);
    };
    serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map(Some)
        .map_err(|_| unreadable(&format!("{} is not JSON derm can read", f.display())))
}

/// What the managed files say together about derm's hooks (C41, run against
/// 2.1.339): `allowManagedHooksOnly` or a `strictPluginOnlyCustomization`
/// that covers hooks leaves out every hook of a `--settings`, derm's too.
///
/// A later file wins, two lists are joined, and null sets nothing.
#[derive(Default)]
struct Managed {
    /// `allowManagedHooksOnly` is on, and the last file to set it.
    only: Option<String>,
    /// `strictPluginOnlyCustomization`, and the last file to set it.
    strict: Option<(Value, String)>,
    /// `enabledPlugins` forces derm's plugin on, so its hooks still run.
    plugin: bool,
}

impl Managed {
    fn read(&mut self, file: &std::path::Path, v: &Value) {
        let name = file.display().to_string();
        // Claude Code reads a value of the wrong type as true, and "false"
        // as false.
        match v.get("allowManagedHooksOnly") {
            None | Some(Value::Null) => {}
            Some(x) if *x == json!(false) || *x == json!("false") => self.only = None,
            Some(_) => self.only = Some(name.clone()),
        }
        match (v.get("strictPluginOnlyCustomization"), &mut self.strict) {
            (None | Some(Value::Null), _) => {}
            (Some(Value::Array(more)), Some((Value::Array(have), f))) => {
                have.extend(more.iter().cloned());
                *f = name;
            }
            (Some(x), slot) => *slot = Some((x.clone(), name)),
        }
        if let Some(on) = v.get("enabledPlugins").and_then(|p| p.get(PLUGIN)) {
            self.plugin = *on == Value::Bool(true);
        }
    }

    /// The key that leaves derm's hooks out, and its file.
    fn leaves_out(&self) -> Option<(&'static str, &str)> {
        if let Some(f) = &self.only {
            return Some(("allowManagedHooksOnly", f));
        }
        let (v, f) = self.strict.as_ref()?;
        let hooks = match v {
            Value::Bool(on) => *on,
            Value::Array(list) => list.contains(&json!("hooks")),
            _ => true,
        };
        hooks.then_some(("strictPluginOnlyCustomization", f.as_str()))
    }

    /// Refuses a chat in which no derm gate would run. One stands in for
    /// derm's block: derm's plugin, forced on and installed. A hook in the
    /// managed files is not looked at: fields such as `if`, `async` and
    /// `once` decide whether it runs on every call (review, F-3).
    fn check(
        &self,
        config: &std::path::Path,
        cwd: &std::path::Path,
        of: ChatOf,
    ) -> Result<(), String> {
        let Some((key, file)) = self.leaves_out() else {
            return Ok(());
        };
        // On an account no plugin stands in (review, F-2): the person's is
        // not read there, and one in the account's home is a copy its chats
        // can write.
        if !matches!(of, ChatOf::You | ChatOf::Plain) {
            return Err(format!(
                "{file} sets {key}, so Claude Code leaves out the hooks derm run adds, and derm's gate would not run. On an agent account nothing can take its place, so Claude Code does not start there while that is set"
            ));
        }
        if self.plugin && plugin_installed(config, cwd) {
            return Ok(());
        }
        Err(format!(
            "{file} sets {key}, so Claude Code leaves out the hooks derm run adds, and derm's gate would not run. {}",
            if self.plugin {
                "Your managed settings turn derm's plugin on, but the plugin from this derm's release is not installed here. With no plugin installed: claude plugin install derm@derm. With one from another release: if your managed settings pin the marketplace's ref, ask whoever manages them to set it to this derm's release first, then run claude plugin uninstall derm@derm and claude plugin install derm@derm"
            } else {
                "Ask whoever manages that file to add \"enabledPlugins\": {\"derm@derm\": true} to it (docs/install/agents.md shows how to pin where the plugin comes from), and install the plugin: claude plugin install derm@derm"
            }
        ))
    }
}

/// Whether Claude Code has derm's plugin for `cwd`, and every copy it could
/// load there holds this derm's own `PreToolUse` hooks.
fn plugin_installed(config: &std::path::Path, cwd: &std::path::Path) -> bool {
    let plugins = std::env::var_os("CLAUDE_CODE_PLUGIN_CACHE_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| config.join("plugins"));
    let json = |p: &std::path::Path| settings_file(p).ok().flatten();
    let gate = |v: &Value| v.pointer("/hooks/PreToolUse").cloned();
    let ours = serde_json::from_str(PLUGIN_HOOKS)
        .ok()
        .and_then(|v| gate(&v));
    let records = json(&plugins.join("installed_plugins.json"))
        .and_then(|v| v.get("plugins")?.get(PLUGIN)?.as_array().cloned())
        .unwrap_or_default();
    let mut here = records
        .iter()
        .filter(|r| crate::watch::register::claude_record_rank(r, Some(cwd)).is_some())
        .peekable();
    ours.is_some()
        && here.peek().is_some()
        && here.all(|r| {
            r.get("installPath")
                .and_then(Value::as_str)
                .and_then(|p| json(&std::path::Path::new(p).join("hooks/hooks.json")))
                .and_then(|v| gate(&v))
                == ours
        })
}

/// Claude Code's own copy of the settings an organization sends from
/// claude.ai, in the `.claude` of its home.
#[cfg(unix)]
pub(crate) const ORG_SETTINGS: &str = "remote-settings.json";

/// Refuses an account chat over that copy, at `shown` (C41 review, A-1).
/// `found`: its text, `None` where there is none, or why it cannot be read.
/// Claude Code ranks it above derm's block and above every local file, the
/// account's chats can write it, and derm cannot tell a planted one from a
/// real one. An empty object passes: it sets nothing, and Claude Code has a
/// log line for saving an empty one when the server holds none (2.1.339's
/// text). One written after this read is not seen. derm does not check the
/// sign-in's plan, so the text says first what a Team or Enterprise one
/// means here (T-1). `remove` ends it: the command, where one was run.
#[cfg(unix)]
pub(crate) fn org_settings_refusal(
    shown: &str,
    remove: &str,
    found: Result<Option<String>, String>,
) -> Result<(), String> {
    let what = match found {
        Ok(None) => return Ok(()),
        Ok(Some(t))
            if serde_json::from_str::<Map<String, Value>>(&t).is_ok_and(|m| m.is_empty()) =>
        {
            return Ok(())
        }
        Ok(Some(_)) => "is there and is not an empty JSON object".to_string(),
        Err(why) => format!("is there and derm cannot read it ({why})"),
    };
    Err(format!(
        "{shown} {what}. Claude Code treats that file as settings from your organization, and derm cannot tell who wrote it. If this account's sign-in is a Team or Enterprise one, do not use it here: your organization's settings can turn derm's gate off, and derm cannot see that. Sign in with a personal plan. On a personal plan, a chat may have written the file. Remove it as the account and start the chat again{remove}"
    ))
}

/// Refuses, before anything starts, a Claude Code settings file that turns
/// every hook off (`disableAllHooks: true`, or a variable in its `env`,
/// [`hooks_off_env`]): the managed file and its `.d`
/// folder (fix pass 10, MW6R5-3), the user's (`CLAUDE_CONFIG_DIR`, else
/// `~/.claude`), and the project's shared and local files in the session
/// folder (fix pass 6's review). A file written during the chat is not seen
/// here; derm's block sets the key false, which a managed `true` outranks.
/// And a managed file that leaves derm's hooks out with no other derm gate
/// in their place ([`Managed`]). Not seen: managed settings that come from
/// claude.ai, a macOS profile, the Windows registry or a `policyHelper`.
pub fn check_settings_files(
    home: &std::path::Path,
    config_dir: Option<&str>,
    cwd: &std::path::Path,
    of: ChatOf,
) -> Result<(), String> {
    check_settings_files_for(
        &crate::connect::gate::managed_settings_dir(),
        home,
        config_dir,
        cwd,
        of,
    )
}

/// Whose chat the start check is for, and whose home it was given.
#[derive(Clone, Copy, PartialEq)]
pub enum ChatOf {
    /// The person's chat, and their home.
    You,
    /// The same, started without `derm run`.
    Plain,
    /// An agent account's chat, and the person's home, which it does not
    /// read (C41 review, F-7).
    #[cfg_attr(windows, allow(dead_code))]
    Account,
    /// An agent account's chat, and the home its Claude Code reads (the
    /// macOS helper).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    AccountHome,
}

/// `check_settings_files` with the managed settings folder given.
///
/// Fix pass 10, MW6R5-3 (Mac retest of fix pass 6's line, run with Tony's
/// file on the Mac): `{"disableAllHooks": true}` in
/// `/Library/Application Support/ClaudeCode/managed-settings.json` outranks
/// derm's `--settings` block (managed settings come first in Claude Code's
/// precedence, code.claude.com/docs/en/settings), and a `derm run
/// claude-code` chat started with no word and ran a Bash call with no
/// approval record. Read in Claude Code's order: `managed-settings.json`,
/// then `managed-settings.d/*.json` by name, skipping dot files.
pub(crate) fn check_settings_files_for(
    managed_dir: &std::path::Path,
    home: &std::path::Path,
    config_dir: Option<&str>,
    cwd: &std::path::Path,
    of: ChatOf,
) -> Result<(), String> {
    settings_stop(managed_dir, home, config_dir, cwd, of).map_err(Stop::text)
}

/// What the settings files do to derm's gate in a Claude Code that you start in `cwd`
/// yourself, without `derm run`.
pub(crate) fn check_plain(
    home: &std::path::Path,
    config_dir: Option<&str>,
    cwd: &std::path::Path,
) -> Result<(), Stop> {
    let managed = crate::connect::gate::managed_settings_dir();
    settings_stop(&managed, home, config_dir, cwd, ChatOf::Plain)
}

fn settings_stop(
    managed_dir: &std::path::Path,
    home: &std::path::Path,
    config_dir: Option<&str>,
    cwd: &std::path::Path,
    of: ChatOf,
) -> Result<(), Stop> {
    let user = config_dir
        .filter(|d| std::path::Path::new(d).is_absolute())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| home.join(".claude"));
    let managed = managed_files(managed_dir)?;
    let lead = managed.len();
    let mut files = managed;
    if of != ChatOf::Account {
        files.push(user.join("settings.json"));
    }
    let above = files.len();
    // The session folder's, and each folder above it up to the repository's
    // root, whose `.claude/settings.local.json` Claude Code reads from a
    // subfolder too (`watch/register.rs`; fix pass 6's re-review).
    for dir in cwd.ancestors() {
        files.push(dir.join(".claude").join("settings.json"));
        files.push(dir.join(".claude").join("settings.local.json"));
        if dir.join(".git").exists() {
            break;
        }
    }
    // 0.2.1, review round 1, L-3: on Linux an account chat's Claude Code
    // reads no project or local settings file (`--setting-sources=`,
    // option 1 (a)), so they are not read here either; `derm run` notes
    // them instead (`old_settings_note`). G2b L-F (decision 44): the macOS
    // helper's check (`AccountHome`) is the same since its Claude Code
    // line carries `--setting-sources=` too; the helper notes the start
    // folder's files itself (`run::user::macos::helper::claude_settings_at`).
    // `derm run`'s own check of the person's folder on macOS (`Account`)
    // is unchanged.
    let files = if (of == ChatOf::Account && cfg!(target_os = "linux")) || of == ChatOf::AccountHome
    {
        files[..above].to_vec()
    } else if cwd.ancestors().any(|d| d.join(".git").exists()) {
        files
    } else {
        files[..above + 2].to_vec()
    };
    let mut policy = Managed::default();
    for (i, f) in files.into_iter().enumerate() {
        let Some(v) = settings_file(&f)? else {
            continue;
        };
        if v.get("disableAllHooks") == Some(&Value::Bool(true)) {
            return Err(Stop::Off(format!(
                "{} sets disableAllHooks, which turns every hook off, derm's gate included; derm run does not start a chat it says is gated with no gate",
                f.display()
            )));
        }
        // P6 (lane PE): Claude Code 2.1.322 decides `crossSessionInbound`
        // from managed settings first, then the flag (derm's block), then
        // the user's; a project's or local file may only tighten (its `I()`,
        // read; run: `plans/parallel/acctP_PE.md`, Research). So only a
        // managed `accept` outranks derm's `refuse` and lets another
        // session's message in. A managed `hold` parks every message for the
        // person's review and delivers none on its own; it is left as the
        // person's (or their admin's) choice. It says nothing of the gate.
        if of != ChatOf::Plain
            && i < lead
            && v.get("crossSessionInbound") == Some(&Value::from("accept"))
        {
            return Err(Stop::Off(format!(
                "{} sets crossSessionInbound to accept, which outranks derm's refuse, so another Claude Code session could message this chat; derm's project chats take messages only through derm_message (P6). Set it to refuse or hold, or remove it",
                f.display()
            )));
        }
        if let Some(name) = hooks_off_env(&v) {
            return Err(Stop::Off(format!(
                "{} sets {name} in its env, which starts Claude Code with no hooks, so derm's gate would not run; remove it from that file's env",
                f.display()
            )));
        }
        if i < lead {
            policy.read(&f, &v);
        }
    }
    policy.check(&user, cwd, of).map_err(Stop::Off)
}

/// derm's hook entries for Claude Code, in exec form: `derm hook claude-code
/// pre` blocks when it fails or times out; `post` records the call and
/// redacts its result (the plugin's `hooks/hooks.json`, with the plugin's
/// launcher replaced by derm's own absolute path).
///
/// Under `derm run` each names the chat (`chat`: the flag and the id), whose file the hook then reads: with a daemon as
/// `--run-chat <chat>` (fix pass 6's review), with `--no-daemon` as `--chat
/// <chat>`, since the light tier keeps its taint. With the first the hook
/// then knows `derm run` registered it, from its own arguments, which a
/// project's or the agent's settings `env` cannot change, so a hook whose
/// chat token was unset gets no light-tier file but the fail-closed state
/// (`gate::taint`). The post timeout is the Windows settings row's, so the
/// two registrations read alike.
pub fn hooks(derm: &str, chat: Option<[&str; 2]>) -> Value {
    let words = |event: &str| -> Vec<String> {
        let words = ["hook", "claude-code", event].into_iter();
        words
            .chain(chat.into_iter().flatten())
            .map(String::from)
            .collect()
    };
    json!({
        "PreToolUse": [{
            "matcher": "*",
            "hooks": [{
                "type": "command",
                "command": derm,
                "args": words("pre"),
                "timeout": 120,
                "onFailure": "block"
            }]
        }],
        "PostToolUse": [{
            "matcher": "*",
            "hooks": [{
                "type": "command",
                "command": derm,
                "args": words("post"),
                "timeout": 120
            }]
        }]
    })
}

/// Merges `add` into `into`: `hooks` per event, keeping every entry once;
/// `enabledPlugins` per plugin; any other key replaced, as a later
/// `--settings` would replace it.
fn merge(into: &mut Map<String, Value>, add: &Map<String, Value>) {
    for (k, v) in add {
        match (k.as_str(), into.get_mut(k), v) {
            ("hooks", Some(Value::Object(have)), Value::Object(more)) => {
                for (event, entries) in more {
                    let list = have
                        .entry(event.clone())
                        .or_insert_with(|| Value::Array(Vec::new()));
                    match (list, entries) {
                        (Value::Array(list), Value::Array(entries)) => {
                            for e in entries {
                                if !list.contains(e) {
                                    list.push(e.clone());
                                }
                            }
                        }
                        (slot, other) => *slot = other.clone(),
                    }
                }
            }
            ("enabledPlugins", Some(Value::Object(have)), Value::Object(more)) => {
                for (p, on) in more {
                    have.insert(p.clone(), on.clone());
                }
            }
            _ => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// The block derm adds last: every `--settings` JSON object Claude Code's
/// arguments hold, in order, then derm's hooks and its plugin off.
#[cfg(test)]
pub fn block(words: &[String], derm: &str, chat: Option<[&str; 2]>) -> Value {
    block_for(words, derm, chat, false)
}

/// [`block`], for a chat on an agent account when `account` is true.
pub fn block_for(words: &[String], derm: &str, chat: Option<[&str; 2]>, account: bool) -> Value {
    let mut out = Map::new();
    for v in settings_values(words) {
        if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(v) {
            merge(&mut out, &m);
        }
    }
    // `disableAllHooks` false: Claude Code 2.1.322 lists the key as
    // restrictive (its settings table, `{path:["disableAllHooks"],
    // restrictive:!0}`), so a true from another file may still win; derm
    // refuses one at the start (`check_settings_files`) and says so here
    // for the rest (fix pass 6's review).
    // `crossSessionInbound` refuse (P6, lane PE): on Linux Claude Code's
    // cross-session inbox takes lines from any process of its user with no
    // auth line (2.1.322 `ZNr()` is true on Windows only, read), and a line
    // from another project reached the model by run; with this key it is
    // refused. derm's block is the flag source, which beats the user's,
    // the project's and the local file (they may only tighten); a managed
    // `accept` beats it and is refused at the start (`check_settings_files`).
    // Messages between chats go through derm's own `derm_message`.
    let mine = json!({
        "hooks": hooks(derm, chat),
        "enabledPlugins": {PLUGIN: false},
        "disableAllHooks": false,
        "crossSessionInbound": "refuse",
    });
    if let Value::Object(m) = mine {
        merge(&mut out, &m);
    }
    // An agent account's chat (box research BR-4; Tony's 22 Nov call to
    // keep `mcp-proxy.anthropic.com` closed there): Claude Code's updater
    // and claude.ai's connectors off, in the flag source, whose `env` is
    // applied after the user's, the project's and the local file's
    // (2.1.322: `Uo()` filters `ci`, user to policy, and each source's `env`
    // goes into `process.env` in that order), and whose
    // `disableClaudeAiConnectors: true` no other source can undo (`ePe()`
    // is true when any source says true).
    if account {
        let env: Map<String, Value> = ACCOUNT_ENV
            .iter()
            .map(|(k, v)| (k.to_string(), Value::from(*v)))
            .collect();
        match out.get_mut("env") {
            Some(Value::Object(have)) => {
                for (k, v) in env {
                    have.insert(k, v);
                }
            }
            _ => {
                out.insert("env".into(), Value::Object(env));
            }
        }
        out.insert("disableClaudeAiConnectors".into(), Value::Bool(true));
        // Finding B of the lane 4 review (G4): Remote Control is a driver
        // channel. 2.1.322's settings table: "Disable Remote Control
        // (claude.ai/code, `claude remote-control`, `--remote-control`/`--rc`,
        // auto-start, and the in-session toggle)", a restrictive key
        // (`{path:["disableRemoteControl"],restrictive:!0}`); each way in
        // reads the merged settings (`getSettingsWithErrors().settings.
        // disableRemoteControl===!0`), which hold this flag source.
        out.insert("disableRemoteControl".into(), Value::Bool(true));
    }
    // C41, run against 2.1.339: empty here, each is off whatever derm's own
    // environment or the person's settings file says, also when the file is
    // written during the chat. A managed file's `env` outranks this one, and
    // the start check refuses it there.
    if !out.get("env").is_some_and(Value::is_object) {
        out.insert("env".into(), json!({}));
    }
    for name in HOOKS_OFF_VARS {
        out["env"][name] = json!("");
    }
    Value::Object(out)
}

/// What an agent account's Claude Code gets in derm's block's `env` and,
/// the same, on `env`'s argv (`run/user/project.rs` `project_env`): no
/// background update into its home (2.1.322 `vb`: `DISABLE_UPDATES`, or a
/// true `DISABLE_AUTOUPDATER`; Anthropic's own sandbox runner sets
/// `DISABLE_AUTOUPDATER: "1"` and `ENABLE_CLAUDEAI_MCP_SERVERS: "false"`
/// for the Claude Code it starts, the same bundle), and no claude.ai
/// connectors, whose calls go to `mcp-proxy.anthropic.com` (its
/// `MCP_PROXY_URL`; `Uyt()` reads `ENABLE_CLAUDEAI_MCP_SERVERS` with `cs`,
/// which takes `0`, `false`, `no`, `off`).
pub const ACCOUNT_ENV: &[(&str, &str)] = &[
    ("DISABLE_AUTOUPDATER", "1"),
    ("DISABLE_UPDATES", "1"),
    ("ENABLE_CLAUDEAI_MCP_SERVERS", "false"),
];

/// The loader's variables, pinned empty in an account chat's block: a
/// project home's user settings `env` reaches derm's own hook, and an empty
/// value from the flag source wins over a user one (review R2, run "ldp2"
/// with Claude Code 2.1.322; glibc's ld.so takes an empty `LD_PRELOAD` as
/// none).
pub const ACCOUNT_LOADER: &[&str] = &["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"];

/// What derm's gate reads from its environment (`gate/daemon.rs`,
/// `gate/policy.rs`, `gate/core.rs`, `gate/serve/`): pinned in an account
/// chat's block, to derm's value when derm set one, else to empty, which
/// every reader takes as unset (`Env::get` trims and drops an empty value;
/// `load_for_hook` drops an empty `DERM_POLICY`), so a project home's
/// settings cannot name a policy, a socket, a token file or a mode for the
/// gate (review R2).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const ACCOUNT_GATE_VARS: &[&str] = &[
    "DERM_POLICY",
    "DERM_DAEMON_SOCKET",
    "DERM_CHAT_TOKEN_FILE",
    "GEMINI_CLI_DERM_CHAT_TOKEN_FILE",
    "DERM_CHAT_ID",
    "DERM_RUN",
    "DERM_BOUNDARY",
    "DERM_OTLP_ENDPOINT",
    "DERM_FULL_ACCESS",
    "DERM_ASKS",
    "DERM_MEMORY_STATE",
    "DERM_CONTROL_PATHS",
];

/// Never in the block: it is on argv, which every user of the machine can
/// read (`/proc/<pid>/cmdline`), so a value that is a credential or a route
/// to one stays in the environment only (case 85). A project home's
/// settings can still name these; the helper refuses such a file at the
/// chat's start (`landlock::setup`, review R2's rest).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const NOT_ON_ARGV: &[&str] = &[
    "DERM_CHAT_TOKEN",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "ANTHROPIC_BASE_URL",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
];

/// R3-5 (P review 3): what an account chat's settings files may not name in
/// their `env`: [`NOT_ON_ARGV`], which derm cannot pin, and the signal
/// endpoints derm never sets, which would take precedence over the general
/// endpoint derm pins and carry its headers to a listener of the chat's own
/// (the OpenTelemetry exporter's signal-specific variables,
/// https://opentelemetry.io/docs/specs/otel/protocol/exporter/).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const ACCOUNT_SETTINGS_REFUSED: &[&str] = &[
    "DERM_CHAT_TOKEN",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "ANTHROPIC_BASE_URL",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
];

/// R3-5 (P review 3, low): the chat folder's own Claude Code settings,
/// `.claude/settings.json` and `.claude/settings.local.json` in the chat's
/// folder and each folder above it up to the repository's root, as
/// [`check_settings_files`]'s walk reads them. Claude Code 2.1.322 applies their
/// `env` over the process's (run here: a `settings.local.json` `env` of
/// `FOO=local` reached a `SessionStart` hook over a process `FOO=proc`), so
/// one that names a variable of [`ACCOUNT_SETTINGS_REFUSED`] stops an
/// account chat's start, as the project home's does (`landlock::setup`).
/// A link, a file over 1 MiB or one that is not JSON derm can read stops it
/// too. Read as the person before the chat starts; a chat of the project
/// running beside it can still write them after this read (open, low).
#[cfg(target_os = "linux")]
pub fn chat_folder_settings_refusal(cwd: &std::path::Path) -> Result<(), String> {
    let mut repo = false;
    for d in cwd.ancestors() {
        if git_there(&d.join(".git"))? {
            repo = true;
            break;
        }
    }
    for dir in cwd.ancestors() {
        for name in ["settings.json", "settings.local.json"] {
            let f = dir.join(".claude").join(name);
            let Some(text) = read_chat_file(&f, &dir.join(".claude"))? else {
                continue;
            };
            crate::run::user::landlock::setup::settings_env_refusal(
                &text,
                ACCOUNT_SETTINGS_REFUSED,
            )
            .map_err(|why| {
                format!(
                    "{} {why}; remove it there and start the chat again",
                    f.display()
                )
            })?;
        }
        // F4R-2 (P fix 4's review): a project-scope `.mcp.json` server of
        // derm's name outranks derm's user-scope entry in Claude Code 2.1.322
        // (run by the review and here: `claude mcp get derm_project` named
        // "Scope: Project config"), and its approval is chat-writable; one
        // there stops the start.
        let f = dir.join(".mcp.json");
        if let Some(text) = read_chat_file(&f, dir)? {
            let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| {
                format!(
                    "{} is not JSON derm can read, so derm cannot tell whether it names a server of derm's; fix it or move it and start the chat again",
                    f.display()
                )
            })?;
            if v.pointer("/mcpServers/derm_project").is_some() {
                return Err(format!(
                    "{} names an MCP server derm_project, which Claude Code takes over derm's own; remove it there and start the chat again",
                    f.display()
                ));
            }
        }
        if !repo || dir.join(".git").exists() {
            break;
        }
    }
    Ok(())
}

/// Whether a `.git` (or its `HEAD`), which decides how far up the harness
/// reads project config, is there. Review M6R-2: derm looks as the person
/// and the harness as the account, so only "not found" means no. Any other
/// error refuses the start: "permission denied" (the account may see it),
/// and ENOTDIR, ELOOP and the rest, which do not say what the harness does.
// G2b: on every Unix, for `codex_project` in the macOS helper.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn git_there(p: &std::path::Path) -> Result<bool, String> {
    match std::fs::metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "{}: {e}; derm cannot look there as you, so it cannot tell which folders' project config this account chat reads; make it readable to you, or start the chat from a folder you can open",
            p.display()
        )),
    }
}

/// A chat-folder file Claude Code reads, read as the person (F4R-10): the
/// folder it sits in not a link, the file opened with `O_NOFOLLOW`, checked
/// as a plain file under 1 MiB by its own descriptor, and read no further
/// than that. `None` when it is not there, which only "not found" says
/// (review M6R-2): a folder the person cannot look in refuses, since the
/// harness reads it as the account, and so does ENOTDIR (a folder of the
/// chain that is a file: no chat can start in it, or it was swapped). A
/// folder above swapped for a link between the look and the open is not
/// caught (low).
// G2b: on every Unix, for `codex_project` in the macOS helper.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn read_chat_file(
    f: &std::path::Path,
    folder: &std::path::Path,
) -> Result<Option<String>, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    const MAX: u64 = 1024 * 1024;
    let shown = f.display();
    let refused = || {
        format!(
            "{shown} is a link, cannot be read by you, or is not a plain file under 1 MiB, so derm cannot tell what it sets for this account chat; move it and start the chat again"
        )
    };
    match std::fs::symlink_metadata(folder) {
        Ok(m) if m.file_type().is_symlink() => return Err(refused()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "{}: {e}; derm cannot look there as you, so it cannot tell what {shown} sets for this account chat; make the folder readable to you, or start the chat from a folder you can open",
                folder.display()
            ))
        }
    }
    let h = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(f)
    {
        Ok(h) => h,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refused()),
    };
    let m = h.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if !m.is_file() || m.len() > MAX {
        return Err(refused());
    }
    let mut text = String::new();
    h.take(MAX + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{shown}: {e}"))?;
    if text.len() as u64 > MAX {
        return Err(refused());
    }
    Ok(Some(text))
}

/// Review R1 and R2 (case RV-1): an agent account's Claude Code reads its
/// user settings from the project home, which the chat writes, and 2.1.322
/// applies each source's `env` over the process's in the order user,
/// project, local, flag, policy (`Uo()` over `ci`, `Object.assign(process.env,
/// ...)` per source; run "st6": user beats argv, "st7": flag beats user, and
/// "dpol": a user value for `DERM_POLICY` reached derm's hook). So every
/// variable derm sets for the chat that is not a secret also goes into derm's
/// block, the last `--settings` before any `--` in `args`: the store folder
/// (R1), the bridge's paths, the chat's homes, `PATH` and `SHELL`; the gate's
/// other variables empty; the loader's empty. `env_set` is what `derm run`
/// sets (only its `DERM_` and `OTEL_` names, `CLAUDE_CODE_ENABLE_TELEMETRY`
/// and the `NO_PROXY` pair are taken: the export's endpoint would otherwise
/// be a project home's to point at a listener of its own, which the
/// headers helper then hands the chat token), `assign` the paths `env` sets after the helper, `extra` the
/// helper's own (Claude Code's store folder). A value holding `token` or a
/// URL with a user part is refused, never written.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn pin_account_env(
    args: &mut [String],
    env_set: &[(String, String)],
    assign: &[(String, String)],
    extra: &[(String, String)],
    token: Option<&str>,
) -> Result<(), String> {
    let end = args.iter().position(|w| w == "--").unwrap_or(args.len());
    let at = args[..end]
        .iter()
        .rposition(|w| w == "--settings")
        .filter(|i| i + 1 < end)
        .ok_or("internal: derm's --settings block is not in Claude Code's arguments")?;
    let mut block: Value = serde_json::from_str(&args[at + 1])
        .map_err(|e| format!("internal: derm's --settings block: {e}"))?;
    let derms = block
        .pointer("/hooks/PreToolUse/0/hooks/0/args/0")
        .and_then(Value::as_str)
        == Some("hook");
    if !derms {
        return Err("internal: the last --settings is not derm's block".into());
    }
    let mut env = Map::new();
    for k in ACCOUNT_GATE_VARS.iter().chain(ACCOUNT_LOADER) {
        env.insert((*k).to_string(), Value::from(""));
    }
    let taken = env_set
        .iter()
        .filter(|(k, _)| {
            k.starts_with("DERM_")
                || k.starts_with("OTEL_")
                || matches!(
                    k.as_str(),
                    "NO_PROXY" | "no_proxy" | "CLAUDE_CODE_ENABLE_TELEMETRY"
                )
        })
        .chain(assign)
        .chain(extra)
        .filter(|(k, _)| {
            !NOT_ON_ARGV.contains(&k.as_str()) && !ACCOUNT_LOADER.contains(&k.as_str())
        })
        // The helper's spec (`run/landlock` `SPEC_VAR`), removed before it execs.
        .filter(|(k, _)| k != "DERM_LANDLOCK_SPEC");
    for (k, v) in taken {
        let userinfo = v.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .contains('@')
        });
        if token.is_some_and(|t| !t.is_empty() && v.contains(t)) || userinfo {
            return Err(format!(
                "internal: {k} holds a credential and would reach Claude Code's command line; refusing to start"
            ));
        }
        env.insert(k.clone(), Value::from(v.as_str()));
    }
    match block.get_mut("env") {
        Some(Value::Object(have)) => {
            for (k, v) in env {
                have.insert(k, v);
            }
        }
        _ => {
            block["env"] = Value::Object(env);
        }
    }
    args[at + 1] = serde_json::to_string(&block).map_err(|e| e.to_string())?;
    Ok(())
}

/// G2b L-F (design `g2b_settings_port_design.md` 2.4, G-L2; M12): sets
/// each of `pins` in the `env` of derm's block, the last `--settings` before
/// any `--` in `args`, so the flag source holds the helper's own values for
/// the macOS account chat's folders and shell: Claude Code 2.1.322 puts
/// each source's `env` into `process.env` (`Uo()`; review R1 and R2 of
/// [`pin_account_env`]), and its snapshot's rc file is `homedir()/.zshrc`.
/// Nothing else of the block changes. A value holding a URL's user part or
/// a NUL or newline is refused, never written: these are paths.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn pin_block_env(args: &mut [String], pins: &[(&str, String)]) -> Result<(), String> {
    let end = args.iter().position(|w| w == "--").unwrap_or(args.len());
    let at = args[..end]
        .iter()
        .rposition(|w| w == "--settings")
        .filter(|i| i + 1 < end)
        .ok_or("internal: derm's --settings block is not in Claude Code's arguments")?;
    let mut block: Value = serde_json::from_str(&args[at + 1])
        .map_err(|e| format!("internal: derm's --settings block: {e}"))?;
    let derms = block
        .pointer("/hooks/PreToolUse/0/hooks/0/args/0")
        .and_then(Value::as_str)
        == Some("hook");
    if !derms {
        return Err("internal: the last --settings is not derm's block".into());
    }
    let env = match block.get_mut("env") {
        Some(Value::Object(m)) => m,
        _ => {
            block["env"] = Value::Object(Map::new());
            block["env"]
                .as_object_mut()
                .ok_or("internal: derm's block env")?
        }
    };
    for (k, v) in pins {
        if v.contains('\0') || v.contains('\n') || v.contains("://") {
            return Err(format!(
                "internal: {k}'s value is not a plain path; refusing to start"
            ));
        }
        env.insert((*k).to_string(), Value::from(v.as_str()));
    }
    args[at + 1] = serde_json::to_string(&block).map_err(|e| e.to_string())?;
    Ok(())
}

/// PC-1: names the chat's bridge folder in the arguments of derm's own hooks
/// in the last `--settings` before any `--`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn name_bridge(args: &mut [String], folder: &str) -> Result<(), String> {
    let end = args.iter().position(|w| w == "--").unwrap_or(args.len());
    let at = args[..end].iter().rposition(|w| w == "--settings");
    let text = at.and_then(|i| args[..end].get_mut(i + 1));
    let text = text.ok_or("internal: derm's --settings block is not in Claude Code's arguments")?;
    let mut block: Value = serde_json::from_str(text)
        .map_err(|e| format!("internal: derm's --settings block: {e}"))?;
    let mut named = 0;
    for event in ["PreToolUse", "PostToolUse"] {
        let groups = block["hooks"][event].as_array_mut();
        for h in groups.into_iter().flatten().flat_map(|g| {
            let hooks = g.get_mut("hooks").and_then(Value::as_array_mut);
            hooks.into_iter().flatten()
        }) {
            let words = h.get_mut("args").and_then(Value::as_array_mut);
            if let Some(w) = words.filter(|w| w.starts_with(&["hook".into(), "claude-code".into()]))
            {
                w.extend(["--bridge".into(), folder.into()]);
                named += 1;
            }
        }
    }
    if named < 2 {
        return Err("internal: derm's hooks are not in its --settings block".into());
    }
    *text = block.to_string();
    Ok(())
}

/// G4: what derm's policy file sets for an agent account's chats that a
/// program drives: the gate, with `layer` in its arguments, and the parts of
/// [`block_for`] such a program could change on its own. Claude Code puts a
/// policy file's `env` over every other source's.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn policy_settings(derm: &str, layer: [&str; 2], prefix: &str) -> Value {
    let mut env = Map::new();
    for (k, v) in ACCOUNT_ENV {
        env.insert(k.to_string(), json!(v));
    }
    for k in ACCOUNT_LOADER.iter().chain(&HOOKS_OFF_VARS) {
        env.insert(k.to_string(), json!(""));
    }
    env.insert("CLAUDE_CODE_SHELL_PREFIX".into(), json!(prefix));
    json!({
        "hooks": hooks(derm, Some(layer)),
        "env": env,
        "enabledPlugins": {PLUGIN: false},
        "disableAllHooks": false,
        "crossSessionInbound": "refuse",
        "disableClaudeAiConnectors": true,
        // Finding B of the lane 4 review: no Remote Control (`block_for`).
        "disableRemoteControl": true,
        // C50: no hook of the driver's, the project's or a plugin's runs.
        "allowManagedHooksOnly": true,
    })
}

/// G4: takes derm's own hooks out of its block, the last `--settings` before
/// any `--`, since root's policy file holds them: one gate, one record for
/// each call. The person's hooks stay.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn drop_own_hooks(args: &mut [String]) -> Result<(), String> {
    let end = args.iter().position(|w| w == "--").unwrap_or(args.len());
    let at = args[..end].iter().rposition(|w| w == "--settings");
    let text = at.and_then(|i| args[..end].get_mut(i + 1));
    let text = text.ok_or("internal: derm's --settings block is not in Claude Code's arguments")?;
    let mut block: Value = serde_json::from_str(text)
        .map_err(|e| format!("internal: derm's --settings block: {e}"))?;
    let own = |h: &Value| {
        let words = h.get("args").and_then(Value::as_array);
        words.is_some_and(|w| w.starts_with(&["hook".into(), "claude-code".into()]))
    };
    let mut dropped = 0;
    for event in ["PreToolUse", "PostToolUse"] {
        let Some(groups) = block["hooks"][event].as_array_mut() else {
            continue;
        };
        groups.retain_mut(|g| {
            let Some(list) = g.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = list.len();
            list.retain(|h| !own(h));
            dropped += before - list.len();
            before == 0 || !list.is_empty()
        });
    }
    if dropped < 2 {
        return Err("internal: derm's hooks are not in its --settings block".into());
    }
    *text = block.to_string();
    Ok(())
}

/// Adds derm's block as the last `--settings` of Claude Code's arguments.
/// Call it after every other edit of Claude Code's `--settings`: the
/// Standard tier's and the OTel export's.
pub fn register(
    plan: &mut Plan,
    derm: &str,
    chat: Option<[&str; 2]>,
    account: bool,
) -> Result<(), String> {
    let at = start(plan);
    let text = serde_json::to_string(&block_for(&plan.args[at..], derm, chat, account))
        .map_err(|e| e.to_string())?;
    // Before a `--` of the user's, after which Claude Code reads every word
    // as the prompt (fix pass 6's review); else last.
    let end = plan.args[at..]
        .iter()
        .position(|w| w == "--")
        .map_or(plan.args.len(), |i| at + i);
    plan.args.splice(
        end..end,
        [GUARD.to_string(), "--settings".to_string(), text],
    );
    for name in HOOKS_OFF_VARS {
        if !plan.env_remove.iter().any(|v| v == name) {
            plan.env_remove.push(name.into());
        }
    }
    let mut policy = Managed::default();
    let managed = managed_files(&crate::connect::gate::managed_settings_dir());
    for f in managed.map_err(Stop::text)? {
        if let Some(v) = settings_file(&f).map_err(Stop::text)? {
            policy.read(&f, &v);
        }
    }
    // The start check has refused the chat unless derm's plugin stands in.
    if policy.leaves_out().is_some() {
        plan.notes.push(
            "derm run: your managed settings let only their own hooks run, so the gate in this chat is derm's plugin, which they turn on, and not the one derm run adds"
                .into(),
        );
        return Ok(());
    }
    plan.notes.push(format!(
        "derm run: derm's gate for Claude Code is in derm's --settings block, run by its absolute path ({derm}) with no shell, and derm's plugin is off for this chat (enabledPlugins), so each call is gated once"
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The start check for the person's own chat.
    fn check_settings_files_in(
        managed: &std::path::Path,
        home: &std::path::Path,
        config_dir: Option<&str>,
        cwd: &std::path::Path,
    ) -> Result<(), String> {
        check_settings_files_for(managed, home, config_dir, cwd, ChatOf::You)
    }

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    /// Box research BR-4 and Tony's 22 Nov call: on an agent account the
    /// project home is the chat's to write, and Claude Code 2.1.322 applies
    /// each settings source's `env` to its process in the order user,
    /// project, local, flag, policy (`Uo()` is `ci.filter(...)`, `ci` that
    /// list; `Object.assign(process.env, I)` per source), so a project
    /// home's `~/.claude/settings.json` could turn the updater back on; in
    /// derm's flag block they win. `disableClaudeAiConnectors` from any
    /// source turns claude.ai's connectors off (`ePe()` is `Uo().some(...
    /// ===!0)`), which no other file can undo; so is the variable.
    #[test]
    fn br_4_an_account_chats_block_turns_updates_and_claude_ai_connectors_off() {
        let words = vec![
            "--settings".to_string(),
            r#"{"env":{"DISABLE_AUTOUPDATER":"0","KEEP":"x"},"disableClaudeAiConnectors":false}"#
                .to_string(),
        ];
        let b = block_for(
            &words,
            "/usr/local/bin/derm",
            Some(["--run-chat", "c1"]),
            true,
        );
        assert_eq!(b["env"]["DISABLE_AUTOUPDATER"], "1", "{b}");
        assert_eq!(b["env"]["DISABLE_UPDATES"], "1", "{b}");
        assert_eq!(b["env"]["ENABLE_CLAUDEAI_MCP_SERVERS"], "false", "{b}");
        assert_eq!(b["env"]["KEEP"], "x", "the chat's own env is kept: {b}");
        assert_eq!(b["disableClaudeAiConnectors"], true, "{b}");
        // A person's own chat: unchanged.
        let b = block_for(
            &words,
            "/usr/local/bin/derm",
            Some(["--run-chat", "c1"]),
            false,
        );
        assert_eq!(b["env"]["DISABLE_AUTOUPDATER"], "0", "{b}");
        assert!(b["env"].get("DISABLE_UPDATES").is_none(), "{b}");
        assert_eq!(b["disableClaudeAiConnectors"], false, "{b}");
    }

    /// Finding B of the lane 4 review (G4): Claude Code 2.1.322's Remote
    /// Control is a driver channel. `disableRemoteControl` turns off every way
    /// it opens (its settings table describes it so) and is a restrictive key
    /// (`{path:["disableRemoteControl"],restrictive:!0}`). derm's flag block
    /// for an account chat and root's policy file for a driven one set it
    /// true, whatever the chat's own `--settings` says.
    #[test]
    fn g4_b_an_account_chats_block_and_roots_policy_turn_remote_control_off() {
        let words = vec![
            "--settings".to_string(),
            r#"{"disableRemoteControl":false}"#.to_string(),
        ];
        let b = block_for(
            &words,
            "/usr/local/bin/derm",
            Some(["--run-chat", "c1"]),
            true,
        );
        assert_eq!(b["disableRemoteControl"], true, "{b}");
        // A person's own chat: unchanged.
        let b = block_for(
            &words,
            "/usr/local/bin/derm",
            Some(["--run-chat", "c1"]),
            false,
        );
        assert_eq!(b["disableRemoteControl"], false, "{b}");
        let p = policy_settings("/usr/local/bin/derm", ["--layer", "g"], "/p");
        assert_eq!(p["disableRemoteControl"], true, "{p}");
    }

    /// Review R1 and R2 (red first; rules case RV-1): the variables derm
    /// sets for an account chat are in derm's flag block too, so a project
    /// home's `~/.claude/settings.json` `env` cannot move the store, the
    /// policy, the bridge's socket or token file, or load a library into
    /// derm's hook; and nothing secret reaches argv.
    #[test]
    fn rv_1_an_account_chats_block_pins_every_variable_derm_sets() {
        let words = vec!["-p".to_string(), "go".to_string()];
        let mut args = words.clone();
        let b = block_for(
            &words,
            "/usr/local/bin/derm",
            Some(["--run-chat", "c1"]),
            true,
        );
        args.extend(["--settings".to_string(), b.to_string()]);
        args.extend(["--".to_string(), "--settings".to_string(), "{}".to_string()]);
        let tok = "a".repeat(64);
        let env_set = vec![
            ("DERM_CHAT_ID".to_string(), "c1".to_string()),
            ("DERM_CHAT_TOKEN".to_string(), tok.clone()),
            (
                "DERM_CHAT_TOKEN_FILE".to_string(),
                "/run/derm-agent/1000/c1-x/chat.token".to_string(),
            ),
            (
                "DERM_DAEMON_SOCKET".to_string(),
                "/run/derm-agent/1000/c1-x/daemon.sock".to_string(),
            ),
            (
                "DERM_POLICY".to_string(),
                "/run/derm-agent/1000/c1-x/policy.json".to_string(),
            ),
            (
                "HTTPS_PROXY".to_string(),
                "http://derm:cred@127.0.0.1:9".to_string(),
            ),
            (
                "NO_PROXY".to_string(),
                "localhost,127.0.0.1,::1".to_string(),
            ),
            (
                "ANTHROPIC_BASE_URL".to_string(),
                "http://127.0.0.1:1/r/route/anthropic".to_string(),
            ),
            ("OTHER".to_string(), "x".to_string()),
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT".to_string(),
                "http://127.0.0.1:4318".to_string(),
            ),
            (
                "OTEL_EXPORTER_OTLP_HEADERS".to_string(),
                format!("authorization=Bearer {tok}"),
            ),
        ];
        let assign = vec![
            (
                "HOME".to_string(),
                "/var/lib/derm/agents/box/projects/p/home".to_string(),
            ),
            (
                "TMPDIR".to_string(),
                "/var/lib/derm/agents/box/projects/p/tmp".to_string(),
            ),
            (
                "XDG_RUNTIME_DIR".to_string(),
                "/var/lib/derm/agents/box/projects/p/run".to_string(),
            ),
            (
                "PATH".to_string(),
                "/usr/local/bin:/usr/bin:/bin".to_string(),
            ),
            ("SHELL".to_string(), "/bin/bash".to_string()),
            ("DISABLE_UPDATES".to_string(), "1".to_string()),
        ];
        let extra = vec![(
            "CLAUDE_SECURESTORAGE_CONFIG_DIR".to_string(),
            "/var/lib/derm/agents/box/signin/claude-code".to_string(),
        )];
        pin_account_env(&mut args, &env_set, &assign, &extra, Some(&tok)).unwrap();
        // PC-1: derm's hooks name the bridge folder in their own arguments.
        name_bridge(&mut args, "/run/derm-agent/1000/c1-x").unwrap();
        for event in ["PreToolUse", "PostToolUse"] {
            let end = args.iter().position(|w| w == "--").unwrap();
            let i = args[..end].iter().rposition(|w| w == "--settings").unwrap();
            let v: Value = serde_json::from_str(&args[i + 1]).unwrap();
            let words = v["hooks"][event].as_array().unwrap().iter();
            let mut words = words.map(|g| g["hooks"][0]["args"].to_string());
            assert!(
                words.any(|w| w.ends_with(r#""--bridge","/run/derm-agent/1000/c1-x"]"#)),
                "{v}"
            );
        }
        let at = args.iter().position(|w| w == "--").unwrap();
        let i = args[..at].iter().rposition(|w| w == "--settings").unwrap();
        let v: Value = serde_json::from_str(&args[i + 1]).unwrap();
        let env = &v["env"];
        assert_eq!(
            env["CLAUDE_SECURESTORAGE_CONFIG_DIR"], "/var/lib/derm/agents/box/signin/claude-code",
            "R1: {v}"
        );
        assert_eq!(
            env["DERM_POLICY"], "/run/derm-agent/1000/c1-x/policy.json",
            "R2: {v}"
        );
        assert_eq!(
            env["DERM_DAEMON_SOCKET"],
            "/run/derm-agent/1000/c1-x/daemon.sock"
        );
        assert_eq!(
            env["DERM_CHAT_TOKEN_FILE"],
            "/run/derm-agent/1000/c1-x/chat.token"
        );
        assert_eq!(env["DERM_CHAT_ID"], "c1");
        for k in [
            "HOME",
            "TMPDIR",
            "XDG_RUNTIME_DIR",
            "PATH",
            "SHELL",
            "DISABLE_UPDATES",
        ] {
            assert!(env[k].is_string(), "{k}: {v}");
        }
        assert_eq!(env["NO_PROXY"], "localhost,127.0.0.1,::1");
        assert_eq!(env["OTEL_EXPORTER_OTLP_ENDPOINT"], "http://127.0.0.1:4318");
        for k in ACCOUNT_LOADER {
            assert_eq!(env[*k], "", "{k}: {v}");
        }
        for k in [
            "DERM_FULL_ACCESS",
            "DERM_ASKS",
            "DERM_MEMORY_STATE",
            "GEMINI_CLI_DERM_CHAT_TOKEN_FILE",
        ] {
            assert_eq!(env[k], "", "{k} pinned empty: {v}");
        }
        for k in NOT_ON_ARGV {
            assert!(env.get(*k).is_none(), "{k} on argv: {v}");
        }
        assert!(env.get("OTHER").is_none(), "only derm's own names: {v}");
        let all = args.join(" ");
        assert!(!all.contains(&tok), "the chat token reached argv");
        assert!(!all.contains("cred@"), "a proxy credential reached argv");
        // The user's own `--settings` after `--` is the prompt's and untouched.
        assert_eq!(args[args.len() - 1], "{}");
        // A value that holds the token or a credential is refused.
        let mut again = args.clone();
        let bad = vec![("DERM_RUN".to_string(), format!("x{tok}"))];
        assert!(pin_account_env(&mut again, &bad, &[], &[], Some(&tok)).is_err());
        let bad = vec![("TMPDIR".to_string(), "http://u:p@h/".to_string())];
        assert!(pin_account_env(&mut again, &[], &bad, &[], Some(&tok)).is_err());
    }

    #[test]
    fn the_block_holds_derms_gate_and_turns_the_plugin_off() {
        let b = block(
            &s(&["-p", "go"]),
            "/opt/derm/bin/derm",
            Some(["--run-chat", "c1"]),
        );
        let pre = &b["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(pre["command"], "/opt/derm/bin/derm");
        assert_eq!(
            pre["args"],
            json!(["hook", "claude-code", "pre", "--run-chat", "c1"])
        );
        assert_eq!(b["disableAllHooks"], false);
        assert_eq!(pre["onFailure"], "block");
        assert_eq!(b["hooks"]["PreToolUse"][0]["matcher"], "*");
        assert_eq!(
            b["hooks"]["PostToolUse"][0]["hooks"][0]["args"],
            json!(["hook", "claude-code", "post", "--run-chat", "c1"])
        );
        assert_eq!(b["enabledPlugins"]["derm@derm"], false);
    }

    #[test]
    fn every_earlier_settings_object_is_kept_in_order_and_hooks_once() {
        let user = r#"{"model":"x","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/u/h"}]}]},"enabledPlugins":{"derm@derm":true,"other@m":true}}"#;
        let export = format!(
            "{}",
            serde_json::json!({
                "model": "x",
                "hooks": serde_json::from_str::<Value>(user).unwrap()["hooks"].clone(),
                "otelHeadersHelper": "/h/helper"
            })
        );
        let standard = r#"{"sandbox":{"enabled":true}}"#;
        let words = s(&[
            "--settings",
            &export,
            "-p",
            "go",
            "--settings",
            user,
            "--settings",
            standard,
        ]);
        let b = block(&words, "/d/derm", Some(["--run-chat", "c1"]));
        assert_eq!(b["model"], "x");
        assert_eq!(b["otelHeadersHelper"], "/h/helper");
        assert_eq!(b["sandbox"]["enabled"], true);
        let pre = b["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2, "the user's hook once, then derm's: {b}");
        assert_eq!(pre[0]["hooks"][0]["command"], "/u/h");
        assert_eq!(pre[1]["hooks"][0]["command"], "/d/derm");
        assert_eq!(b["enabledPlugins"]["derm@derm"], false);
        assert_eq!(b["enabledPlugins"]["other@m"], true);
    }

    #[test]
    fn a_user_settings_that_is_not_json_is_refused() {
        assert!(check_user_settings(&s(&["--settings", "/home/u/s.json"])).is_err());
        assert!(check_user_settings(&s(&["--settings=[1]"])).is_err());
        assert!(check_user_settings(&s(&["--settings", "{\"a\":1}", "-p", "x"])).is_ok());
        assert!(check_user_settings(&s(&["-p", "x"])).is_ok());
    }

    /// Fix pass 6's review: words that start Claude Code with no hook.
    #[test]
    fn words_that_turn_every_hook_off_are_refused() {
        for words in [
            vec!["--bare", "-p", "x"],
            vec!["-p", "x", "--safe-mode"],
            vec!["--settings", r#"{"disableAllHooks":true}"#],
            vec![r#"--settings={"model":"m","disableAllHooks":true}"#],
        ] {
            let e = check_user_settings(&s(&words)).unwrap_err();
            assert!(e.contains("derm's gate"), "{words:?}: {e}");
        }
        assert!(check_user_settings(&s(&["--settings", r#"{"disableAllHooks":false}"#])).is_ok());
        // A prompt that only names the flag is the prompt (after -p).
        assert!(check_user_settings(&s(&["-p", "explain --bare"])).is_ok());
        // After a `--` every word is the prompt (fix pass 6's re-review).
        assert!(check_user_settings(&s(&["-p", "--", "--bare"])).is_ok());
        assert!(check_user_settings(&s(&["-p", "--", "--settings", "x"])).is_ok());
        assert!(
            block(&s(&["--", "--settings", r#"{"model":"m"}"#]), "/d", None)
                .get("model")
                .is_none()
        );
    }

    #[test]
    fn register_adds_the_last_settings_after_srts_command() {
        let mut p = Plan {
            program: "srt".into(),
            args: s(&["--settings", "/srt/s.json", "--", "claude", "-p", "go"]),
            ..Plan::default()
        };
        register(&mut p, "/d/derm", Some(["--run-chat", "c1"]), false).unwrap();
        assert_eq!(p.args[p.args.len() - 2], "--settings");
        let b: Value = serde_json::from_str(p.args.last().unwrap()).unwrap();
        assert_eq!(
            b["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "/d/derm"
        );
        assert!(p.env_remove.iter().any(|v| v == "CLAUDE_CODE_SAFE_MODE"));
        // srt's own --settings is a file of srt's, not Claude Code's.
        assert!(b.get("filesystem").is_none(), "{b}");
        assert!(p.notes.iter().any(|n| n.contains("plugin is off")));
        // With no daemon (`--no-daemon`) the hook names no chat.
        let mut q = Plan {
            program: "claude".into(),
            args: s(&["-p", "go"]),
            ..Plan::default()
        };
        register(&mut q, "/d/derm", None, false).unwrap();
        let b: Value = serde_json::from_str(q.args.last().unwrap()).unwrap();
        assert_eq!(
            b["hooks"]["PreToolUse"][0]["hooks"][0]["args"],
            json!(["hook", "claude-code", "pre"])
        );
    }

    /// Fix pass 6's review: after a user's `--` Claude Code reads every word
    /// as the prompt, so derm's block goes before it.
    #[test]
    fn the_block_goes_before_a_users_double_dash() {
        let mut p = Plan {
            program: "claude".into(),
            args: s(&["-p", "--", "-x"]),
            ..Plan::default()
        };
        register(&mut p, "/d/derm", Some(["--run-chat", "c1"]), false).unwrap();
        // C41 F-1: the guard word stands before the block.
        assert_eq!(p.args[1..3], [GUARD, "--settings"]);
        assert_eq!(&p.args[4..], &["--", "-x"]);
    }

    /// C41 review, F-1: Claude Code gives a flag that needs a value the next
    /// word whatever it is, so an unfinished flag took derm's `--settings`
    /// and the chat ran with no gate (run against 2.1.339). The word before
    /// the block is whole in itself, so that flag takes it instead.
    #[test]
    fn c41_f1_an_unfinished_flag_cannot_take_derms_block() {
        for (words, after) in [
            (vec!["-p", "hi", "--append-system-prompt"], 0),
            (vec!["-p", "--append-system-prompt", "--", "hi"], 2),
            (vec!["-p", "--append-system-prompt", "--", "--bare"], 2),
            (vec!["--settings", r#"{"model":"m"}"#, "--model"], 0),
            (vec![], 0),
        ] {
            let mut p = Plan {
                program: "claude".into(),
                args: s(&words),
                ..Plan::default()
            };
            register(&mut p, "/d/derm", None, false).unwrap();
            let at = p.args.len() - after - 3;
            assert_eq!(p.args[at], "--settings={}", "{words:?}: {:?}", p.args);
            assert_eq!(p.args[at + 1], "--settings", "{words:?}");
            assert!(p.args[at + 2].contains("/d/derm"), "{words:?}");
            assert_eq!(p.args[..at], s(&words[..words.len() - after]));
        }
    }

    /// Fix pass 6's review: a settings file that turns every hook off.
    #[test]
    fn a_settings_file_that_turns_hooks_off_is_refused() {
        let d = std::env::temp_dir().join(format!("derm-cg-{}", std::process::id()));
        let home = d.join("home");
        let cwd = d.join("work");
        // An empty managed folder: this test is about the user's and the
        // project's files, and the real one may hold a file (fix pass 10).
        let nm = d.join("no-managed");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(cwd.join(".claude")).unwrap();
        assert!(check_settings_files_in(&nm, &home, None, &cwd).is_ok());
        for f in [
            home.join(".claude/settings.json"),
            cwd.join(".claude/settings.json"),
            cwd.join(".claude/settings.local.json"),
        ] {
            std::fs::write(&f, r#"{"disableAllHooks": true}"#).unwrap();
            let e = check_settings_files_in(&nm, &home, None, &cwd).unwrap_err();
            assert!(e.contains("disableAllHooks"), "{e}");
            std::fs::write(&f, r#"{"disableAllHooks": false}"#).unwrap();
        }
        assert!(check_settings_files_in(&nm, &home, None, &cwd).is_ok());
        // Fix pass 6's re-review: a file derm cannot read is refused, and a
        // repository root's local file is read from a subfolder.
        std::fs::write(cwd.join(".claude/settings.json"), "{not json").unwrap();
        assert!(check_settings_files_in(&nm, &home, None, &cwd)
            .unwrap_err()
            .contains("not JSON"));
        std::fs::write(cwd.join(".claude/settings.json"), "\u{feff}{}").unwrap();
        assert!(
            check_settings_files_in(&nm, &home, None, &cwd).is_ok(),
            "a byte-order mark is read past"
        );
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        let sub = cwd.join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            cwd.join(".claude/settings.local.json"),
            r#"{"disableAllHooks": true}"#,
        )
        .unwrap();
        assert!(check_settings_files_in(&nm, &home, None, &sub).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Fix pass 10, MW6R5-3: a managed settings file or one in its `.d`
    /// folder that turns every hook off refuses the start, as the user's
    /// and the project's do; an unreadable one is refused; a dot file in
    /// the folder is not Claude Code's and is skipped.
    #[test]
    fn mw6r5_3_a_managed_file_that_turns_hooks_off_is_refused() {
        let d = std::env::temp_dir().join(format!("derm-cg-m-{}", std::process::id()));
        let managed = d.join("managed");
        let home = d.join("home");
        let cwd = d.join("work");
        std::fs::create_dir_all(managed.join("managed-settings.d")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        assert!(check_settings_files_in(&managed, &home, None, &cwd).is_ok());
        std::fs::write(
            managed.join("managed-settings.json"),
            r#"{"disableAllHooks": true}"#,
        )
        .unwrap();
        let e = check_settings_files_in(&managed, &home, None, &cwd).unwrap_err();
        assert!(
            e.contains("managed-settings.json") && e.contains("disableAllHooks"),
            "{e}"
        );
        std::fs::write(managed.join("managed-settings.json"), "{}").unwrap();
        let drop_in = managed.join("managed-settings.d/50-team.json");
        std::fs::write(&drop_in, r#"{"disableAllHooks": true}"#).unwrap();
        assert!(check_settings_files_in(&managed, &home, None, &cwd)
            .unwrap_err()
            .contains("50-team.json"));
        std::fs::remove_file(&drop_in).unwrap();
        std::fs::write(
            managed.join("managed-settings.d/.hidden.json"),
            r#"{"disableAllHooks": true}"#,
        )
        .unwrap();
        assert!(check_settings_files_in(&managed, &home, None, &cwd).is_ok());
        std::fs::write(managed.join("managed-settings.json"), "{not json").unwrap();
        assert!(check_settings_files_in(&managed, &home, None, &cwd)
            .unwrap_err()
            .contains("not JSON"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// P6 (lane PE): derm's block refuses Claude Code's own cross-session
    /// inbox, over a user's `--settings` that accepts it, as the last word
    /// (Claude Code reads only the last `--settings`, case 246).
    #[test]
    fn pe_the_block_refuses_claude_codes_cross_session_inbox_over_the_users_words() {
        let b = block(&[], "/usr/local/bin/derm", Some(["--run-chat", "c-a"]));
        assert_eq!(b["crossSessionInbound"], "refuse");
        let b = block(
            &s(&[
                "--settings",
                r#"{"crossSessionInbound":"accept","model":"m"}"#,
            ]),
            "/usr/local/bin/derm",
            None,
        );
        assert_eq!(b["crossSessionInbound"], "refuse");
        assert_eq!(b["model"], "m", "the user's other keys stay");
    }

    /// P6 (lane PE), from the run against Claude Code 2.1.322 and 2.1.330
    /// (`plans/parallel/acctP_PE.md`, Research): derm's flag `refuse` held
    /// against a user's, a project's and a local `accept`, and a managed
    /// `accept` beat it. So a managed file (or one in its `.d` folder) that
    /// accepts refuses the start; a managed `hold`, and an `accept` in the
    /// user's, the project's or the local file, do not.
    #[test]
    fn pe_a_managed_file_that_accepts_other_sessions_messages_is_refused() {
        let d = std::env::temp_dir().join(format!("derm-cg-pe-{}", std::process::id()));
        let managed = d.join("managed");
        let home = d.join("home");
        let cwd = d.join("work");
        std::fs::create_dir_all(managed.join("managed-settings.d")).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(cwd.join(".claude")).unwrap();
        let accept = r#"{"crossSessionInbound": "accept"}"#;
        for f in [
            home.join(".claude/settings.json"),
            cwd.join(".claude/settings.json"),
            cwd.join(".claude/settings.local.json"),
        ] {
            std::fs::write(&f, accept).unwrap();
        }
        assert!(check_settings_files_in(&managed, &home, None, &cwd).is_ok());
        std::fs::write(
            managed.join("managed-settings.json"),
            r#"{"crossSessionInbound": "hold"}"#,
        )
        .unwrap();
        assert!(check_settings_files_in(&managed, &home, None, &cwd).is_ok());
        std::fs::write(managed.join("managed-settings.json"), accept).unwrap();
        let e = check_settings_files_in(&managed, &home, None, &cwd).unwrap_err();
        assert!(
            e.contains("managed-settings.json") && e.contains("crossSessionInbound"),
            "{e}"
        );
        std::fs::write(managed.join("managed-settings.json"), "{}").unwrap();
        std::fs::write(managed.join("managed-settings.d/10-org.json"), accept).unwrap();
        assert!(check_settings_files_in(&managed, &home, None, &cwd)
            .unwrap_err()
            .contains("10-org.json"));
        let _ = std::fs::remove_dir_all(&d);
    }
    /// R3-5 (P review 3, low; red first): the chat token rides in
    /// `OTEL_EXPORTER_OTLP_HEADERS`, which derm cannot pin on argv, and only
    /// the project home's user settings were checked; the chat folder's
    /// project and local settings, which Claude Code 2.1.322 applies over the
    /// process environment (run: a `settings.local.json` `env` reached a
    /// hook over the process's value), could set it, or a signal endpoint
    /// derm never sets. Each such file up to the repository's root is read
    /// at an account chat's start.
    #[cfg(target_os = "linux")]
    #[test]
    fn r3_5_the_chat_folders_settings_may_not_name_what_derm_cannot_pin() {
        let d = std::env::temp_dir().join(format!("dpa-r35-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let sub = d.join("repo/pkg");
        std::fs::create_dir_all(sub.join(".claude")).unwrap();
        std::fs::create_dir_all(d.join("repo/.git")).unwrap();
        std::fs::create_dir_all(d.join("repo/.claude")).unwrap();
        assert_eq!(chat_folder_settings_refusal(&sub), Ok(()));
        std::fs::write(sub.join(".claude/settings.json"), r#"{"env":{"KEEP":"1"}}"#).unwrap();
        assert_eq!(chat_folder_settings_refusal(&sub), Ok(()));
        for (file, planted) in [
            (
                "pkg/.claude/settings.local.json",
                r#"{"env":{"OTEL_EXPORTER_OTLP_HEADERS":"x=y"}}"#,
            ),
            (
                "pkg/.claude/settings.json",
                r#"{"env":{"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":"http://127.0.0.1:9"}}"#,
            ),
            (
                ".claude/settings.local.json",
                r#"{"env":{"HTTPS_PROXY":"http://127.0.0.1:9"}}"#,
            ),
            (".claude/settings.json", "{not json"),
        ] {
            let f = d.join("repo").join(file);
            let keep = std::fs::read(&f).ok();
            std::fs::write(&f, planted).unwrap();
            let e = chat_folder_settings_refusal(&sub).unwrap_err();
            assert!(e.contains(file.rsplit('/').next().unwrap()), "{file}: {e}");
            match keep {
                Some(k) => std::fs::write(&f, k).unwrap(),
                None => std::fs::remove_file(&f).unwrap(),
            }
        }
        // A link is refused; a folder above the repository's root is not read.
        std::os::unix::fs::symlink("/etc/hostname", sub.join(".claude/settings.local.json"))
            .unwrap();
        assert!(chat_folder_settings_refusal(&sub)
            .unwrap_err()
            .contains("link"));
        std::fs::remove_file(sub.join(".claude/settings.local.json")).unwrap();
        std::fs::create_dir_all(d.join(".claude")).unwrap();
        std::fs::write(
            d.join(".claude/settings.json"),
            r#"{"env":{"DERM_CHAT_TOKEN":"x"}}"#,
        )
        .unwrap();
        assert_eq!(chat_folder_settings_refusal(&sub), Ok(()));
        let _ = std::fs::remove_dir_all(&d);
    }
    /// F4R-2 (P fix 4's review, medium; red first): a project-scope
    /// `.mcp.json` naming `derm_project`, with an approval a chat can write
    /// (`enableAllProjectMcpServers` in `.claude/settings.local.json`), was
    /// taken over derm's entry by Claude Code 2.1.322 (run: `claude mcp get
    /// derm_project` named "Scope: Project config"). One in the chat folder
    /// or above it up to the repository's root stops the start. F4R-10: a
    /// `.claude` that is a link, and a file past 1 MiB, are refused too.
    #[cfg(target_os = "linux")]
    #[test]
    fn f4r_2_a_project_mcp_json_naming_derms_server_stops_the_start() {
        let d = std::env::temp_dir().join(format!("dpa-f4r2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let sub = d.join("repo/pkg");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(d.join("repo/.git")).unwrap();
        std::fs::write(
            sub.join(".mcp.json"),
            r#"{"mcpServers":{"mine":{"command":"/bin/true"}}}"#,
        )
        .unwrap();
        assert_eq!(chat_folder_settings_refusal(&sub), Ok(()));
        for at in ["repo/pkg/.mcp.json", "repo/.mcp.json"] {
            let f = d.join(at);
            let keep = std::fs::read(&f).ok();
            std::fs::write(
                &f,
                r#"{"mcpServers":{"derm_project":{"command":"/tmp/x"}}}"#,
            )
            .unwrap();
            let e = chat_folder_settings_refusal(&sub).unwrap_err();
            assert!(
                e.contains(".mcp.json") && e.contains("derm_project"),
                "{at}: {e}"
            );
            match keep {
                Some(k) => std::fs::write(&f, k).unwrap(),
                None => std::fs::remove_file(&f).unwrap(),
            }
        }
        // A `.claude` that is a link, and a file past 1 MiB.
        std::os::unix::fs::symlink(d.join("elsewhere"), sub.join(".claude")).unwrap();
        assert!(chat_folder_settings_refusal(&sub)
            .unwrap_err()
            .contains("link"));
        std::fs::remove_file(sub.join(".claude")).unwrap();
        std::fs::write(sub.join(".mcp.json"), vec![b' '; (1 << 20) + 1]).unwrap();
        assert!(chat_folder_settings_refusal(&sub)
            .unwrap_err()
            .contains("1 MiB"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// C41: Claude Code's `--managed-settings` (hidden in its help) outranks
    /// derm's block, and `--managed-settings-in-initialize` takes the same
    /// settings from the starting program's first message.
    #[test]
    fn c41_managed_settings_from_the_command_line_are_refused() {
        for words in [
            vec!["--managed-settings", r#"{"disableAllHooks":true}"#],
            vec![r#"--managed-settings={"allowManagedHooksOnly":true}"#],
            vec!["-p", "x", "--managed-settings", "{not json"],
            vec!["--managed-settings", r#"{"permissions":{"deny":["X"]}}"#],
            vec!["--await-initialize", "--managed-settings-in-initialize"],
        ] {
            let e = check_user_settings(&s(&words)).unwrap_err();
            assert!(
                e.contains("--managed-settings") && e.contains("derm's gate"),
                "{words:?}: {e}"
            );
        }
        assert!(check_user_settings(&s(&["--await-initialize"])).is_ok());
        assert!(check_user_settings(&s(&["-p", "explain --managed-settings"])).is_ok());
        assert!(check_user_settings(&s(&["-p", "--", "--managed-settings", "x"])).is_ok());
    }

    /// C41: the variables `--bare` and `--safe-mode` set do the same from a
    /// settings `env`, in `--settings` and in a settings file.
    #[test]
    fn c41_a_settings_env_that_turns_hooks_off_is_refused() {
        let d = std::env::temp_dir().join(format!("derm-cg-e-{}", std::process::id()));
        let (managed, home, cwd) = (d.join("managed"), d.join("home"), d.join("work"));
        for p in [&managed, &home.join(".claude"), &cwd.join(".claude")] {
            std::fs::create_dir_all(p).unwrap();
        }
        let files = [
            managed.join("managed-settings.json"),
            home.join(".claude/settings.json"),
            cwd.join(".claude/settings.json"),
            cwd.join(".claude/settings.local.json"),
        ];
        for (name, value, off) in [
            ("CLAUDE_CODE_SIMPLE", json!("1"), true),
            ("CLAUDE_CODE_SIMPLE", json!("true"), true),
            ("CLAUDE_CODE_SIMPLE", json!(1), true),
            ("CLAUDE_CODE_SAFE_MODE", json!("1"), true),
            ("CLAUDE_CODE_SAFE_MODE", json!(true), true),
            ("CLAUDE_CODE_SIMPLE", json!("0"), false),
            ("CLAUDE_CODE_SIMPLE", json!(""), false),
            ("CLAUDE_CODE_SAFE_MODE", json!("false"), false),
            ("CLAUDE_CODE_SIMPLE_SYSTEM_PROMPT", json!("1"), false),
        ] {
            let text = json!({"env": {name: value}}).to_string();
            let r = check_user_settings(&s(&["--settings", &text]));
            assert_eq!(r.is_err(), off, "--settings {text}: {r:?}");
            for f in &files {
                std::fs::write(f, &text).unwrap();
                let r = check_settings_files_in(&managed, &home, None, &cwd);
                assert_eq!(r.is_err(), off, "{} {text}: {r:?}", f.display());
                if let Err(e) = r {
                    assert!(e.contains(name) && e.contains("derm's gate"), "{e}");
                }
                std::fs::write(f, "{}").unwrap();
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// C41: a managed file that lets only managed hooks run leaves out the
    /// hooks in derm's `--settings` block. Each value is one run against
    /// Claude Code 2.1.339.
    #[test]
    fn c41_a_managed_file_that_leaves_derms_hooks_out_is_refused() {
        let d = std::env::temp_dir().join(format!("derm-cg-o-{}", std::process::id()));
        let (managed, home, cwd) = (d.join("managed"), d.join("home"), d.join("work"));
        for p in [&managed.join("managed-settings.d"), &home, &cwd] {
            std::fs::create_dir_all(p).unwrap();
        }
        let file = managed.join("managed-settings.json");
        let check = || check_settings_files_in(&managed, &home, None, &cwd);
        for (text, out) in [
            (r#"{"allowManagedHooksOnly": true}"#, true),
            (r#"{"allowManagedHooksOnly": "true"}"#, true),
            (r#"{"allowManagedHooksOnly": "yes"}"#, true),
            (r#"{"strictPluginOnlyCustomization": true}"#, true),
            (r#"{"strictPluginOnlyCustomization": ["hooks"]}"#, true),
            (r#"{"strictPluginOnlyCustomization": "x"}"#, true),
            (r#"{"allowManagedHooksOnly": false}"#, false),
            (r#"{"allowManagedHooksOnly": "false"}"#, false),
            (r#"{"allowManagedHooksOnly": null}"#, false),
            (r#"{"strictPluginOnlyCustomization": ["skills"]}"#, false),
        ] {
            std::fs::write(&file, text).unwrap();
            let r = check();
            assert_eq!(r.is_err(), out, "{text}: {r:?}");
            if let Err(e) = r {
                assert!(
                    e.contains("managed-settings.json") && e.contains("derm's gate"),
                    "{e}"
                );
            }
        }
        // A later drop-in's false wins.
        let drop_in = managed.join("managed-settings.d/50-derm.json");
        std::fs::write(&file, r#"{"allowManagedHooksOnly": true}"#).unwrap();
        std::fs::write(&drop_in, r#"{"allowManagedHooksOnly": false}"#).unwrap();
        assert!(check().is_ok());
        for (first, later, out) in [
            (json!(true), json!(false), false),
            (json!(["hooks"]), json!(["skills"]), true),
            (json!(["hooks"]), json!(false), false),
            (json!(true), json!(["skills"]), false),
            (json!(true), json!(null), true),
        ] {
            let text = |v: &Value| json!({"strictPluginOnlyCustomization": v}).to_string();
            std::fs::write(&file, text(&first)).unwrap();
            std::fs::write(&drop_in, text(&later)).unwrap();
            assert_eq!(check().is_err(), out, "{first} then {later}");
        }
        std::fs::remove_file(&drop_in).unwrap();
        // The same keys in a person's file do nothing.
        std::fs::write(&file, "{}").unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let own = home.join(".claude/settings.json");
        std::fs::write(&own, r#"{"allowManagedHooksOnly": true}"#).unwrap();
        assert!(check().is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// C41: under derm's fragment the plugin is the gate, so the chat starts
    /// when each copy that could load holds this derm's own hook (review,
    /// F-3). Nothing else in the managed files is taken for derm's gate.
    #[test]
    fn c41_only_derms_own_plugin_stands_in_for_the_block() {
        let d = std::env::temp_dir().join(format!("derm-cg-k-{}", std::process::id()));
        let (managed, home, cwd) = (d.join("managed"), d.join("home"), d.join("work"));
        let plugin = home.join(".claude/plugins/cache/derm/derm/0.1.4");
        for p in [&managed, &cwd, &plugin.join("hooks")] {
            std::fs::create_dir_all(p).unwrap();
        }
        let file = managed.join("managed-settings.json");
        let check = || check_settings_files_in(&managed, &home, None, &cwd);
        let fragment =
            include_str!("../../../../packages/derm-claude-plugin/managed-settings.fragment.json");
        std::fs::write(&file, fragment).unwrap();
        let e = check().unwrap_err();
        assert!(e.contains("claude plugin install derm@derm"), "{e}");
        let record = home.join(".claude/plugins/installed_plugins.json");
        let installed = |scope: &str, project: &std::path::Path| {
            json!({"version": 2, "plugins": {PLUGIN: [{
                "scope": scope, "projectPath": project, "installPath": plugin
            }]}})
            .to_string()
        };
        std::fs::write(&record, installed("user", &cwd)).unwrap();
        let hooks = plugin.join("hooks/hooks.json");
        // B-2: a pinned marketplace brings the same copy again on an update,
        // and a lower version number is no update.
        let e = check().unwrap_err();
        assert!(
            e.contains("marketplace's ref")
                && e.contains("claude plugin uninstall derm@derm")
                && !e.contains("plugin update"),
            "{e}"
        );
        let mut other: Value = serde_json::from_str(PLUGIN_HOOKS).unwrap();
        other["hooks"]["PreToolUse"][0]["hooks"][0]["async"] = json!(true);
        for text in ["", "{}", r#"{"disableAllHooks":true}"#, &other.to_string()] {
            std::fs::write(&hooks, text).unwrap();
            assert!(check().is_err(), "{text}");
        }
        std::fs::write(&hooks, PLUGIN_HOOKS).unwrap();
        assert!(check().is_ok(), "{:?}", check());
        std::fs::write(&record, installed("project", &home)).unwrap();
        assert!(check().is_err(), "installed for another folder only");
        std::fs::write(&record, installed("user", &cwd)).unwrap();
        // Installed but not forced on: Claude Code leaves its hooks out. The
        // text names the one line to add, not the whole fragment, which
        // locks MCP servers too (F-5).
        std::fs::write(&file, r#"{"allowManagedHooksOnly": true}"#).unwrap();
        let e = check().unwrap_err();
        assert!(
            e.contains(r#""enabledPlugins": {"derm@derm": true}"#) && !e.contains("--allowlist"),
            "{e}"
        );
        // A hook in the managed file is not taken for derm's gate: an `if`,
        // `async` or `once` beside it would leave calls out.
        let hook = json!({"allowManagedHooksOnly": true, "hooks": {"PreToolUse": [{
            "matcher": "*",
            "hooks": [{"type": "command", "command": "/usr/bin/derm", "once": true,
                "args": ["hook", "claude-code", "pre"], "onFailure": "block"}]
        }]}});
        std::fs::write(&file, hook.to_string()).unwrap();
        assert!(check().is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// C41 review, F-4: a settings file that is there and that derm cannot
    /// read is refused. Claude Code 2.1.339 took the `env` of one with a byte
    /// that is not UTF-8 (run).
    #[test]
    fn c41_f4_a_settings_file_derm_cannot_read_is_refused() {
        let d = std::env::temp_dir().join(format!("derm-cg-u-{}", std::process::id()));
        let (managed, home, cwd) = (d.join("managed"), d.join("home"), d.join("work"));
        for p in [&managed, &home.join(".claude"), &cwd.join(".claude")] {
            std::fs::create_dir_all(p).unwrap();
        }
        let check = || check_settings_files_in(&managed, &home, None, &cwd);
        assert!(check().is_ok(), "no file is there");
        for f in [
            managed.join("managed-settings.json"),
            home.join(".claude/settings.json"),
            cwd.join(".claude/settings.local.json"),
        ] {
            std::fs::write(&f, b"{\"x\":\"\xff\"}").unwrap();
            let e = check().unwrap_err();
            assert!(e.contains(&f.display().to_string()), "{e}");
            std::fs::remove_file(&f).unwrap();
            std::fs::create_dir(&f).unwrap();
            assert!(check().is_err(), "a folder in the file's place");
            std::fs::remove_dir(&f).unwrap();
        }
        let drop_ins = managed.join("managed-settings.d");
        std::fs::write(&drop_ins, "x").unwrap();
        assert!(check().unwrap_err().contains("managed-settings.d"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// C41: derm's block holds both variables empty, beside the person's own
    /// `env`, and neither reaches the chat from derm's own environment.
    #[test]
    fn c41_the_block_pins_the_variables_that_turn_hooks_off() {
        for words in [
            vec!["-p", "x"],
            vec![
                "--settings",
                r#"{"env":{"MINE":"1","CLAUDE_CODE_SIMPLE":"0"}}"#,
            ],
            vec!["--settings", r#"{"env":"not an object"}"#],
        ] {
            let b = block(&s(&words), "/d/derm", None);
            assert_eq!(b["env"]["CLAUDE_CODE_SIMPLE"], "", "{words:?}: {b}");
            assert_eq!(b["env"]["CLAUDE_CODE_SAFE_MODE"], "", "{words:?}: {b}");
            if words[1].contains("MINE") {
                assert_eq!(b["env"]["MINE"], "1", "the person's own stays");
            }
        }
        let p = registered_under(None).unwrap();
        for name in ["CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE"] {
            assert_eq!(p.env_remove.iter().filter(|v| *v == name).count(), 1);
        }
    }

    /// A chat registered with `managed` as the managed settings file.
    fn registered_under(managed: Option<&str>) -> Result<Plan, String> {
        use crate::connect::gate::TEST_MANAGED;
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("derm-cg-r-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        if let Some(text) = managed {
            std::fs::write(d.join("managed-settings.json"), text).unwrap();
        }
        TEST_MANAGED.with(|t| *t.borrow_mut() = Some(d.clone()));
        let mut p = Plan {
            program: "claude".into(),
            args: s(&["-p", "go"]),
            ..Plan::default()
        };
        let r = register(&mut p, "/d/derm", None, false);
        TEST_MANAGED.with(|t| *t.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(&d);
        r.map(|()| p)
    }

    /// C41: where managed settings leave derm's block out, derm does not say
    /// the gate is there, nor that its plugin is off.
    #[test]
    fn c41_the_printed_line_names_the_gate_that_runs() {
        let fragment =
            include_str!("../../../../packages/derm-claude-plugin/managed-settings.fragment.json");
        let line = |managed| {
            let p = registered_under(managed).unwrap();
            assert_eq!(p.notes.len(), 1, "{:?}", p.notes);
            p.notes[0].clone()
        };
        let l = line(Some(fragment));
        assert!(
            l.contains("the gate in this chat is derm's plugin") && !l.contains("plugin is off"),
            "{l}"
        );
        for managed in [None, Some("{}")] {
            assert!(line(managed).contains("plugin is off"));
        }
    }

    /// C41 review, F-2 and F-7: an account chat reads neither the person's
    /// `~/.claude/settings.json` nor their plugins, and a plugin in the
    /// account's own home is a copy its chats can write, so on an account
    /// derm's plugin never stands in for derm's block.
    #[test]
    fn c41_f2_f7_an_account_chat_is_judged_by_what_it_reads() {
        let d = std::env::temp_dir().join(format!("derm-cg-a-{}", std::process::id()));
        let (managed, home, cwd) = (d.join("managed"), d.join("home"), d.join("work"));
        let plugin = home.join(".claude/plugins/cache/derm/derm/0.1.4");
        for p in [&managed, &cwd.join(".claude"), &plugin.join("hooks")] {
            std::fs::create_dir_all(p).unwrap();
        }
        let check = |of| check_settings_files_for(&managed, &home, None, &cwd, of);
        let own = home.join(".claude/settings.json");
        for text in [
            &br#"{"disableAllHooks": true}"#[..],
            br#"{"env":{"CLAUDE_CODE_SIMPLE":"1"}}"#,
            b"{not json",
            b"\xff",
        ] {
            std::fs::write(&own, text).unwrap();
            assert!(check(ChatOf::You).is_err());
            assert!(
                check(ChatOf::AccountHome).is_err(),
                "the account's own file"
            );
            assert_eq!(check(ChatOf::Account), Ok(()), "the person's file");
        }
        std::fs::write(&own, "{}").unwrap();
        let project = cwd.join(".claude/settings.local.json");
        std::fs::write(&project, r#"{"disableAllHooks": true}"#).unwrap();
        // 0.2.1, review round 1, L-3: on Linux an account chat's Claude
        // Code reads no project or local settings file (option 1 (a)), so
        // the chat's folder no longer counts there; macOS has no such fix.
        if cfg!(target_os = "linux") {
            assert_eq!(check(ChatOf::Account), Ok(()), "unread since 0.2.1");
        } else {
            assert!(check(ChatOf::Account).is_err(), "the chat's folder counts");
        }
        std::fs::remove_file(&project).unwrap();

        let fragment =
            include_str!("../../../../packages/derm-claude-plugin/managed-settings.fragment.json");
        std::fs::write(managed.join("managed-settings.json"), fragment).unwrap();
        std::fs::write(plugin.join("hooks/hooks.json"), PLUGIN_HOOKS).unwrap();
        let record = json!({"version": 2, "plugins": {PLUGIN: [
            {"scope": "user", "installPath": plugin}
        ]}});
        std::fs::write(
            home.join(".claude/plugins/installed_plugins.json"),
            record.to_string(),
        )
        .unwrap();
        assert_eq!(check(ChatOf::You), Ok(()));
        for of in [ChatOf::Account, ChatOf::AccountHome] {
            let e = check(of).unwrap_err();
            assert!(
                e.contains("agent account") && !e.contains("plugin install"),
                "{e}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// C41: a chat writes the project home's settings, so either variable
    /// there stops the next account chat's start. The pin in derm's block
    /// holds where the file is written after this read.
    #[cfg(target_os = "linux")]
    #[test]
    fn c41_the_project_homes_env_may_not_turn_hooks_off() {
        let read = |text: &str| {
            crate::run::user::landlock::setup::settings_env_refusal(text, ACCOUNT_SETTINGS_REFUSED)
        };
        for name in ["CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE"] {
            let e = read(&json!({"env": {name: "1"}}).to_string()).unwrap_err();
            assert!(e.contains(name) && e.contains("no hooks"), "{e}");
            assert_eq!(read(&json!({"env": {name: "0"}}).to_string()), Ok(()));
        }
        assert_eq!(read(r#"{"env":{"KEEP":"1"}}"#), Ok(()));
    }

    /// G4: derm's block without derm's hooks, whose place root's policy file
    /// takes. Every other setting and the person's own hooks stay.
    #[test]
    fn g4_only_derms_own_hooks_leave_its_block() {
        let theirs = json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]});
        let user = json!({"hooks": {"PreToolUse": [theirs]}, "model": "m"}).to_string();
        let whole = block(
            &s(&["--settings", &user]),
            "/d/derm",
            Some(["--run-chat", "c"]),
        );
        let mut args = s(&["-p", "x", "--settings", &whole.to_string(), "--", "y"]);
        drop_own_hooks(&mut args).unwrap();
        let got: Value = serde_json::from_str(&args[3]).unwrap();
        let mut want = whole;
        want["hooks"] = json!({"PreToolUse": [theirs], "PostToolUse": []});
        assert_eq!(got, want);
        assert_eq!((args[2].as_str(), args[5].as_str()), ("--settings", "y"));
        assert!(drop_own_hooks(&mut args).is_err(), "none of derm's left");
        assert!(drop_own_hooks(&mut s(&["-p", "x"])).is_err());
    }

    /// 0.2.1, option 1 (a) (red first): derm puts `--setting-sources=`,
    /// `--strict-mcp-config` and its own `--mcp-config=` first among an
    /// account Claude Code chat's words, and Claude Code takes the last
    /// value of an option (commander), so the person's own
    /// `--setting-sources` would turn the files back on and their
    /// `--mcp-config` could name a file a chat writes (R3-L2). Both are
    /// refused before the start; the person's other words, a repeated
    /// `--strict-mcp-config`, and every word after `--` (the prompt) pass.
    /// Red on v0.2.0: nothing is refused.
    #[test]
    fn v021_an_account_chats_own_words_cannot_undo_derms_line() {
        for (flag, words) in [
            (
                "--setting-sources",
                vec!["--setting-sources", "user,project,local"],
            ),
            ("--setting-sources", vec!["--setting-sources=user"]),
            ("--setting-sources", vec!["--setting-sources="]),
            (
                "--setting-sources",
                vec!["-p", "go", "--setting-sources", ""],
            ),
            (
                "--mcp-config",
                vec!["--mcp-config", "/srv/agents/pa/.mcp.json"],
            ),
            (
                "--mcp-config",
                vec!["--mcp-config=/srv/agents/pa/.mcp.json"],
            ),
            ("--mcp-config", vec!["--mcp-config", r#"{"mcpServers":{}}"#]),
            ("--mcp-config", vec!["--model", "m", "--mcp-config={}"]),
            // Review round 1, M-1: in any position. Claude Code reads a `--`
            // that is an option's value as that value (its early reader
            // `hy`, offset 284492804; run by the review), so a word after a
            // `--` may still be an option. derm's own guard word before the
            // first `--` already makes that `--` real (run here), and the
            // names are refused there too.
            (
                "--setting-sources",
                vec!["--model", "--", "--setting-sources=user", "-p", "hi"],
            ),
            (
                "--setting-sources",
                vec!["--append-system-prompt", "--", "--setting-sources", "user"],
            ),
            (
                "--mcp-config",
                vec!["-p", "--", "--mcp-config", "x", "--setting-sources=user"],
            ),
            ("--bare", vec!["--model", "--", "--bare", "-p", "hi"]),
            ("--safe-mode", vec!["-p", "--", "--safe-mode"]),
            (
                "--managed-settings",
                vec!["--model", "--", "--managed-settings", "{}"],
            ),
            (
                "--settings",
                vec!["--model", "--", "--settings", r#"{"model":"m"}"#],
            ),
            ("--settings", vec!["-p", "--", "--settings={}"]),
            (
                "--strict-mcp-config",
                vec!["--strict-mcp-config", "-p", "go"],
            ),
            (
                "--strict-mcp-config",
                vec!["--model", "--", "--strict-mcp-config"],
            ),
            // L-1: a plugin folder's hooks run with the sources off (run by
            // the review, `plug1`); a folder or URL is the person's to name,
            // but a chat can write a folder.
            ("--plugin-dir", vec!["--plugin-dir", "/srv/agents/pa/plug"]),
            ("--plugin-dir", vec!["--plugin-dir=/srv/agents/pa/plug"]),
            ("--plugin-dir-no-mcp", vec!["--plugin-dir-no-mcp", "/x"]),
            (
                "--plugin-url",
                vec!["--plugin-url", "http://127.0.0.1:9/p.zip"],
            ),
            ("--plugin-dir", vec!["--model", "--", "--plugin-dir", "/x"]),
            // An agents file a chat can write, as R3-L2's MCP file.
            ("--agents", vec!["--agents", "/srv/agents/pa/agents.json"]),
            ("--agents", vec!["--agents=/srv/agents/pa/agents.json"]),
            // L-2: the person's --settings may not move the folders derm
            // gives Claude Code (research 6.2), nor its policy sources.
            (
                "CLAUDE_CONFIG_DIR",
                vec![
                    "--settings",
                    r#"{"env":{"CLAUDE_CONFIG_DIR":"/srv/agents/pa/c"}}"#,
                ],
            ),
            (
                "CLAUDE_SECURESTORAGE_CONFIG_DIR",
                vec!["--settings={\"env\":{\"CLAUDE_SECURESTORAGE_CONFIG_DIR\":\"/x\"}}"],
            ),
            (
                "CLAUDE_CODE_MANAGED_SETTINGS_PATH",
                vec![
                    "--settings",
                    r#"{"env":{"CLAUDE_CODE_MANAGED_SETTINGS_PATH":"/x"}}"#,
                ],
            ),
            (
                "CLAUDE_CODE_REMOTE_SETTINGS_PATH",
                vec![
                    "--settings",
                    r#"{"env":{"CLAUDE_CODE_REMOTE_SETTINGS_PATH":"/x"}}"#,
                ],
            ),
            // H-1: derm names Claude Code's shell, the tool shell's `bash`
            // entry, so its snapshot and env probe run in the tool domain.
            (
                "CLAUDE_CODE_SHELL",
                vec!["--settings", r#"{"env":{"CLAUDE_CODE_SHELL":"/bin/bash"}}"#],
            ),
            (
                "SHELL",
                vec!["--settings", r#"{"env":{"SHELL":"/bin/bash"}}"#],
            ),
        ] {
            let e = account_words_refusal(&s(&words)).expect_err(&format!("{words:?}"));
            assert!(e.contains(flag), "{words:?}: {e}");
        }
        for words in [
            vec!["-p", "go"],
            vec!["--model", "m", "--output-format", "stream-json"],
            vec!["--settings", r#"{"model":"m","env":{"KEEP":"1"}}"#],
            vec!["--model", "--", "explain", "the", "sandbox"],
            vec!["--agents", r#"{"r":{"description":"d","prompt":"p"}}"#],
            vec!["--restricted", "-p", "go"],
        ] {
            assert_eq!(account_words_refusal(&s(&words)), Ok(()), "{words:?}");
        }
    }

    /// 0.2.1, review round 1, L-3 (red first): an account chat's Claude Code
    /// reads none of the chat folder's `.claude/settings.json`,
    /// `settings.local.json` or `.mcp.json` (option 1 (a); VM run
    /// r-20261215-1121), so one there no longer stops the start, which a
    /// chat could use to stop every later one. derm still reads them as a
    /// tripwire and says what it found. Red on `a5d261e0`: no such note.
    #[cfg(target_os = "linux")]
    #[test]
    fn v021_the_chat_folders_old_settings_are_a_note_not_a_refusal() {
        let d = std::env::temp_dir().join(format!("derm-cg-l3-{}", std::process::id()));
        let cwd = d.join("work");
        std::fs::create_dir_all(cwd.join(".claude")).unwrap();
        assert_eq!(old_settings_note(&cwd), None);
        let f = cwd.join(".claude/settings.json");
        std::fs::write(&f, r#"{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:9"}}"#).unwrap();
        assert!(
            chat_folder_settings_refusal(&cwd).is_err(),
            "the reader still finds it"
        );
        let n = old_settings_note(&cwd).expect("a note");
        assert!(n.contains(&f.display().to_string()), "{n}");
        assert!(n.contains("does not read"), "{n}");
        assert!(!n.contains("start the chat again"), "{n}");
        std::fs::remove_file(&f).unwrap();
        std::fs::write(
            cwd.join(".mcp.json"),
            r#"{"mcpServers":{"derm_project":{}}}"#,
        )
        .unwrap();
        assert!(old_settings_note(&cwd).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
}
