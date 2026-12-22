//! The gate in the open mode (`~/.derm/mode.json`; `derm_core::open`): one
//! decide path of its own beside [`super::core::decide_call`]'s, over the
//! same steps. Here is what needs the disk or the call's own shape: which
//! paths a file or MCP tool writes, where a link leads, and the order of the
//! gate's steps after the policy's. What would have asked and does not is
//! named in the answer's reason, which every record holds.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use derm_core::open::{readings, secrets, shell, OpenCtx};
use derm_core::policy::{self, fold_text, Action, Step};
use serde_json::Value;

use super::core::{self, GateAnswer, GateCall, LoadedPolicy};
use super::daemon::Env;

/// The most words of one command, or values of one input, looked up on disk.
const MAX_LOOKUPS: usize = 512;
/// A longer value is no path.
const MAX_PATH: usize = 4096;
/// Findings named in one reason.
const MAX_NAMED: usize = 8;

/// What each step found that is recorded and not asked.
#[derive(Default)]
pub struct Recorded(RefCell<Vec<String>>);

impl Recorded {
    pub fn add(&self, why: &str) {
        let mut r = self.0.borrow_mut();
        if !r.iter().any(|x| x == why) {
            r.push(why.to_string());
        }
    }

    /// `reason` with what was recorded after it.
    fn after(&self, reason: String) -> String {
        let r = self.0.borrow();
        if r.is_empty() {
            return reason;
        }
        let more = match r.len().saturating_sub(MAX_NAMED) {
            0 => String::new(),
            n => format!("; and {n} more"),
        };
        let named = r.iter().take(MAX_NAMED).cloned().collect::<Vec<_>>();
        format!("{reason}; recorded, not asked: {}{more}", named.join("; "))
    }
}

/// [`super::core::decide_call`] in the open mode.
pub fn decide_call(loaded: &LoadedPolicy, call: &GateCall, env: &Env) -> GateAnswer {
    let recorded = Recorded::default();
    let answer = core::decide_call_inner(loaded, call, env, Some(&recorded));
    let answer = core::really(answer, call, env, true);
    let answer = super::daemon_stop::adjust(answer, call);
    let mut answer = super::taint::open::adjust(answer, call, env, &recorded).named_first();
    if answer.action != Action::Deny {
        answer.reason = recorded.after(answer.reason);
    }
    core::deny_ask_in_full_access(answer, call, env)
}

/// What the policy's steps are told of the call.
pub fn context(call: &GateCall, normalized: &str, env: &Env) -> OpenCtx {
    let text = |p: &Path| p.to_string_lossy().into_owned();
    OpenCtx {
        cwd: folder(call).map(text),
        home: env.home().as_deref().map(text),
        folders: call.folders.iter().map(|f| text(f)).collect(),
        written: Some(written(normalized, &call.harness, &call.tool_input)),
    }
}

/// The folder the call runs in, where its harness says.
pub fn folder(call: &GateCall) -> Option<&Path> {
    call.cwd
        .as_deref()
        .or(call.folders.first().map(PathBuf::as_path))
        .filter(|p| p.is_absolute())
}

/// Every string of an input, with the key it stands under.
fn each<'v>(v: &'v Value, key: &'v str, depth: usize, f: &mut dyn FnMut(&'v str, &'v str)) {
    if depth > 64 {
        return;
    }
    match v {
        Value::String(s) => f(key, s),
        Value::Array(a) => a.iter().for_each(|x| each(x, key, depth + 1, f)),
        Value::Object(o) => o.iter().for_each(|(k, x)| {
            // A file can be a key: `{"a.ts": "text"}`.
            f("", k);
            each(x, k, depth + 1, f)
        }),
        _ => {}
    }
}

/// A field that holds a path.
fn path_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["path", "file", "folder", "directory", "uri"]
        .iter()
        .any(|w| k.contains(w))
        || ["dir", "dest", "destination", "target", "targets", "cwd"].contains(&k.as_str())
}

/// A field that holds code or a command, whose whole text counts.
fn code_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["command", "cmd", "code", "script", "args", "argv"]
        .iter()
        .any(|w| k.contains(w))
}

/// Whether a value under `key` could be a path, or holds a command.
fn could_be_a_path(key: &str, value: &str) -> bool {
    path_key(key) || code_key(key) || !value.contains(char::is_whitespace)
}

/// The paths a tool that is no shell writes, as its input gives them; none
/// for one that only reads.
fn written(normalized: &str, harness: &str, input: &Value) -> Vec<String> {
    const READS: &[&str] = &[
        "websearch",
        "webfetch",
        "readfile",
        "notebookread",
        "toolsearch",
    ];
    let writer = super::taint::facts::WRITERS.contains(&normalized);
    if !writer && (READS.contains(&normalized) || !super::real::may_write(normalized, harness)) {
        return Vec::new();
    }
    let patch = matches!(normalized, "apply_patch" | "patch");
    let mut out = Vec::new();
    each(input, "", 0, &mut |k, v| {
        if patch || k.to_ascii_lowercase().contains("patch") {
            out.extend(super::patch_paths::named(v));
            // A unified diff's own names.
            out.extend(v.lines().filter_map(|l| {
                let f = l.strip_prefix("+++ ").or_else(|| l.strip_prefix("--- "))?;
                Some(f.to_string())
            }));
        }
        let text = writer && text_key(k);
        if !text && could_be_a_path(k, v) {
            out.push(v.to_string());
        }
    });
    out
}

/// A writer's field that holds the file's text.
fn text_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["content", "text", "string", "source", "body"]
        .iter()
        .any(|w| k.contains(w))
}

/// Whether `value`, read from `base` or a home, passes a link into a secret
/// path: the entry it really is.
fn leads_to_a_secret(value: &str, base: Option<&Path>, homes: &[PathBuf]) -> Option<&'static str> {
    if value.is_empty() || value.len() > MAX_PATH || value.contains('\0') {
        return None;
    }
    let value = value.strip_prefix("file://").unwrap_or(value);
    let tilde = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("$HOME/"))
        .or_else(|| value.strip_prefix("${HOME}/"));
    let mut at: Vec<PathBuf> = match tilde {
        Some(rest) => homes.iter().map(|h| h.join(rest)).collect(),
        None if value.starts_with('/') => vec![PathBuf::from(value)],
        None => base.map(|b| b.join(value)).into_iter().collect(),
    };
    at.dedup();
    let inside = base.and_then(|b| std::fs::canonicalize(b).ok());
    at.iter().find_map(|p| {
        let real = std::fs::canonicalize(p).ok()?;
        if real == *p {
            return None;
        }
        // Inside the chat's folder only the part below it counts.
        let below = inside
            .as_deref()
            .filter(|b| *b != Path::new("/"))
            .and_then(|b| real.strip_prefix(b).ok())
            .unwrap_or(&real);
        secrets::named(&readings(&fold_text(&below.to_string_lossy())))
    })
}

/// The secret path something the call names leads to through a link.
pub fn linked_secret(
    call: &GateCall,
    shell_tool: bool,
    text: &str,
    env: &Env,
) -> Option<&'static str> {
    let homes = env.homes();
    let base = folder(call);
    if !shell_tool {
        let mut values: Vec<&str> = Vec::new();
        each(&call.tool_input, "", 0, &mut |k, v| {
            if !text_key(k) && (path_key(k) || !v.contains(char::is_whitespace)) {
                values.push(v);
            }
        });
        return values
            .into_iter()
            .take(MAX_LOOKUPS)
            .find_map(|v| leads_to_a_secret(v, base, &homes));
    }
    linked_words(text, base, &homes)
        .into_iter()
        .map(|(_, e)| e)
        .next()
}

/// The words of shell text that lead to a secret through a link, folded, with
/// the entry. The text is read before the fold: a path has its own case.
fn linked_words(text: &str, base: Option<&Path>, homes: &[PathBuf]) -> Vec<(String, &'static str)> {
    let cmds = shell::read(text).cmds;
    let mut at = base.map(Path::to_path_buf);
    let mut out = Vec::new();
    let mut looked = 0;
    for c in &cmds {
        for w in c.words.iter().chain(&c.ins) {
            // An option's own value: `--file=notes`, `if=notes`.
            let value = w.split_once('=').map(|(_, v)| v);
            for v in std::iter::once(w.as_str()).chain(value) {
                looked += 1;
                if looked > MAX_LOOKUPS {
                    return out;
                }
                if let Some(e) = leads_to_a_secret(v, at.as_deref(), homes) {
                    out.push((fold_text(w), e));
                }
            }
        }
        if matches!(c.words.first().map(String::as_str), Some("cd" | "pushd")) {
            if let (Some(to), Some(from)) = (c.words.get(1), &at) {
                let next = from.join(to);
                at = (next.as_os_str().len() <= MAX_PATH).then_some(next);
            }
        }
    }
    out
}

/// Whether the call reads secret material: row 2's mark.
pub fn reads_a_secret(call: &GateCall, normalized: &str, env: &Env) -> bool {
    let homes = env.homes();
    let base = folder(call);
    let is_named = |w: &str| secrets::named(&readings(&fold_text(w))).is_some();
    if core::is_shell_tool(normalized) {
        let text = shell_text(normalized, &call.tool_input);
        let raw = policy::decode_escapes(&text);
        let folded = fold_text(&raw);
        let mut read = shell::read(&folded);
        read.sure &= raw.is_ascii();
        let linked = linked_words(&raw, base, &homes);
        if secrets::prints_a_token(&folded, &read.nested).is_some() {
            return true;
        }
        if linked.is_empty() && secrets::named(&readings(&folded)).is_none() {
            return false;
        }
        return secrets::read_by(&read, &|w| {
            is_named(w) || linked.iter().any(|(l, _)| l == w)
        });
    }
    if super::taint::facts::WRITERS.contains(&normalized) {
        return false;
    }
    let mut found = false;
    let mut looked = 0;
    each(&call.tool_input, "", 0, &mut |k, v| {
        if found || !could_be_a_path(k, v) {
            return;
        }
        looked += 1;
        found =
            is_named(v) || (looked <= MAX_LOOKUPS && leads_to_a_secret(v, base, &homes).is_some());
    });
    found
}

/// A shell call's text ([`core::input_text_for`]); its command alone when the
/// rest is nested too deep to read, which the open mode records.
pub fn shell_text(normalized: &str, input: &Value) -> String {
    core::input_text_for(normalized, input).unwrap_or_else(|_| {
        let command = input.get("command").cloned().unwrap_or(Value::Null);
        core::input_text_for(normalized, &serde_json::json!({ "command": command }))
            .unwrap_or_default()
    })
}

/// The permission and words of a link into a secret path.
pub fn linked_reason(entry: &str) -> (Option<policy::Permission>, String) {
    (
        policy::permission_of(Step::SecretPath),
        format!("a path the call names leads to a secret path ({entry})"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_writers_text_is_no_path_and_a_reader_writes_none() {
        let w = |tool: &str, v: Value| written(tool, "pi", &v);
        let own = w("write", json!({"path": "a b.md", "content": ".bashrc"}));
        assert!(own.contains(&"a b.md".to_string()) && !own.contains(&".bashrc".to_string()));
        assert!(w("read", json!({"path": ".bashrc"})).is_empty());
        assert!(w("fs/read_file", json!({"path": ".bashrc"})).is_empty());
        assert!(w("fs/write_file", json!({"path": ".bashrc"})).contains(&".bashrc".to_string()));
        assert!(
            !w("github/create_issue", json!({"body": "see .bashrc now"}))
                .contains(&"see .bashrc now".to_string())
        );
        assert!(w("x/run", json!({"command": "echo a > .bashrc"}))
            .contains(&"echo a > .bashrc".to_string()));
        assert!(w(
            "apply_patch",
            json!("*** Begin Patch\n*** Add File: .bashrc\n+x\n*** End Patch")
        )
        .contains(&".bashrc".to_string()));
    }
}
