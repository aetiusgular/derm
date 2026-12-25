//! What the chat's policy says of a call, read by the daemon from the files that the
//! chat's own gate reads (`gate/policy.rs` and `gate/given.rs` in derm-cli): the policy
//! `derm run` gave the chat, else the one that `gate.json` names, else `policy.json`.

use std::path::{Path, PathBuf};

use derm_core::policy::{self, evaluate, Call, Decision, LoadProblem};
use serde_json::Value;

/// The policy's answer for a call of `name` (`<server>__<tool>`), or why it cannot be
/// told, which is no answer to run on.
pub(super) fn judge(
    home: Option<&Path>,
    chat: &str,
    harness: &str,
    name: &str,
    description: Option<&str>,
    arguments: &Value,
) -> Result<Decision, String> {
    let home = home.ok_or("derm knows no home, and so no policy")?;
    let file = policy_file(&home.join(".derm"), chat)?;
    let (policy, problem) = policy::load(&file);
    // With no policy file every call asks, and the gate's record says how that ended.
    if let Some(why) = problem.filter(|p| !matches!(p, LoadProblem::Missing)) {
        return Err(format!("your policy could not be read: {why}"));
    }
    let tool = format!("mcp__{name}");
    // A rule for derm's entry as a whole counts here too.
    let entry = format!("mcp__{}__{name}", policy::ENTRY);
    let policy = policy.behind_the_entry(&entry, &tool, harness);
    let mut input_text = arguments.to_string();
    texts(arguments, &mut input_text);
    let call = Call {
        tool,
        harness: harness.to_string(),
        chat: Some(chat.to_string()),
        description: description.map(str::to_string),
        input_text,
    };
    Ok(evaluate(&policy, &call))
}

fn policy_file(derm: &Path, chat: &str) -> Result<PathBuf, String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if !chat.starts_with(|c: char| c.is_ascii_alphanumeric()) || !chat.chars().all(plain) {
        return Err("the chat's id names no file".into());
    }
    let its = json(&derm.join("run/chats").join(format!("{chat}.json")))?;
    let given = its.as_ref().and_then(|v| v.pointer("/vars/DERM_POLICY"));
    if let Some(path) = given
        .and_then(Value::as_str)
        .filter(|p| !p.trim().is_empty())
    {
        let path = PathBuf::from(path);
        return match path.is_absolute() {
            true => Ok(path),
            false => Err("the chat's policy is not an absolute path".into()),
        };
    }
    let Some(gate) = json(&derm.join("gate.json"))? else {
        return Ok(derm.join("policy.json"));
    };
    let named = gate.get("policy").and_then(Value::as_str).unwrap_or("");
    if named.contains(['/', '\\', ':']) || matches!(named, "" | "." | "..") {
        return Err("~/.derm/gate.json names no policy in ~/.derm".into());
    }
    Ok(derm.join(named))
}

fn json(file: &Path) -> Result<Option<Value>, String> {
    match std::fs::read_to_string(file) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

/// Every key and text of `v` on a line of its own, as the gate reads an input.
fn texts(v: &Value, out: &mut String) {
    let mut line = |s: &str| {
        out.push('\n');
        out.push_str(s);
    };
    match v {
        Value::String(s) => line(s),
        Value::Array(a) => a.iter().for_each(|x| texts(x, out)),
        Value::Object(o) => {
            for (k, x) in o {
                out.push('\n');
                out.push_str(k);
                texts(x, out);
            }
        }
        _ => {}
    }
}
