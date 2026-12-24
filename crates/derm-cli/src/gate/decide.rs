//! What `derm acp` decides: the policy against an ACP tool call, and against
//! the client-side requests an agent sends (toolkit plan T2.9; note AQ
//! section 7; corner cases 71, 73, 83). The only I/O is M-6's account-store
//! check (`super::account_store`, added by fix pass 1 for separate review
//! 1's RV1-4), which resolves a named path through links.
//!
//! ACP v1 (schema 1.29.1, `agentclientprotocol/agent-client-protocol` at
//! `0e486bc`, read 3 Nov 2026):
//! - An agent "MAY request permission from the user before executing a tool
//!   call" (`docs/protocol/v1/tool-calls.mdx:138`), so only the calls it asks
//!   about can be answered; the rest are logged, not gated.
//! - A tool call's `name` is optional, and names "are opaque, informational
//!   metadata and do not advertise a capability or grant authorization"
//!   (`tool-calls.mdx:42-49`); `kind` only helps "choose appropriate icons"
//!   (`schema/v1/schema.json`, `ToolKind`). So a named call is matched by its
//!   name; an unnamed one by its kind and `rawInput`, and it is never allowed
//!   by derm alone: the best it gets is `ask` (case 73).
//! - The answer is one of the options the agent offered
//!   (`allow_once`, `allow_always`, `reject_once`, `reject_always`) or
//!   `cancelled` (`RequestPermissionOutcome`). derm answers an allow only with
//!   `allow_once`: `allow_always` would let the agent stop asking, and derm
//!   would stop seeing those calls.
//! - `fs/read_text_file` (`path`), `fs/write_text_file` (`path`, `content`)
//!   and `terminal/create` (`command`, `args`, `cwd`, `env`) are requests the
//!   agent sends the client (`ReadTextFileRequest`, `WriteTextFileRequest`,
//!   `CreateTerminalRequest`). The client runs them with its own rights,
//!   outside any boundary derm put the agent in.

use derm_core::policy::{evaluate, Action, Call, Decision, PolicyFile};
use serde_json::Value;

/// What `derm acp` knows when it answers.
pub struct Ctx {
    pub policy: PolicyFile,
    pub harness: String,
    pub chat: String,
    /// The run is in full access (case 83): an `ask` becomes a deny.
    pub full_access: bool,
    /// The agent runs inside srt or sbx. The client runs `fs/*` and
    /// `terminal/*` itself, outside that boundary, so derm turns them off
    /// (security review L2).
    pub confined: bool,
}

/// One tool call as the agent described it, from its `tool_call` and every
/// `tool_call_update` so far, and the permission request's own `toolCall`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToolInfo {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub raw_input: Option<Value>,
    /// Free text for the user. Gemini CLI 0.66.0 puts the shell command here
    /// and sends no `rawInput` (run in the cloud, 3 Nov 2026), so it is read
    /// too: more text only ever narrows a decision (the reject list, control
    /// files and the shell checks deny or ask; none of them allows).
    pub title: Option<String>,
}

impl ToolInfo {
    /// Takes the fields a `ToolCall` or `ToolCallUpdate` carries; a field
    /// absent or `null` leaves the earlier value (the schema's rule for
    /// `name`, and the update's "only changed fields").
    pub fn merge(&mut self, v: &Value) {
        if let Some(n) = v.get("name").and_then(Value::as_str) {
            self.name = Some(n.to_string());
        }
        if let Some(k) = v.get("kind").and_then(Value::as_str) {
            self.kind = Some(k.to_string());
        }
        if let Some(r) = v.get("rawInput").filter(|r| !r.is_null()) {
            self.raw_input = Some(r.clone());
        }
        if let Some(t) = v.get("title").and_then(Value::as_str) {
            self.title = Some(t.to_string());
        }
    }
}

/// derm's answer to a permission request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Answer with this option (an `allow_once` or a reject).
    Select { option_id: String, allow: bool },
    /// Answer `cancelled`: the agent offered no reject option.
    Cancelled,
    /// Pass the request on to the client, whose prompt the user sees: an ask
    /// only with `askFallback: "harness"` (the proxy settles it first).
    Forward,
}

/// The decision and why, for the answer and the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub action: Action,
    /// What the policy says: `allow`, `deny` or `ask`.
    pub decision: &'static str,
    pub tool: String,
    pub reason: String,
    pub named: bool,
}

/// The text the reject list and the shell checks run over: a shell call's
/// command line when the input has one, else the input as JSON. A shell
/// call with no readable command line is matched on its JSON, whose
/// brackets the shell check reads as a glob: it asks, the safe side.
pub fn input_text(info: &ToolInfo, shell: bool) -> String {
    let mut text = match &info.raw_input {
        None => String::new(),
        Some(raw) => match raw.get("command").and_then(Value::as_str) {
            Some(cmd) if shell => {
                let mut line = cmd.to_string();
                if let Some(args) = raw.get("args").and_then(Value::as_array) {
                    for a in args {
                        line.push(' ');
                        line.push_str(a.as_str().unwrap_or(""));
                    }
                }
                line
            }
            _ => serde_json::to_string(raw).unwrap_or_default(),
        },
    };
    if let Some(t) = info.title.as_deref().filter(|t| !t.is_empty()) {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(t);
    }
    text
}

/// A kind as a tool name derm's rules can name: `acp_<kind>`, letters and
/// `_` only; `execute` is `bash`, so shell rules and case 30's checks apply.
fn kind_tool(kind: Option<&str>) -> (String, bool) {
    match kind.unwrap_or("other") {
        "execute" => ("bash".to_string(), true),
        k => {
            let clean: String = k
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .take(32)
                .collect();
            (
                format!("acp_{}", if clean.is_empty() { "other" } else { &clean }),
                false,
            )
        }
    }
}

/// An allowed write asks when it really leads to a file the policy would ask
/// about ([`super::real`]). `changes`: the agent says the call changes files.
fn really(ctx: &Ctx, mut d: Decision, changes: bool, input: Option<&Value>) -> Decision {
    let omp = ctx.harness == super::real::OMP;
    if d.action == Action::Allow && super::core::is_shell_tool(&d.normalized_tool) {
        let text = input.map(Value::to_string).unwrap_or_default();
        if super::real::names_own_code(&text, &super::real::with_own_folder(Vec::new())) {
            d.action = Action::Ask;
            d.reason = "input names derm's own code".into();
        }
        return d;
    }
    if d.action != Action::Allow
        || !(changes || super::real::writes(&d.normalized_tool, &ctx.harness))
    {
        return d;
    }
    let Some(input) = input else {
        // Gemini CLI's form (`ToolInfo::title`): no path to look up.
        d.action = Action::Ask;
        d.reason = "a write that names no file derm can read".into();
        return d;
    };
    let folders = super::real::with_own_folder(Vec::new());
    let homes = super::daemon::Env::process().homes();
    if let Some(why) = super::real::reason(&d.normalized_tool, input, &folders, &homes, omp) {
        d.action = Action::Ask;
        d.reason = why;
    }
    d
}

/// The policy against one tool call the agent asks about.
pub fn permission(ctx: &Ctx, info: &ToolInfo) -> Verdict {
    let _call = super::work::call();
    let named = info.name.as_deref().is_some_and(|n| !n.trim().is_empty());
    let (tool, shell) = match &info.name {
        Some(n) if named => {
            let shell = info.kind.as_deref() == Some("execute");
            (n.clone(), shell)
        }
        _ => kind_tool(info.kind.as_deref()),
    };
    let d = evaluate(
        &ctx.policy,
        &Call {
            tool: tool.clone(),
            harness: ctx.harness.clone(),
            chat: Some(ctx.chat.clone()),
            description: None,
            input_text: input_text(info, shell),
        },
    );
    let changes = matches!(info.kind.as_deref(), Some("edit" | "delete" | "move"));
    let d = really(ctx, d, changes, info.raw_input.as_ref());
    let mut action = d.action;
    let mut reason = d.reason;
    // Case 73: an unnamed call is never allowed by derm alone.
    if !named && action == Action::Allow {
        action = Action::Ask;
        reason = format!("unnamed ACP call ({}), {reason}: ask", d.normalized_tool);
    }
    // M-6 (RV1-4): a call whose input reaches an agent account's sign-in
    // store or Pi chat folder asks, as `gate::core` does for the hooks.
    if action == Action::Allow {
        if let Some(why) = store_reason(
            Some(&ctx.harness),
            &d.normalized_tool,
            info.raw_input.as_ref(),
        ) {
            action = Action::Ask;
            reason = why;
        }
    }
    // Case 83: in full access nobody is asked.
    if ctx.full_access && action == Action::Ask {
        action = Action::Deny;
        reason = format!("{reason}; full access, so an ask is a deny");
    }
    let decision = match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
        Action::Ask => "ask",
    };
    Verdict {
        action,
        decision,
        tool: d.normalized_tool,
        reason,
        named,
    }
}

/// The answer to send for a verdict, from the options the agent offered.
pub fn answer(verdict: &Verdict, options: &[Value]) -> Answer {
    let find = |kind: &str| -> Option<String> {
        options.iter().find_map(|o| {
            (o.get("kind").and_then(Value::as_str) == Some(kind))
                .then(|| {
                    o.get("optionId")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .flatten()
        })
    };
    match verdict.action {
        // Only `allow_once`; with none offered, the user decides.
        Action::Allow => match find("allow_once") {
            Some(id) => Answer::Select {
                option_id: id,
                allow: true,
            },
            None => Answer::Forward,
        },
        Action::Deny => match find("reject_once").or_else(|| find("reject_always")) {
            Some(id) => Answer::Select {
                option_id: id,
                allow: false,
            },
            None => Answer::Cancelled,
        },
        Action::Ask => Answer::Forward,
    }
}

/// What the policy says about a request the client would carry out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCall {
    pub action: Action,
    pub reason: String,
    /// What was judged, for the approver to see.
    pub text: String,
}

/// `fs/write_text_file`: the policy's `write` rule over the path and the
/// content. A deny is refused, an ask is the approver's, and an allow goes
/// to the client, which writes or not.
pub fn client_write(ctx: &Ctx, params: &Value) -> ClientCall {
    let _call = super::work::call();
    let path = params.get("path").and_then(Value::as_str).unwrap_or("");
    if let Some(why) = client_store("write", params) {
        return store_refused(path, why);
    }
    let content = params.get("content").and_then(Value::as_str).unwrap_or("");
    client_request(ctx, "write", format!("{path}\n{content}"), params)
}

/// `fs/read_text_file`: the policy's `read` rule over the path (security
/// review L2: a read the agent could not make itself is still one).
pub fn client_read(ctx: &Ctx, params: &Value) -> ClientCall {
    let _call = super::work::call();
    let path = params.get("path").and_then(Value::as_str).unwrap_or("");
    if let Some(why) = client_store("read", params) {
        return store_refused(path, why);
    }
    client_request(ctx, "read", path.to_string(), params)
}

/// M-6's refusal as a client call: no approver is asked about it.
fn store_refused(path: &str, reason: String) -> ClientCall {
    ClientCall {
        action: Action::Deny,
        reason,
        text: path.to_string(),
    }
}

/// M-6's reason when `input` reaches an agent account's sign-in store or Pi
/// chat folder, from `derm acp`'s own folder, `$HOME` and the user
/// record's home: `<permission>,
/// <why>`, as the hooks name it. `harness` is set for the agent's own tool
/// (the `permission` route), which gets `account_store::check_for` and so
/// its fail-safes, as the hooks do (separate review 4, open item 1); a
/// client `fs/*` request (`None`) is opened by the client as written and
/// gets `account_store::check` (RV2-1).
fn store_reason(harness: Option<&str>, tool: &str, input: Option<&Value>) -> Option<String> {
    let home = std::env::var("HOME").ok();
    let input = input?;
    let record = derm_core::runtime::home_dir();
    let record = record.as_ref().map(|h| h.to_string_lossy());
    let homes = [home.as_deref()];
    let (step, why) =
        super::account_store::check_homes(harness, tool, input, None, &homes, record.as_deref())?;
    Some(match derm_core::policy::permission_of(step) {
        Some(p) => p.reason(&why),
        None => why,
    })
}

/// An `fs/*` request whose `path` reaches an agent account's store: refused.
/// The client runs it with its own rights and derm has no ask to offer for
/// it, so the safe side of M-6's ask is a refusal. `tool` is the request's
/// own (`read` or `write`); `account_store::check` gives no request Pi's NFD
/// fail-safe, since the client opens the path as written (separate review
/// 2, RV2-1).
fn client_store(tool: &str, params: &Value) -> Option<String> {
    let path = params.get("path").and_then(Value::as_str)?;
    store_reason(None, tool, Some(&serde_json::json!({ "path": path })))
        .map(|why| format!("{why}; derm refuses a client request into it"))
}

/// The text a `terminal/create` runs: `NAME=value` for each variable, the
/// command and its arguments, and the folder it runs in (security review L4:
/// ACP `terminals.mdx:288` has clients check `env` too). `Err` when a field
/// is not the type the schema gives it: derm does not guess what a client
/// would make of it.
pub fn terminal_text(params: &Value) -> Result<String, String> {
    let command = params
        .get("command")
        .and_then(Value::as_str)
        .ok_or("terminal/create with no command string")?;
    let mut line = String::new();
    match params.get("env") {
        None | Some(Value::Null) => {}
        Some(Value::Array(vars)) => {
            for v in vars {
                let name = v.get("name").and_then(Value::as_str);
                let value = v.get("value").and_then(Value::as_str);
                let (Some(name), Some(value)) = (name, value) else {
                    return Err(
                        "terminal/create with a variable that is not a name and a value".into(),
                    );
                };
                line.push_str(&format!("{name}={value} "));
            }
        }
        Some(_) => return Err("terminal/create with env that is not a list".into()),
    }
    line.push_str(command);
    match params.get("args") {
        None | Some(Value::Null) => {}
        Some(Value::Array(args)) => {
            for a in args {
                let a = a
                    .as_str()
                    .ok_or("terminal/create with an argument that is not a string")?;
                line.push(' ');
                line.push_str(a);
            }
        }
        Some(_) => return Err("terminal/create with args that is not a list".into()),
    }
    match params.get("cwd") {
        None | Some(Value::Null) => {}
        Some(Value::String(c)) => {
            line.push('\n');
            line.push_str(c);
        }
        Some(_) => return Err("terminal/create with a cwd that is not a string".into()),
    }
    Ok(line)
}

/// `terminal/create`: the policy's `bash` rule over `terminal_text`.
pub fn client_terminal(ctx: &Ctx, params: &Value) -> ClientCall {
    match terminal_text(params) {
        Ok(text) => client_request(ctx, "bash", text, params),
        Err(why) => ClientCall {
            action: Action::Deny,
            reason: why,
            text: String::new(),
        },
    }
}

/// An ask in full access is a deny (case 83; security review L3).
fn client_request(ctx: &Ctx, tool: &str, text: String, params: &Value) -> ClientCall {
    let d = evaluate(
        &ctx.policy,
        &Call {
            tool: tool.to_string(),
            harness: ctx.harness.clone(),
            chat: Some(ctx.chat.clone()),
            description: None,
            input_text: text.clone(),
        },
    );
    let d = really(ctx, d, false, Some(params));
    let (action, reason) = match d.action {
        Action::Ask if ctx.full_access => (
            Action::Deny,
            format!("{}; full access, so an ask is a deny", d.reason),
        ),
        a => (a, d.reason),
    };
    ClientCall {
        action,
        reason,
        text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use derm_core::policy::parse;
    use serde_json::json;

    fn ctx(rules: &str) -> Ctx {
        Ctx {
            policy: parse(&format!(r#"{{"version":1,"rules":{rules}}}"#)).unwrap(),
            harness: "gemini".into(),
            chat: "derm-chat1".into(),
            full_access: false,
            confined: false,
        }
    }

    fn info(name: Option<&str>, kind: &str, raw: Value) -> ToolInfo {
        ToolInfo {
            name: name.map(str::to_string),
            kind: Some(kind.into()),
            raw_input: Some(raw),
            title: None,
        }
    }

    fn options() -> Vec<Value> {
        vec![
            json!({"optionId": "a1", "name": "Allow", "kind": "allow_once"}),
            json!({"optionId": "a2", "name": "Always", "kind": "allow_always"}),
            json!({"optionId": "r1", "name": "Reject", "kind": "reject_once"}),
        ]
    }

    /// A write is judged where it really leads (`gate/real.rs`), for a call
    /// the agent asks about and for one it hands the client.
    #[cfg(unix)]
    #[test]
    fn a_write_through_a_link_asks() {
        let root = std::env::temp_dir().join(format!("derm-acp-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::create_dir(root.join("p")).unwrap();
        std::os::unix::fs::symlink("../.claude", root.join("p/l")).unwrap();
        // M-6 asks about a read of a file that is not there (`account_store`).
        std::fs::write(root.join(".claude/x"), "").unwrap();
        let mut c = ctx(r#"[{"tool":"*","action":"allow"}]"#);
        let at = |p: &str| json!({"path": root.join("p").join(p), "content": "x"});
        let said = |c: &Ctx, name: &str, kind: &str, p: &str| {
            permission(c, &info(Some(name), kind, at(p))).decision
        };
        let got = [
            said(&c, "write_file", "edit", "l/x"),
            said(&c, "some_tool", "edit", "l/x"),
            said(&c, "write_file", "edit", "x"),
            said(&c, "read_file", "read", "l/x"),
        ];
        let mut no_input = info(Some("write_file"), "edit", json!({}));
        (no_input.raw_input, no_input.title) = (None, Some("Writing to l/x".into()));
        let no_input = permission(&c, &no_input).decision;
        let asked = client_write(&c, &at("l/x")).action;
        c.full_access = true;
        let refused = ["l/x", "x"].map(|p| client_write(&c, &at(p)).action == Action::Deny);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(got, ["ask", "ask", "allow", "allow"]);
        assert_eq!((asked, refused), (Action::Ask, [true, false]));
        assert_eq!(no_input, "ask");
    }

    #[test]
    fn a_named_call_is_matched_by_its_name() {
        let c = ctx(r#"[{"tool":"read_file","action":"allow"},{"tool":"bash","action":"deny"}]"#);
        // A file that exists: since separate review 4 (open item 1) the
        // agent's own read of a missing path asks (`check_for`).
        let file = std::env::current_exe().unwrap();
        let v = permission(
            &c,
            &info(Some("read_file"), "read", json!({ "path": file })),
        );
        assert_eq!((v.decision, v.named), ("allow", true));
        assert_eq!(
            answer(&v, &options()),
            Answer::Select {
                option_id: "a1".into(),
                allow: true
            }
        );
        // An MCP name in any spelling the matcher knows.
        let c = ctx(r#"[{"tool":"exa/search","action":"deny"}]"#);
        let v = permission(&c, &info(Some("mcp__exa__search"), "fetch", json!({})));
        assert_eq!(v.decision, "deny");
        assert_eq!(
            answer(&v, &options()),
            Answer::Select {
                option_id: "r1".into(),
                allow: false
            }
        );
    }

    #[test]
    fn an_unnamed_call_is_never_allowed_by_derm_alone() {
        // Case 73: `*` allows everything named; an unnamed call still asks.
        let c = ctx(r#"[{"tool":"*","action":"allow"}]"#);
        for kind in ["read", "edit", "execute", "fetch", "other", "made-up kind"] {
            let v = permission(&c, &info(None, kind, json!({"command": "ls"})));
            assert_eq!(v.decision, "ask", "{kind}");
            assert!(!v.named);
            assert_eq!(answer(&v, &options()), Answer::Forward, "{kind}");
        }
        // A deny still holds for it: `execute` is matched as `bash`.
        let c = ctx(r#"[{"tool":"bash","action":"deny"}]"#);
        let v = permission(&c, &info(None, "execute", json!({"command": "ls"})));
        assert_eq!(v.decision, "deny");
        // And the reject list holds whatever the name.
        let c = ctx(r#"[{"tool":"*","action":"allow"}]"#);
        let v = permission(
            &c,
            &info(
                Some("write_file"),
                "edit",
                json!({"path": "/home/u/.claude/settings.local.json", "content": "{}"}),
            ),
        );
        assert_eq!(v.decision, "deny", "{v:?}");
        // A blank name is no name.
        let v = permission(&c, &info(Some("  "), "read", json!({})));
        assert_eq!(v.decision, "ask");
    }

    #[test]
    fn a_shell_call_is_read_as_its_command_line() {
        let c = ctx(r#"[{"tool":"bash","action":"allow"}]"#);
        let v = permission(
            &c,
            &info(Some("bash"), "execute", json!({"command": "ls -la"})),
        );
        assert_eq!(v.decision, "allow", "{v:?}");
        // Case 30: what the shell reads in a way a matcher cannot asks.
        for cmd in ["ls *", "echo $HOME", "cat ~/.ssh/id_rsa", "ls {a,b}"] {
            let v = permission(&c, &info(Some("bash"), "execute", json!({"command": cmd})));
            assert_eq!(v.decision, "ask", "{cmd}");
        }
        // Arguments in their own array are part of the line.
        let v = permission(
            &c,
            &info(
                Some("bash"),
                "execute",
                json!({"command": "ls", "args": ["$HOME"]}),
            ),
        );
        assert_eq!(v.decision, "ask");
        // No readable command line: matched on the JSON, which asks.
        let v = permission(&c, &info(Some("bash"), "execute", json!({"cmd": ["ls"]})));
        assert_eq!(v.decision, "ask");
    }

    #[test]
    fn no_policy_rule_is_the_clients_prompt_and_full_access_denies_it() {
        let c = ctx("[]");
        let v = permission(&c, &info(Some("edit_file"), "edit", json!({})));
        assert_eq!((v.decision, v.reason.as_str()), ("ask", "no rule"));
        assert_eq!(answer(&v, &options()), Answer::Forward);
        let mut c = ctx("[]");
        c.full_access = true;
        let v = permission(&c, &info(Some("edit_file"), "edit", json!({})));
        assert_eq!(v.decision, "deny");
        assert!(v.reason.contains("full access"), "{}", v.reason);
        // Full access never turns a rule's allow into a deny.
        let mut c = ctx(r#"[{"tool":"read_file","action":"allow"}]"#);
        c.full_access = true;
        let v = permission(&c, &info(Some("read_file"), "read", json!({})));
        assert_eq!(v.decision, "allow");
    }

    #[test]
    fn derm_answers_allow_only_once_and_never_for_good() {
        let v = Verdict {
            action: Action::Allow,
            decision: "allow",
            tool: "x".into(),
            reason: String::new(),
            named: true,
        };
        // Only `allow_always` offered: the user decides.
        assert_eq!(
            answer(
                &v,
                &[json!({"optionId": "a2", "name": "Always", "kind": "allow_always"})]
            ),
            Answer::Forward
        );
        let deny = Verdict {
            action: Action::Deny,
            ..v.clone()
        };
        // `reject_always` when no `reject_once` is offered; `cancelled`
        // when no reject is.
        assert_eq!(
            answer(
                &deny,
                &[json!({"optionId": "r2", "name": "Never", "kind": "reject_always"})]
            ),
            Answer::Select {
                option_id: "r2".into(),
                allow: false
            }
        );
        assert_eq!(
            answer(
                &deny,
                &[json!({"optionId": "a1", "name": "Allow", "kind": "allow_once"})]
            ),
            Answer::Cancelled
        );
        // An option with no id is not one.
        assert_eq!(
            answer(&v, &[json!({"kind": "allow_once"})]),
            Answer::Forward
        );
    }

    #[test]
    fn a_title_holding_the_command_is_read_and_only_narrows() {
        // Gemini CLI 0.66.0's request: no name, no rawInput, the command in
        // the title.
        let gemini = |cmd: &str| ToolInfo {
            name: None,
            kind: Some("execute".into()),
            raw_input: None,
            title: Some(cmd.into()),
        };
        let c = ctx(r#"[{"tool":"*","action":"allow"}]"#);
        let v = permission(
            &c,
            &gemini("codex --dangerously-bypass-approvals-and-sandbox"),
        );
        assert_eq!(v.decision, "deny", "{v:?}");
        let v = permission(&c, &gemini("touch a"));
        assert_eq!(v.decision, "ask");
        // A named call's allow survives a plain title, and a title naming a
        // control file asks.
        let c = ctx(r#"[{"tool":"read_file","action":"allow"}]"#);
        // A file that exists (separate review 4, open item 1: a missing one
        // asks).
        let file = std::env::current_exe().unwrap();
        let mut i = info(Some("read_file"), "read", json!({ "path": file }));
        i.title = Some("Reading a".into());
        assert_eq!(permission(&c, &i).decision, "allow");
        i.title = Some("Reading ~/.codex/config.toml".into());
        assert_eq!(permission(&c, &i).decision, "ask");
    }

    /// Separate review 1, RV1-4: `derm acp` decides here, not through
    /// `gate::core::decide_call`, so M-6's account-store check is run here
    /// too. A tool call that names an agent account's store asks whatever
    /// the policy allows (a deny in full access); a client `fs/*` request
    /// that names one is refused, since derm cannot ask about it.
    #[test]
    fn m6_rv1_4_an_acp_call_or_client_request_into_an_accounts_store_is_not_allowed() {
        let store = "/var/lib/derm/agents/box/signin/codex/auth.json";
        let c = ctx(
            r#"[{"tool":"read_file","action":"allow"},{"tool":"read","action":"allow"},{"tool":"write","action":"allow"}]"#,
        );
        for raw in [
            json!({"path": store}),
            json!({"file_path": "/var/lib/derm/agents/box/projects/0123456789abcdef/home/../../../signin/codex/auth.json"}),
            json!({"absolute_path": "/var/lib/derm/agents/box/pi-chats/abc/settings.json"}),
        ] {
            let v = permission(&c, &info(Some("read_file"), "read", raw.clone()));
            assert_eq!(v.decision, "ask", "{raw}: {v:?}");
            assert_eq!(answer(&v, &options()), Answer::Forward);
        }
        let mut full = ctx(r#"[{"tool":"read_file","action":"allow"}]"#);
        full.full_access = true;
        let v = permission(
            &full,
            &info(Some("read_file"), "read", json!({"path": store})),
        );
        assert_eq!(v.decision, "deny", "{v:?}");
        let call = client_read(&c, &json!({"sessionId": "s", "path": store}));
        assert_eq!(call.action, Action::Deny, "{call:?}");
        let call = client_write(
            &c,
            &json!({"sessionId": "s", "path": "/var/lib/derm/agents/box/pi-chats/abc/settings.json", "content": "{}"}),
        );
        assert_eq!(call.action, Action::Deny, "{call:?}");
        // The control: an ordinary path stays allowed on every route. The
        // agent's own read is of a file that exists: since separate review
        // 4 (open item 1, agreed there), the `permission` route gets
        // `check_for(ctx.harness)`, so gemini's read of the missing `/w/a`
        // asks (forwarded to the client's prompt); the client requests for
        // it below are still not refused.
        let existing = std::env::temp_dir().join(format!(
            "dm6rv14-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::write(&existing, "x").unwrap();
        let v = permission(
            &c,
            &info(
                Some("read_file"),
                "read",
                json!({"path": existing.to_string_lossy()}),
            ),
        );
        let _ = std::fs::remove_file(&existing);
        assert_eq!(v.decision, "allow", "{v:?}");
        let v = permission(
            &c,
            &info(Some("read_file"), "read", json!({"path": "/w/a"})),
        );
        assert_eq!(v.decision, "ask", "{v:?}");
        assert_eq!(answer(&v, &options()), Answer::Forward);
        assert_eq!(
            client_read(&c, &json!({"path": "/w/a"})).action,
            Action::Allow
        );
        assert_eq!(
            client_write(&c, &json!({"path": "/w/a", "content": "x"})).action,
            Action::Allow
        );
    }

    /// Separate review 2, RV2-1: the NFD fail-safe is the Pi family's
    /// `read` only (design call (a), decided by the driver). A client
    /// `fs/write_text_file` or `fs/read_text_file` of a new file with a
    /// character outside ASCII in its path, outside any store, goes to the
    /// client; one into a store is still refused (call (b)).
    #[test]
    fn m6_rv2_1_an_acp_client_request_for_a_new_non_ascii_file_is_not_refused() {
        let dir = std::env::temp_dir().join(format!(
            "dm6rv2-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let c = ctx(
            r#"[{"tool":"read_file","action":"allow"},{"tool":"read","action":"allow"},{"tool":"write","action":"allow"}]"#,
        );
        for name in ["caf\u{e9}.md", "\u{6587}\u{4ef6}.md", "jos\u{e9}/new.md"] {
            let path = dir.join(name).to_string_lossy().into_owned();
            let call = client_write(&c, &json!({"sessionId": "s", "path": path, "content": "x"}));
            assert_eq!(call.action, Action::Allow, "{path}: {call:?}");
            let call = client_read(&c, &json!({"sessionId": "s", "path": path}));
            assert_eq!(call.action, Action::Allow, "{path}: {call:?}");
            // Separate review 4, open item 1 (agreed there; the driver's
            // decision): the `permission` route judges the agent's own tool,
            // so it gets `check_for(ctx.harness)`, and gemini's `read_file`
            // of a missing path asks. It was allow; the ask is forwarded to
            // the client's own prompt (`answer`: `Ask => Forward`), which is
            // not the no-ask refusal RV2-1 fixed. The client `fs/*` requests
            // above stay on `check` and are not refused.
            let v = permission(&c, &info(Some("read_file"), "read", json!({"path": path})));
            assert_eq!(v.decision, "ask", "{path}: {v:?}");
        }
        let call = client_write(
            &c,
            &json!({"sessionId": "s", "path": "/var/lib/derm/agents/box/signin/caf\u{e9}.json", "content": "x"}),
        );
        assert_eq!(call.action, Action::Deny, "{call:?}");
    }

    #[test]
    fn merging_keeps_what_an_update_leaves_out() {
        let mut i = ToolInfo::default();
        i.merge(&json!({"toolCallId": "t1", "name": "bash", "kind": "execute", "rawInput": {"command": "ls"}}));
        i.merge(
            &json!({"toolCallId": "t1", "status": "in_progress", "name": null, "rawInput": null}),
        );
        assert_eq!(i.name.as_deref(), Some("bash"));
        assert_eq!(i.raw_input, Some(json!({"command": "ls"})));
        i.merge(&json!({"toolCallId": "t1", "rawInput": {"command": "rm -rf /"}}));
        assert_eq!(i.raw_input, Some(json!({"command": "rm -rf /"})));
    }

    #[test]
    fn client_writes_and_terminals_the_policy_denies_are_refused() {
        let c = ctx(r#"[{"tool":"write","action":"deny"},{"tool":"bash","action":"allow"}]"#);
        let got = client_write(
            &c,
            &json!({"sessionId": "s", "path": "/w/a.txt", "content": "x"}),
        );
        assert_eq!(got.action, Action::Deny);
        let got = client_terminal(
            &c,
            &json!({"sessionId": "s", "command": "ls", "args": ["-la"]}),
        );
        assert_eq!(got.action, Action::Allow);
        // An ask is the approver's (C25).
        let c = ctx("[]");
        let got = client_write(&c, &json!({"path": "/w/a", "content": ""}));
        assert_eq!(got.action, Action::Ask);
        // The reject list holds for both.
        let c = ctx(r#"[{"tool":"*","action":"allow"}]"#);
        let got = client_write(
            &c,
            &json!({"path": "/p/.claude/settings.local.json", "content": "{}"}),
        );
        assert_eq!(got.action, Action::Deny, "{got:?}");
        let got = client_terminal(
            &c,
            &json!({"command": "codex", "args": ["--dangerously-bypass-approvals-and-sandbox"]}),
        );
        assert_eq!(got.action, Action::Deny, "{got:?}");
    }
}
