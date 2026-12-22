//! The harness-neutral gate: one tool call in, one decision out. Ported by
//! the wave 5b base from the hook core's
//! `packages/derm-claude-plugin/src/core/gate.ts` at `e29ce27`. Each dialect
//! (`hook/claude_format/`, `hook/native/`, `gate/serve/`) maps an agent's
//! input to a [`GateCall`] and the answer back to that agent's reply. The
//! matcher is `derm_core::policy::evaluate`; the redactor
//! `derm_core::redact::hook`; the daemon client [`super::daemon`].

use derm_core::policy::{self, Action, Permission, PolicyFile, SHELL_TOOLS};
use derm_core::redact::hook::{has_token_shape, redact_text, redact_value};
use serde_json::{Map, Value};

use super::daemon::{AdapterEvent, ApproveOutcome, ApproveRequest, By, Env};

/// An ask never waits longer than this inside a hook, whatever the policy
/// says, so the agent's own hook timeout (120 s in derm's hook files) is
/// never reached (`HOOK_ASK_CAP_SECONDS`).
pub const HOOK_ASK_CAP_SECONDS: u32 = 90;

/// Tools that write files: a secret-like value in their input turns `allow`
/// into `ask` instead of being rewritten (`WRITE_TOOLS`).
pub const WRITE_TOOLS: [&str; 6] = [
    "write",
    "edit",
    "multiedit",
    "notebookedit",
    "apply_patch",
    "patch",
];

/// Install records one call posts at most (`MAX_INSTALL_RECORDS`).
pub const MAX_INSTALL_RECORDS: usize = 8;

/// `FULL_ACCESS_NOTE`.
pub const FULL_ACCESS_NOTE: &str =
    "the chat runs in full access (DERM_FULL_ACCESS=1), so derm denies what it would ask";

/// One tool call as a dialect read it (`GateCall`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GateCall {
    pub harness: String,
    /// The tool name as the agent gave it.
    pub tool: String,
    pub tool_input: Value,
    pub chat: Option<String>,
    pub tool_use_id: Option<String>,
    /// The chat runs in full access; `None`: `DERM_FULL_ACCESS=1` in the
    /// environment says so.
    pub full_access: Option<bool>,
    /// The folder the harness resolves the call's relative paths against,
    /// when its dialect gives one (Codex's hook input `cwd`; N-1 fix round
    /// 1, review R-1): a patch's paths are then resolved through links
    /// before step 7a (`patch_paths`).
    pub cwd: Option<std::path::PathBuf>,
    /// The chat's folders, as the agent names them: where a relative path is
    /// read from, with this process's own folder after them.
    pub folders: Vec<std::path::PathBuf>,
}

/// The gate's answer (`GateAnswer`).
#[derive(Clone, Debug, PartialEq)]
pub struct GateAnswer {
    pub action: Action,
    pub normalized_tool: String,
    pub reason: String,
    /// Set when secret-like values were redacted from a tool that sends its
    /// input out (MCP, web).
    pub updated_input: Option<Value>,
    pub redacted: usize,
    pub ask_timeout_seconds: u32,
    /// Which of derm's eight permissions the answer belongs to
    /// (`derm_core::policy::Permission`), or `None`. When set, `reason`
    /// starts with its name and a comma ([`GateAnswer::name_reason`]).
    pub permission: Option<Permission>,
    /// The person sends an ask no approver answered to the agent's own
    /// prompt (`askFallback: "harness"` in `~/.derm/asks.json`); never with
    /// a policy that did not load.
    pub own_prompt: bool,
}

impl GateAnswer {
    /// Sets the answer's reason to `why`, of `permission`'s when it has one
    /// (`secrets, why`). A dialect that narrows the core's answer with its
    /// own check sets its reason here, so the name comes first there too.
    pub fn name_reason(&mut self, permission: Option<Permission>, why: String) {
        self.permission = permission;
        self.reason = match permission {
            Some(p) => p.reason(&why),
            None => why,
        };
    }

    /// The answer with its permission's name first: an adjuster that put
    /// its own words before a named reason (taint's `taint: ...; <reason>`)
    /// has the name moved to the front, once, and nothing else changed.
    pub fn named_first(mut self) -> Self {
        if let Some(p) = self.permission {
            let prefix = p.prefix();
            if !self.reason.starts_with(&prefix) {
                if let Some(i) = self.reason.find(&prefix) {
                    self.reason.replace_range(i..i + prefix.len(), "");
                }
                self.reason = format!("{prefix}{}", self.reason);
            }
        }
        self
    }
}

/// `why` as a reason of `step`'s permission, from the one table
/// (`derm_core::policy::permission_of`): for a dialect that writes a reason
/// of its own outside a [`GateAnswer`].
pub fn reason_of(step: policy::Step<'_>, why: &str) -> String {
    match policy::permission_of(step) {
        Some(p) => p.reason(why),
        None => why.to_string(),
    }
}

/// A policy as a dialect holds it: the file and why it is empty, if it is.
#[derive(Clone, Debug, Default)]
pub struct LoadedPolicy {
    pub policy: PolicyFile,
    pub problem: Option<String>,
}

impl LoadedPolicy {
    /// `askFallback: "harness"`, which a loader sets only beside a policy that
    /// loaded, or with no policy file (`policy::may_opt_in`).
    pub fn asks_go_to_the_harness(&self) -> bool {
        self.policy.ask_fallback == policy::AskFallback::Harness
    }
}

pub fn is_shell_tool(normalized: &str) -> bool {
    SHELL_TOOLS.contains(&normalized)
}

fn values_of(v: &Value, out: &mut Vec<String>, depth: usize) -> Result<(), String> {
    if depth > 64 {
        return Err("tool input nested too deep to check".into());
    }
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Number(n) => out.push(js_number(n)),
        Value::Bool(b) => out.push(b.to_string()),
        Value::Array(a) => {
            for x in a {
                values_of(x, out, depth + 1)?;
            }
        }
        Value::Object(o) => {
            for x in o.values() {
                values_of(x, out, depth + 1)?;
            }
        }
        Value::Null => {}
    }
    Ok(())
}

/// `String(n)` for a JSON number.
fn js_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f.fract() == 0.0 && f.abs() < 1e21 {
        format!("{f:.0}")
    } else {
        f.to_string()
    }
}

/// The text the reject list and the shell check run over (`inputTextFor`).
/// For a shell tool: the command, then on their own lines the values of
/// every other field but `description` (S7), each with a `/` also read with
/// a trailing `/`. Otherwise the serialized input and, on their own lines,
/// every string key and value as it is.
pub fn input_text_for(normalized_tool: &str, tool_input: &Value) -> Result<String, String> {
    if is_shell_tool(normalized_tool) {
        if let Value::Object(fields) = tool_input {
            let head = match fields.get("command") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Array(a)) if a.iter().all(Value::is_string) => Some(
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                _ => None,
            };
            if let Some(head) = head {
                let mut rest = Vec::new();
                for (k, v) in fields {
                    if k != "command" && k != "description" {
                        values_of(v, &mut rest, 0)?;
                    }
                }
                let extra: Vec<String> = rest
                    .iter()
                    .filter(|v| v.contains('/') && !v.ends_with('/'))
                    .map(|v| format!("{v}/"))
                    .collect();
                rest.extend(extra);
                return Ok(if rest.is_empty() {
                    head
                } else {
                    format!("{head}\n{}", rest.join("\n"))
                });
            }
        }
    }
    if let Value::String(s) = tool_input {
        return Ok(s.clone());
    }
    let serialized = serde_json::to_string(tool_input).unwrap_or_default();
    let mut leaves = Vec::new();
    fn walk(v: &Value, depth: usize, leaves: &mut Vec<String>) {
        if depth > 64 {
            return;
        }
        match v {
            Value::String(s) => leaves.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| walk(x, depth + 1, leaves)),
            Value::Object(o) => {
                for (k, x) in o {
                    leaves.push(k.clone());
                    walk(x, depth + 1, leaves);
                }
            }
            _ => {}
        }
    }
    walk(tool_input, 0, &mut leaves);
    Ok(if leaves.is_empty() {
        serialized
    } else {
        format!("{serialized}\n{}", leaves.join("\n"))
    })
}

fn full_access(call: &GateCall, env: &Env) -> bool {
    call.full_access
        .unwrap_or_else(|| env.raw("DERM_FULL_ACCESS") == Some("1"))
}

/// What a full-access ask that its boundary answers is allowed with.
pub const BOUNDARY_NOTE: &str =
    "no one can answer in this chat and it runs inside its boundary, so derm allows what it would ask and records it";

/// What an account chat's unanswered ask tells the person.
const ANSWER_IN_DERM: &str = "; this chat runs as an agent account, so only you can answer, in derm: open `derm watch approve` in your own terminal or the Orca panel, then try again";

/// E1-14: `derm run` set `DERM_ASKS=boundary` for this chat. Only a hint
/// that the daemon is to be asked: `run.start` (the daemon scope's) decides
/// there, so a value an agent or a project's settings put in the
/// environment allows nothing. Only the agents whose ask path was read to
/// end in `resolve_ask` for every ask: Claude Code and Codex, and the four
/// derm's command-hook sbx kit covers (`hook/claude_format/compat.rs` and
/// `hook/native/mod.rs`, read 17 Nov 2026). `run/plan.rs` holds the same
/// list.
pub const BOUNDARY_ASKERS: &[&str] = &[
    "claude-code",
    "codex",
    "copilot-cli",
    "droid",
    "cursor",
    "kiro",
];

fn boundary_asks(call: &GateCall, env: &Env) -> bool {
    env.raw("DERM_ASKS") == Some("boundary") && BOUNDARY_ASKERS.contains(&call.harness.as_str())
}

/// `decideCall`: the policy's answer for one call, with full access applied.
pub fn decide_call(loaded: &LoadedPolicy, call: &GateCall, env: &Env) -> GateAnswer {
    if loaded.policy.open {
        return super::open::decide_call(loaded, call, env);
    }
    // Wave 6's seam (lane 6D, `gate/taint/`): taint may raise an answer,
    // never lower it; the base's stub returns it unchanged.
    // Fix pass 6 (note BE section 2.3): a call that stops derm's daemon
    // asks, before taint reads the answer.
    let answer = really(decide_call_inner(loaded, call, env, None), call, env, false);
    let answer = super::daemon_stop::adjust(answer, call);
    let answer = super::taint::adjust(answer, call, env);
    // P1: whatever an adjuster put first, the permission's name leads.
    deny_ask_in_full_access(answer.named_first(), call, env)
}

/// An allowed write asks when it really leads to a file the policy would ask
/// about ([`super::real`]).
pub(super) fn really(mut answer: GateAnswer, call: &GateCall, env: &Env, open: bool) -> GateAnswer {
    if answer.action == Action::Allow && is_shell_tool(&answer.normalized_tool) {
        let folders = super::real::with_own_folder(call.folders.clone());
        let text = input_text_for(&answer.normalized_tool, &call.tool_input).unwrap_or_default();
        if super::real::names_own_code(&text, &folders) {
            answer.action = Action::Ask;
            answer.reason = "input names derm's own code".into();
        }
        return answer;
    }
    if answer.action == Action::Allow && super::real::writes(&answer.normalized_tool, &call.harness)
    {
        let folders = super::real::with_own_folder(call.folders.clone());
        let homes = env.homes();
        if let Some(why) = super::real::reason_in(
            &answer.normalized_tool,
            &call.tool_input,
            &folders,
            &homes,
            call.harness == super::real::OMP,
            open,
        ) {
            // The redacted input stays: a yes runs that one.
            answer.action = Action::Ask;
            answer.reason = why;
        }
    }
    answer
}

/// Under full access an ask becomes a deny (case 83;
/// `denyAskInFullAccess`). An adapter that turns an answer into an ask
/// after [`decide_call`] applies it again (review W4-S3).
pub fn deny_ask_in_full_access(mut answer: GateAnswer, call: &GateCall, env: &Env) -> GateAnswer {
    // E1-14: where `derm run` said the chat's boundary answers its asks,
    // the ask stays an ask for `resolve_ask`, which puts it to the daemon.
    if full_access(call, env) && answer.action == Action::Ask && !boundary_asks(call, env) {
        answer.action = Action::Deny;
        answer.reason = format!("{}; {FULL_ACCESS_NOTE}", answer.reason);
        answer.updated_input = None;
    }
    answer
}

/// The policy's answer and the steps of the gate's own that need the disk.
/// `open`: the open mode's ([`super::open::decide_call`]), which records some
/// of what would ask.
pub(super) fn decide_call_inner(
    loaded: &LoadedPolicy,
    call: &GateCall,
    env: &Env,
    open: Option<&super::open::Recorded>,
) -> GateAnswer {
    let p = &loaded.policy;
    let normalized_tool = policy::normalize_tool_name_for(&call.tool, &p.servers, &call.harness);
    let ask_timeout_seconds = p.ask_timeout_seconds.min(HOOK_ASK_CAP_SECONDS);
    let own_prompt = loaded.asks_go_to_the_harness();
    // C30 (c): before the policy, so no rule opens it.
    if super::account_store::openclaw_write_off(&call.harness, &call.tool, &normalized_tool) {
        return GateAnswer {
            action: Action::Deny,
            normalized_tool,
            reason: super::account_store::OPENCLAW_OFF.into(),
            updated_input: None,
            redacted: 0,
            ask_timeout_seconds,
            own_prompt: false,
            permission: None,
        };
    }
    // N-1 fix round 1, review R-1: a patch's paths, resolved through links
    // against the harness's cwd, are read by step 7a and the secret-path
    // check beside the text (they only add matches); one that cannot be
    // resolved asks.
    let resolved = match super::patch_paths::of_call(
        &normalized_tool,
        &call.tool_input,
        call.cwd.as_deref(),
    ) {
        Ok(r) => r,
        Err(why) => {
            return GateAnswer {
                action: Action::Ask,
                normalized_tool,
                reason: reason_of(policy::Step::ControlPath(".codex/"), &why),
                updated_input: None,
                redacted: 0,
                ask_timeout_seconds,
                permission: policy::permission_of(policy::Step::ControlPath(".codex/")),
                own_prompt,
            };
        }
    };
    let input_text = match input_text_for(&normalized_tool, &call.tool_input).map(|t| {
        let mut t = t;
        for r in resolved.iter().flatten() {
            t.push('\n');
            t.push_str(&r.to_string_lossy());
        }
        t
    }) {
        Ok(t) => t,
        Err(why) if open.is_some() => {
            open.into_iter().for_each(|r| r.add(&why));
            super::open::shell_text(&normalized_tool, &call.tool_input)
        }
        Err(why) => {
            return GateAnswer {
                action: Action::Ask,
                normalized_tool,
                reason: why,
                updated_input: None,
                redacted: 0,
                ask_timeout_seconds,
                permission: None,
                own_prompt,
            }
        }
    };
    let shell_text = input_text.clone();
    let asked = policy::Call {
        tool: call.tool.clone(),
        harness: call.harness.clone(),
        chat: call.chat.clone(),
        description: None,
        input_text,
    };
    let d = match open {
        None => policy::evaluate(p, &asked),
        Some(recorded) => {
            let ctx = super::open::context(call, &normalized_tool, env);
            let o = derm_core::open::evaluate_open(p, &asked, &ctx);
            o.recorded.iter().for_each(|w| recorded.add(w));
            o.decision
        }
    };
    let mut answer = GateAnswer {
        action: d.action,
        normalized_tool: d.normalized_tool,
        reason: match &loaded.problem {
            // The TypeScript `evaluate` names the load problem when no rule
            // matched (`no rule (<problem>)`, `policy.ts:835`); derm_core's
            // does not see the problem.
            Some(problem) if d.reason.starts_with("no rule") => {
                format!("no rule ({problem}){}", &d.reason["no rule".len()..])
            }
            _ => d.reason,
        },
        updated_input: None,
        redacted: 0,
        ask_timeout_seconds,
        permission: d.permission,
        own_prompt,
    };
    if answer.action == Action::Deny {
        return answer;
    }
    // M-6 (F5R-9's `signin.read` half, P2R-4's rest): a tool that reaches an
    // agent account's sign-in store or Pi chat folder, its path resolved,
    // asks whatever the policy allows (`account_store`); the redaction below
    // still applies to the ask.
    if answer.action == Action::Allow {
        // `~` by the hook's own HOME, by the one the harness started with and
        // by the user record's.
        let record = env.home();
        let record = record.as_ref().map(|h| h.to_string_lossy());
        let homes = [env.get("HOME"), env.get(super::given::STARTED_HOME)];
        let mut reached = super::account_store::check_homes(
            Some(&call.harness),
            &answer.normalized_tool,
            &call.tool_input,
            call.cwd.as_deref(),
            &homes,
            record.as_deref(),
        );
        if let (Some(recorded), Some((_, why))) = (open, reached.clone()) {
            reached = super::account_store::check_homes_open(
                &call.harness,
                &answer.normalized_tool,
                &call.tool_input,
                call.cwd.as_deref(),
                &homes,
                record.as_deref(),
            );
            if reached.is_none() {
                recorded.add(&why);
            }
        }
        if let Some((step, why)) = reached {
            answer.action = Action::Ask;
            answer.name_reason(policy::permission_of(step), why);
        }
    }
    // The open mode judges a path after its links too (row 1).
    if answer.action == Action::Allow && open.is_some() {
        let tool = &answer.normalized_tool;
        if let Some(entry) = super::open::linked_secret(call, tool, &shell_text, env) {
            let (permission, why) = super::open::linked_reason(entry);
            answer.action = Action::Ask;
            answer.name_reason(permission, why);
        } else if let Some(entry) = is_shell_tool(tool)
            .then(|| super::open::linked_later(call, &shell_text, env))
            .flatten()
        {
            answer.action = Action::Ask;
            answer.name_reason(
                policy::permission_of(policy::Step::RunsLaterPath),
                format!("the command writes through a link to a file that runs later ({entry})"),
            );
        }
    }
    // Research note CP item 2: a folder a shell command deletes in or
    // extracts into, resolved on disk; one a link takes outside the chat's
    // folders and `/tmp` asks (`link_paths`).
    if answer.action == Action::Allow {
        if let Some(why) = super::link_paths::check(
            &answer.normalized_tool,
            &shell_text,
            call.cwd.as_deref(),
            &call.folders,
        ) {
            answer.action = Action::Ask;
            answer.name_reason(policy::permission_of(policy::Step::ProgramText), why);
        }
    }
    // N-1 fix round 1, review R-1 fix 2: a write that lands in the chat's
    // own Codex home (the hook's `CODEX_HOME`, when Codex passes it on) asks,
    // whatever the folder is named.
    if answer.action == Action::Allow {
        if let Some(home) = env
            .get("CODEX_HOME")
            .map(std::path::Path::new)
            .filter(|h| h.is_absolute() && h.parent().is_some())
        {
            if resolved.iter().flatten().any(|r| r.starts_with(home)) {
                answer.action = Action::Ask;
                answer.name_reason(
                    policy::permission_of(policy::Step::ControlPath(".codex/")),
                    format!(
                        "input names a control file (.codex/: Codex's own home, {})",
                        home.display()
                    ),
                );
                return answer;
            }
        }
    }
    let (value, count) = redact_value(&call.tool_input);
    if count == 0 {
        return answer;
    }
    answer.redacted = count;
    let writes_or_runs = is_shell_tool(&answer.normalized_tool)
        || WRITE_TOOLS.contains(&answer.normalized_tool.as_str());
    if writes_or_runs {
        if answer.action == Action::Allow {
            answer.action = Action::Ask;
            answer.name_reason(
                policy::permission_of(policy::Step::SecretLikeValue),
                "secret-like value in input".into(),
            );
        }
        return answer;
    }
    answer.updated_input = Some(value);
    answer.reason = format!(
        "{}; {count} secret-like value{} redacted",
        answer.reason,
        if count == 1 { "" } else { "s" }
    );
    answer
}

fn clean_part(s: &str, max: usize) -> String {
    let c: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(max)
        .collect();
    if c.is_empty() {
        "unknown".into()
    } else {
        c
    }
}

/// The `install.call` records for a shell call the gate read as an install
/// (`installEvents`; contracts/events.md section 5): one per install, at
/// most [`MAX_INSTALL_RECORDS`], whatever the policy said. A call whose text
/// holds a token shape keeps no package names (W5R-4, W5R2-1); a package
/// the redactor flags is left out and counted (W5C-S9).
pub fn install_events(
    call: &GateCall,
    answer: &GateAnswer,
    decision: Action,
    chat: &str,
) -> Vec<AdapterEvent> {
    if !is_shell_tool(&answer.normalized_tool) || super::open::unread(answer) {
        return Vec::new();
    }
    let Ok(raw) = input_text_for(&answer.normalized_tool, &call.tool_input) else {
        return Vec::new();
    };
    let folded = policy::fold_text(&policy::decode_escapes(&raw));
    let installs = derm_core::installs::parse::parse_installs(&folded);
    let unquoted: String = folded.chars().filter(|c| *c != '\'' && *c != '"').collect();
    let token_in_text = [raw.clone(), unquoted.clone(), unquoted.replace('-', "_")]
        .iter()
        .any(|t| has_token_shape(t));
    let take: Vec<_> = installs.into_iter().take(MAX_INSTALL_RECORDS).collect();
    let mut details = derm_core::installs::install_call_details(
        &take,
        decision,
        call.tool_use_id.as_deref(),
        None,
    );
    for d in &mut details {
        let all = d["packages"].as_array().cloned().unwrap_or_default();
        let clean: Vec<Value> = if token_in_text {
            Vec::new()
        } else {
            all.iter()
                .filter(|p| {
                    redact_text(p["name"].as_str().unwrap_or("")).count == 0
                        && p["version"]
                            .as_str()
                            .is_none_or(|v| redact_text(v).count == 0)
                })
                .cloned()
                .collect()
        };
        if clean.len() < all.len() {
            d["redacted"] = Value::from(all.len() - clean.len());
            d["packages"] = Value::Array(clean);
        }
    }
    let call_part = clean_part(call.tool_use_id.as_deref().unwrap_or("unknown"), 48);
    let action = match decision {
        Action::Allow => "allow",
        Action::Ask => "ask",
        Action::Deny => "deny",
    };
    details
        .into_iter()
        .enumerate()
        .map(|(i, detail)| {
            let names: Vec<String> = detail["packages"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|p| p["name"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let shown = names.iter().take(4).cloned().collect::<Vec<_>>().join(" ");
            let more = if names.len() > 4 { " ..." } else { "" };
            let summary = format!(
                "{} {} {shown}{more} {action}",
                detail["manager"].as_str().unwrap_or(""),
                detail["form"].as_str().unwrap_or("")
            );
            AdapterEvent {
                id: format!(
                    "{}-{call_part}-install-{i}-{}",
                    call.harness,
                    uuid::Uuid::new_v4().simple()
                ),
                chat_id: chat.to_string(),
                harness: call.harness.clone(),
                kind: "install.call".into(),
                summary,
                detail: match detail {
                    Value::Object(m) => m,
                    _ => Map::new(),
                },
            }
        })
        .collect()
}

/// What the approver sees: the tool and a redacted preview of the input, at
/// most 160 characters (`approvalSummary`).
pub fn approval_summary(answer: &GateAnswer, tool_input: &Value) -> String {
    let text = input_text_for(&answer.normalized_tool, tool_input).unwrap_or_default();
    let preview = redact_text(&text).text;
    let preview = preview.split_whitespace().collect::<Vec<_>>().join(" ");
    let all = format!("{}: {preview}", answer.normalized_tool);
    let units: Vec<u16> = all.encode_utf16().collect();
    if units.len() > 160 {
        let mut cut: String = char::decode_utf16(units[..159].iter().copied())
            .filter_map(Result::ok)
            .collect();
        cut.push('…');
        cut
    } else {
        all
    }
}

/// What a refused ask tells the person, on every harness: when the daemon
/// cannot be reached from the gate, when it never can be (srt on Linux), when
/// no approver is open, and when no answer came in time.
const START_WITH_DERM: &str = "; to answer it yourself, start the agent with `derm run` (or `derm acp`) and keep `derm watch --approve` open in your own terminal, or decide it with a rule in ~/.derm/policy.json";
const OPEN_AN_APPROVER: &str =
    "; to answer it yourself, open `derm watch --approve` in your own terminal, then try again";

const RULE_ONLY: &str = "; derm's approver cannot be reached from this sandbox, so decide it with a rule in ~/.derm/policy.json, outside this chat";
const ANSWER_SOONER: &str =
    "; to answer it yourself, try again with `derm watch --approve` in view";

/// How an ask ended (`AskResolution`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskResolution {
    Allow(String),
    Deny(String),
    /// Let the agent show its own prompt.
    Harness(String),
}

/// Resolves a policy `ask` through the daemon's `approve` (`resolveAsk`).
/// Anything but an approver's yes is a deny (contracts/policy.md section 5).
/// Only where the agent has a prompt of its own (`harness_can_ask`) and the
/// person opted in ([`GateAnswer::own_prompt`]) does an ask with no
/// approver or no daemon go to that prompt. In the open mode only where that
/// prompt reaches a person ([`super::reach::no_person`]), and a refusal
/// there ends in the command, to run by hand.
/// This holds in a chat that runs as an agent account
/// ([`super::daemon::account_chat`]) too, where the reason says where the
/// person answers on every harness.
pub fn resolve_ask(
    answer: &GateAnswer,
    call: &GateCall,
    harness_can_ask: bool,
    env: &Env,
    approve: &dyn Fn(&ApproveRequest) -> ApproveOutcome,
) -> AskResolution {
    // No approver, rule or prompt changes this one (`gate::given`).
    if env.get(super::given::REFUSED).is_some() {
        return AskResolution::Deny(answer.reason.clone());
    }
    let here = std::env::current_dir().unwrap_or_default();
    let in_open = super::policy::load_for_hook(env, &here).0.open;
    let hand = if in_open {
        super::reach::by_hand(&answer.normalized_tool, &call.tool_input)
    } else {
        String::new()
    };
    let id = match &call.tool_use_id {
        Some(t) => format!("ap-{}-{t}", call.harness),
        None => format!("ap-{}-{}", call.harness, uuid::Uuid::new_v4()),
    };
    if full_access(call, env) {
        let deny = AskResolution::Deny(format!("{}; {FULL_ACCESS_NOTE}{hand}", answer.reason));
        if !boundary_asks(call, env) {
            return deny;
        }
        // E1-14: one question, answered at once by the daemon from the
        // chat's own `run.start`. Anything but the boundary's yes is the
        // deny full access always gave, never the agent's own prompt.
        let request = ApproveRequest {
            id,
            chat: call.chat.clone().unwrap_or_default(),
            harness: call.harness.clone(),
            tool: answer.normalized_tool.clone(),
            summary: approval_summary(answer, &call.tool_input),
            timeout_seconds: 5,
            boundary_only: true,
        };
        return match approve(&request) {
            ApproveOutcome::Answer {
                yes: true,
                by: By::Boundary,
            } => AskResolution::Allow(format!("{}; {BOUNDARY_NOTE}", answer.reason)),
            _ => deny,
        };
    }
    let request = ApproveRequest {
        id,
        chat: call.chat.clone().unwrap_or_default(),
        harness: call.harness.clone(),
        tool: answer.normalized_tool.clone(),
        summary: approval_summary(answer, &call.tool_input),
        timeout_seconds: u64::from(answer.ask_timeout_seconds),
        boundary_only: false,
    };
    // In the open mode, why the prompt is not used, where the harness has one
    // and the person chose it.
    let mut prompt = harness_can_ask && answer.own_prompt;
    let unused = (in_open && prompt)
        .then(|| super::reach::no_person(call, env))
        .flatten();
    prompt &= unused.is_none();
    // What the person does next, on every harness.
    let (start, open, late) = if super::daemon::account_chat() {
        (ANSWER_IN_DERM, ANSWER_IN_DERM, ANSWER_IN_DERM)
    } else {
        (START_WITH_DERM, OPEN_AN_APPROVER, ANSWER_SOONER)
    };
    match approve(&request) {
        ApproveOutcome::Unreachable(why) => {
            if prompt {
                AskResolution::Harness(format!("{} (derm daemon: {why})", answer.reason))
            } else if let Some(unused) = &unused {
                AskResolution::Deny(format!(
                    "{}; not asked in the agent's own prompt: {unused}{start}{hand}",
                    answer.reason
                ))
            } else if super::daemon::in_srt() && !super::daemon::account_chat() {
                AskResolution::Deny(format!(
                    "{}; ask needs an approver{RULE_ONLY}{hand}",
                    answer.reason
                ))
            } else {
                AskResolution::Deny(format!(
                    "{}; ask needs an approver and the derm daemon is not reachable ({why}){start}{hand}",
                    answer.reason
                ))
            }
        }
        ApproveOutcome::Answer { yes: true, .. } => {
            // The open mode keeps what the yes let the call do.
            super::taint::open::answered(call, env);
            AskResolution::Allow(format!("{}; approved in derm", answer.reason))
        }
        ApproveOutcome::Answer { by: By::None, .. } => {
            if prompt {
                AskResolution::Harness(format!("{} (no derm approver connected)", answer.reason))
            } else if let Some(unused) = &unused {
                AskResolution::Deny(format!(
                    "{}; not asked in the agent's own prompt: {unused}{open}{hand}",
                    answer.reason
                ))
            } else {
                AskResolution::Deny(format!(
                    "{}; ask needs an approver and none is connected{open}{hand}",
                    answer.reason
                ))
            }
        }
        ApproveOutcome::Answer {
            by: By::Timeout, ..
        } => AskResolution::Deny(format!("{}; ask timed out{late}{hand}", answer.reason)),
        ApproveOutcome::Answer { .. } => {
            AskResolution::Deny(format!("{}; declined in derm", answer.reason))
        }
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
