//! Replays a recorded TypeScript hook case against `derm hook <agent>
//! <event>` (the wave 5b base's red tests). Each call of the case is set up
//! as the recorder saw it: the temp folders and the files in them, the
//! environment, stdin, the fake daemon's answer mode; then `derm` runs with
//! exactly that environment and the reply is held to the TypeScript's under
//! `contracts/hook-dialects.md` section 9.3.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

/// The keys whose string is a reason meant for people: only its first two
/// words are compared (section 9.3, rule 2).
const REASON_KEYS: [&str; 9] = [
    "reason",
    "permissionDecisionReason",
    "systemMessage",
    "stopReason",
    "user_message",
    "agent_message",
    "message",
    "additionalContext",
    "followup_message",
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

/// "derm: rule bash deny; x" -> "derm: rule bash"; "no rule (x)" -> "no rule".
/// A permission's name after `derm: ` (permissions plan step P1, which came
/// after these recordings: the TypeScript hooks named none) is passed over,
/// so the two words compared are the recorded reason's own:
/// "derm: network, reject list: x" -> "derm: reject list:". The names are
/// held by `hook::claude_format::tests::the_printed_reason_names_the_permission`
/// and derm-core's fixture tests.
pub fn reason_head(s: &str) -> String {
    let t = s.trim();
    let (prefix, rest) = match t.strip_prefix("derm: ") {
        Some(r) => ("derm: ", r),
        None => match t.strip_prefix("derm asks: ") {
            Some(r) => ("derm asks: ", r),
            None => ("", t),
        },
    };
    let rest = match derm_core::policy::Permission::of_reason(rest) {
        Some(p) => &rest[p.prefix().len()..],
        None => rest,
    };
    let words: Vec<String> = rest
        .split(|c: char| c.is_whitespace() || c == ';' || c == '(')
        .filter(|w| !w.is_empty())
        .take(2)
        .map(str::to_string)
        .collect();
    format!("{prefix}{}", words.join(" "))
}

fn norm_json(v: &Value, key: Option<&str>) -> Value {
    match v {
        Value::String(s) if key.is_some_and(|k| REASON_KEYS.contains(&k)) => {
            Value::String(reason_head(s))
        }
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), norm_json(x, Some(k))))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|x| norm_json(x, key)).collect()),
        other => other.clone(),
    }
}

/// Stdout as compared: empty, each JSON line normalized, or the text's head.
pub fn norm_stdout(s: &str) -> Vec<Value> {
    s.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| match serde_json::from_str::<Value>(l) {
            Ok(v) => norm_json(&v, None),
            Err(_) => Value::String(reason_head(l)),
        })
        .collect()
}

pub fn norm_stderr(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .map(reason_head)
        .unwrap_or_default()
}

fn subst(s: &str, map: &BTreeMap<String, String>) -> String {
    let mut out = s.to_string();
    for (k, v) in map {
        out = out.replace(k, v);
    }
    out
}

/// [`subst`] for a hook's stdin: in JSON, a placeholder sits inside a
/// string, so its value goes in escaped (a Windows path's backslashes;
/// Windows CI run 43716584933, "hook input is not JSON"). Elsewhere, and
/// for any value with nothing to escape (every Unix path), the same text.
fn subst_stdin(s: &str, map: &BTreeMap<String, String>) -> String {
    let t = s.trim_start();
    if !(t.starts_with('{') || t.starts_with('[')) {
        return subst(s, map);
    }
    let escaped: BTreeMap<String, String> = map
        .iter()
        .map(|(k, v)| {
            let j = serde_json::to_string(v).unwrap();
            (k.clone(), j[1..j.len() - 1].to_string())
        })
        .collect();
    subst(s, &escaped)
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    // Short: a Unix socket path holds about 104 bytes.
    let p = std::env::temp_dir().join(format!(
        "dr{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

#[cfg(unix)]
fn set_mode(p: &Path, m: u64) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(m as u32));
}
/// On Windows a mode is given as an access list: the path is made private
/// to the owner (`set_private_dir`, `set_private_file`), and a mode others
/// can write under also grants Everyone write (`icacls /grant *S-1-1-0`),
/// the form "others may write" takes there, which derm's Windows checks
/// read from the access list (case 225; the same grant as
/// `run::tests::fpw_s2_*`; a folder's grant is not inherited, as a Unix
/// folder's mode is not its files'). Note BF section 4.1: the loose-mode cases run
/// on Windows too, so each is held there by the Rust gate, not skipped.
#[cfg(not(unix))]
fn set_mode(p: &Path, m: u64) {
    let _ = if p.is_dir() {
        derm_core::platform::set_private_dir(p)
    } else {
        derm_core::platform::set_private_file(p)
    };
    if m & 0o022 != 0 {
        let grant = if p.is_dir() {
            "*S-1-1-0:(M)"
        } else {
            "*S-1-1-0:(W)"
        };
        let ok = std::process::Command::new("icacls")
            .arg(p)
            .args(["/grant", grant])
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(ok, "icacls could not let Everyone write {}", p.display());
    }
}

/// Calls whose answer a later rule changed on purpose, with the answer that
/// rule gives: (case id, call index, the `want` fields it changes, as
/// JSON). The recording stays as the TypeScript gave it; the rule and its
/// source are named here.
///
/// - Fix pass 6 (note BE section 2.3, Tony's call of 15 Nov): with a chat
///   token and no daemon answer, a call that taints the chat (an MCP
///   result) is not run with its mark unkept, since the daemon is the only
///   store a `derm run` chat's taint has. The TypeScript hook had no taint.
/// - M-6 fix pass 4 (separate review 4's RV4-1, as the driver decided, with
///   review 4's fix (b)): a read-like tool's path that exists in none of
///   derm's spellings asks for every harness outside `CHECKED_READERS`
///   (oh-my-pi's `read` then opens a `**/<path>` match). Gemini's
///   `read_file` and Hermes's `read_file` of the recorded missing `/w/a`
///   and `a` now ask; the daemon is asked first (`sent`, which a change here
///   may also give). The TypeScript hooks had no M-6.
/// - Fix pass 7 (FP6-R2's rest, Tony's "fix/build these" of 15 Nov): a
///   token file named to the hook that cannot be read (here the daemon's
///   own token, refused by name) still names a `derm run` chat, so its
///   taint is the fail-closed state, not the light tier's file: the MCP
///   call is denied, where the TypeScript hook asked.
/// - C25 (Tony's call of 6 Dec): an ask no approver answered is a deny. With
///   no policy file there is nothing to opt in with ([`OWN_PROMPT`]).
const CHANGED: &[(&str, usize, &str)] = &[
    (
        "claude_plugin_hook_claude_code_pretooluse_no_approver_connected_or_no_daemon_claude_code_s_own_prompt_contract",
        1,
        r#"{"stdout":"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"derm: derm's taint state: no taint state could be read (the daemon gave no answer (no daemon socket)); a call that taints the chat or writes a file is not run with its taint unkept (derm fails closed)\"}}"}"#,
    ),
    (
        "gemini_extension_hook_the_hook_s_environment_reaches_the_daemon_through_the_alias_with_the_same_file_checks",
        1,
        r#"{"exit":2,"stdout":"{\"decision\":\"deny\",\"reason\":\"derm: derm's taint state: no taint state could be read (the daemon gave no answer (the hook was named a chat token it cannot read (a file gone, loosened or replaced))); a call that taints the chat or writes a file is not run with its taint unkept (derm fails closed)\"}","stderr":"derm: derm's taint state: no taint state could be read (the daemon gave no answer (the hook was named a chat token it cannot read (a file gone, loosened or replaced))); a call that taints the chat or writes a file is not run with its taint unkept (derm fails closed)"}"#,
    ),
    (
        "claude_plugin_hook_claude_code_pretooluse_without_a_policy_file_every_call_asks_contract_section_1",
        0,
        r#"{"stdout":"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"derm: no rule (no policy file)\"}}","sent":[{"op":"approve","harness":"claude-code","tool":"read"},{"op":"event","kind":"approval","harness":"claude-code","decision":"deny","tool":"read"}]}"#,
    ),
    (
        "gemini_extension_hook_gemini_beforetool_records_the_decision_under_a_key_aftertool_shares_with_ids_that_never_",
        0,
        r#"{"stdout":"{\"decision\":\"ask\",\"reason\":\"derm: secrets, a path the tool names cannot be resolved, so derm cannot tell whether it reaches an agent account's sign-in store (no derm approver connected)\",\"systemMessage\":\"derm asks: secrets, a path the tool names cannot be resolved, so derm cannot tell whether it reaches an agent account's sign-in store (no derm approver connected)\"}\n","sent":[{"op":"approve","harness":"gemini","tool":"read_file"},{"op":"event","kind":"approval","harness":"gemini","decision":"ask","tool":"read_file"}]}"#,
    ),
    (
        "gemini_extension_hook_gemini_beforetool_records_the_decision_under_a_key_aftertool_shares_with_ids_that_never_",
        1,
        r#"{"stdout":"{\"decision\":\"ask\",\"reason\":\"derm: secrets, a path the tool names cannot be resolved, so derm cannot tell whether it reaches an agent account's sign-in store (no derm approver connected)\",\"systemMessage\":\"derm asks: secrets, a path the tool names cannot be resolved, so derm cannot tell whether it reaches an agent account's sign-in store (no derm approver connected)\"}\n","sent":[{"op":"approve","harness":"gemini","tool":"read_file"},{"op":"event","kind":"approval","harness":"gemini","decision":"ask","tool":"read_file"}]}"#,
    ),
    (
        "hermes_plugin_decide_pre_records_the_decision_under_the_call_id",
        0,
        r#"{"stdout":"{\"decision\":\"ask\",\"reason\":\"secrets, a path the tool names cannot be resolved, so derm cannot tell whether it reaches an agent account's sign-in store (no derm approver connected)\"}\n","sent":[{"op":"approve","harness":"hermes","tool":"read_file"},{"op":"event","kind":"approval","harness":"hermes","decision":"ask","tool":"read_file"}]}"#,
    ),
];

/// Cases that record the agent's own prompt for an ask no approver answered.
/// Since C25 (Tony's call of 6 Dec) that takes `askFallback: "harness"` in
/// `~/.derm/asks.json`, so each runs with that file in its home; the recorded
/// answers stay as they were. The default, a deny, is held
/// by the `c25_*` tests.
const OWN_PROMPT: &[&str] = &[
    "claude_plugin_hook_claude_code_pretooluse_no_approver_connected_or_no_daemon_claude_code_s_own_prompt_contract",
    "claude_plugin_hook_claude_code_pretooluse_redacts_a_secret_like_value_sent_to_a_network_tool_and_asks_before_a",
    "claude_plugin_hook_claude_code_pretooluse_with_no_chat_token_the_daemon_is_not_contacted_and_claude_code_s_own",
    "claude_plugin_hook_install_records_posts_install_call_beside_the_decision_and_none_for_a_plain_command",
    "gemini_extension_hook_gemini_beforetool_a_secret_in_an_mcp_tool_s_input_is_rewritten_in_a_shell_command_it_ask",
    "gemini_extension_hook_gemini_beforetool_an_allowed_call_that_names_gemini_s_control_files_asks_settings_json_c",
    "gemini_extension_hook_gemini_beforetool_an_ask_goes_to_the_derm_approver_first_with_none_gemini_shows_its_own_",
    "gemini_extension_hook_gemini_beforetool_no_rule_asks_derm_s_default",
    "gemini_extension_hook_install_records_posts_install_call_under_the_call_key_aftertool_shares",
    "hermes_plugin_decide_install_records_posts_install_call_beside_the_decision",
    "hermes_plugin_decide_pre_a_secret_in_an_mcp_tool_s_input_comes_back_as_args_to_merge_in_a_shell_command_it_ask",
    "hermes_plugin_decide_pre_an_ask_is_the_derm_approver_s_answer_with_none_hermes_s_own_gate_decides_decision_ask",
    "hermes_plugin_decide_pre_an_ask_waits_at_most_20_seconds_under_hermes_s_30_second_callback_timeout",
    "hermes_plugin_decide_pre_names_hermes_s_control_files_and_switches",
    "hooks_claude_compat_hook_copilot_cli_an_allowed_call_that_names_one_of_the_eight_agents_control_files_asks",
    "hooks_claude_compat_hook_copilot_cli_case_30_s_shell_text_asks_under_an_allowed_shell_through_its_alias_case_8",
    "hooks_claude_compat_hook_copilot_cli_with_no_approver_an_ask_is_the_agent_s_own_prompt_case_71",
    "hooks_claude_compat_hook_grok_an_allowed_call_that_names_one_of_the_eight_agents_control_files_asks",
    "hooks_claude_compat_hook_grok_case_30_s_shell_text_asks_under_an_allowed_shell_through_its_alias_case_82_and_i",
    "hooks_claude_compat_hook_grok_with_no_approver_an_ask_is_the_agent_s_own_prompt_case_71",
    "hooks_claude_compat_hook_openclaude_an_allowed_call_that_names_one_of_the_eight_agents_control_files_asks",
    "hooks_claude_compat_hook_openclaude_case_30_s_shell_text_asks_under_an_allowed_shell_through_its_alias_case_82",
    "hooks_claude_compat_hook_openclaude_with_no_approver_an_ask_is_the_agent_s_own_prompt_case_71",
    "hooks_claude_compat_hook_qwen_code_an_allowed_call_that_names_one_of_the_eight_agents_control_files_asks",
    "hooks_claude_compat_hook_qwen_code_case_30_s_shell_text_asks_under_an_allowed_shell_through_its_alias_case_82_",
    "hooks_claude_compat_hook_qwen_code_with_no_approver_an_ask_is_the_agent_s_own_prompt_case_71",
    "hooks_claude_compat_security_l_s1_l_s2_every_shell_tool_and_shell_stdin_tool_is_read_as_bash_a_shell_stdin_cal",
    "hooks_claude_compat_security_l_s1_l_s2_every_shell_tool_and_shell_stdin_tool_is_read_as_bash_a_write_to_a_shel",
    "hooks_claude_compat_security_l_s3_grok_s_truncated_input_an_allowed_call_whose_strings_grok_cut_is_not_allowed",
    "hooks_claude_compat_security_l_s5_grok_s_bare_server_tool_mcp_names_a_server_name_that_holds_is_not_read_as_an",
    "hooks_native_antigravity_antigravity_pretooluse_an_antigravity_control_file_in_an_allowed_command_asks",
    "hooks_native_antigravity_antigravity_pretooluse_an_ask_with_no_approver_is_force_ask_so_a_remembered_always_al",
    "hooks_native_antigravity_antigravity_pretooluse_an_mcp_dispatcher_call_with_no_server_derm_can_read_asks_on_an",
    "hooks_native_antigravity_antigravity_pretooluse_run_command_and_manage_task_send_input_run_case_30_s_checks_ca",
    "hooks_native_cursor_cursor_beforemcpexecution_decides_by_server_and_tool_with_cursor_s_own_prompt_for_an_ask",
    // M-6's ask on a path that cannot be resolved, as recorded in `CHANGED`.
    "gemini_extension_hook_gemini_beforetool_records_the_decision_under_a_key_aftertool_shares_with_ids_that_never_",
    "hermes_plugin_decide_pre_records_the_decision_under_the_call_id",
];

/// Cases whose recorded Cursor gate is the wave 4 node launcher with Unix
/// paths (`node --no-warnings "/.../derm-hook.mjs" cursor`), which derm never
/// writes on Windows: there its Cursor row writes a PowerShell line, which
/// `marks::is_derm_ps_command` reads (fix pass 9, note BG section 1; the
/// `fp9_cursor_*` tests). They failed on Windows CI once a mode others may
/// write stopped keeping them off it (fix pass 8). Unix-only by Tony's go of
/// 15 Nov 2026 (20:09), after the Windows row was built.
const UNIX_ONLY_CASES: &[(&str, &str)] = &[
    (
        "claude_plugin_hook_claude_code_s_hook_run_by_cursor_with_derm_s_cursor_gate_registered_and_failing_closed_it_g",
        "its Cursor gate is the Unix node launcher, which derm does not write on Windows (fix pass 9)",
    ),
    (
        "claude_plugin_hook_claude_code_s_hook_run_by_cursor_an_entry_counts_only_when_it_runs_derm_s_own_cursor_hook_f",
        "its Cursor gate is the Unix node launcher, which derm does not write on Windows (fix pass 9)",
    ),
];

/// Why a case's setup holds only on Unix, or `None`: a link or a FIFO,
/// which the replay makes with Unix calls only. On Windows such a case is
/// not run, and says why; every other case runs there, a mode others can
/// write under included (`set_mode`; fix pass 6, note BE section 3.5; note
/// BF section 4.1).
pub fn unix_only(case: &Value) -> Option<String> {
    if let Some((_, why)) = UNIX_ONLY_CASES.iter().find(|(id, _)| case["id"] == *id) {
        return Some((*why).to_string());
    }
    for call in case["calls"].as_array()? {
        for f in call["files"].as_array().into_iter().flatten() {
            if matches!(f["kind"].as_str(), Some("link" | "fifo")) {
                return Some(format!("{} is a {}", f["path"], f["kind"]));
            }
        }
    }
    None
}

/// Runs one recorded case: every call in order, each held to its recording.
pub fn case(cases: &str, id: &str) {
    let doc: Value = serde_json::from_str(cases).expect("case file");
    let case = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no case {id}"));
    if cfg!(windows) {
        if let Some(why) = unix_only(case) {
            eprintln!("not run on Windows: {why}");
            return;
        }
    }
    let mut failures = Vec::new();
    for (i, call) in case["calls"].as_array().unwrap().iter().enumerate() {
        // A call the test made with its own dependencies: listed in
        // manual-calls.json for the lane to port by hand (section 9.4).
        if call.get("manual").is_some() {
            continue;
        }
        let mut call = call.clone();
        if let Some((_, _, want)) = CHANGED
            .iter()
            .find(|(case_id, n, _)| *case_id == id && *n == i)
        {
            let patch: Value = serde_json::from_str(want).expect("CHANGED holds JSON");
            for (k, v) in patch.as_object().unwrap() {
                // `sent`, the lines to the daemon, sits beside `want`.
                if k == "sent" {
                    call["sent"] = v.clone();
                } else {
                    call["want"][k] = v.clone();
                }
            }
        }
        let call = &call;
        if let Err(why) = one(call, OWN_PROMPT.contains(&id)) {
            failures.push(format!(
                "call {i} ({} {}): {why}",
                call["agent"], call["event"]
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{}\n{}",
        case["test"],
        failures.join("\n")
    );
}

fn one(call: &Value, own_prompt: bool) -> Result<(), String> {
    let root = scratch();
    let mut map = BTreeMap::new();
    map.insert(
        "{REPO}".to_string(),
        repo().canonicalize().unwrap().display().to_string(),
    );
    // The fake daemon, when the case had one: a Unix socket, or on Windows
    // a named pipe and its pointer file (fix pass 6, note BE section 3.5).
    let daemon = call["daemon"].as_str().map(|mode| {
        let d = super::fake_daemon::FakeDaemon::start(
            super::fake_daemon::Approve::parse(mode),
            Some(&root.0),
        );
        map.insert("{D}".into(), d.dir.display().to_string());
        d
    });
    // Temp folders: {T0} and on, each a fresh folder under the scratch root.
    for f in call["files"].as_array().unwrap() {
        let p = f["path"].as_str().unwrap();
        if let Some(rest) = p.strip_prefix("{T") {
            let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let key = format!("{{T{n}}}");
            map.entry(key)
                .or_insert_with(|| root.0.join(format!("t{n}")).display().to_string());
        }
    }
    for f in call["files"].as_array().unwrap() {
        let p = PathBuf::from(subst(f["path"].as_str().unwrap(), &map));
        match f["kind"].as_str() {
            Some("dir") => {
                std::fs::create_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                if let Some(m) = f["mode"].as_u64() {
                    set_mode(&p, m);
                }
            }
            Some("file") => {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent).ok();
                }
                std::fs::write(&p, subst(f["text"].as_str().unwrap_or(""), &map))
                    .map_err(|e| format!("{}: {e}", p.display()))?;
                if let Some(m) = f["mode"].as_u64() {
                    set_mode(&p, m);
                }
            }
            #[cfg(unix)]
            Some("link") => {
                let _ = std::os::unix::fs::symlink(subst(f["target"].as_str().unwrap(), &map), &p);
            }
            #[cfg(unix)]
            Some("fifo") => {
                let c = std::ffi::CString::new(p.display().to_string()).unwrap();
                // SAFETY: a NUL-terminated path.
                unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
            }
            _ => {}
        }
    }
    // Folders a file is under are set to their mode last (a 0500 folder
    // would refuse the files written into it).
    for f in call["files"].as_array().unwrap() {
        if f["kind"] == "dir" {
            if let Some(m) = f["mode"].as_u64() {
                set_mode(&PathBuf::from(subst(f["path"].as_str().unwrap(), &map)), m);
            }
        }
    }
    let home = root.0.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let agent = call["agent"].as_str().unwrap();
    let event = call["event"].as_str().unwrap();
    // The harness itself was checked once against the TypeScript hooks that
    // made the recordings (`DERM_REPLAY_ORACLE=ts`, all 227 cases, the base
    // of 10 Nov 2026). Those hooks are deleted (19 Nov 2026), and the switch
    // with them: the recordings are what holds derm now.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_derm"));
    cmd.args(["hook", agent, event]);
    cmd.env_clear().env("DERM_TEST_HOME", "env");
    // The TypeScript hook read os.homedir() when the case set no HOME; an
    // empty home of its own stands for it here.
    cmd.env("HOME", &home);
    // What the recordings gave the hook in derm's variables comes from its
    // chat's file now (C31).
    let mut given = Vec::new();
    for (k, v) in call["env"].as_object().unwrap() {
        let v = subst(v.as_str().unwrap_or(""), &map);
        if super::given::is_given(k) {
            given.push((k.clone(), v));
        } else {
            cmd.env(k, v);
        }
    }
    if own_prompt {
        let env = &call["env"];
        let dir = match env["HOME"].as_str() {
            Some(h) => PathBuf::from(subst(h, &map)),
            None => home.clone(),
        }
        .join(".derm");
        std::fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o700);
        let to = dir.join("asks.json");
        std::fs::write(&to, r#"{"version":1,"askFallback":"harness"}"#).unwrap();
        set_mode(&to, 0o600);
    }
    // Windows: the Rust gate reads the home in USERPROFILE, not HOME
    // (`gate/policy.rs`, WB-P1-1); the recordings name HOME. And a process
    // with no SystemRoot cannot start Windows' own sockets and crypto, so it
    // passes through (CI run 43712895655: every replay that needed a home
    // failed with "HOME is not an absolute path"; fix pass 6).
    #[cfg(windows)]
    {
        let named = call["env"]["HOME"].as_str().map(|h| subst(h, &map));
        cmd.env(
            "USERPROFILE",
            named.unwrap_or_else(|| home.to_string_lossy().into_owned()),
        );
        for k in ["SystemRoot", "windir"] {
            if let Ok(v) = std::env::var(k) {
                cmd.env(k, v);
            }
        }
    }
    // `derm run` names the chat its token holds (`DERM_CHAT_ID`,
    // `run/plan.rs`), and since fix pass 6 a taint answer the daemon refuses
    // (a chat the token does not hold) leaves the chat tainted with deny,
    // never the light file (note BE section 2.3). These recordings predate
    // taint and name no chat: a case that gives the fake's chat token gets
    // the fake's chat, as under `derm run`; one that names its own keeps it.
    {
        let env = call["env"].as_object().unwrap();
        let token = [
            "DERM_CHAT_TOKEN",
            "DERM_CHAT_TOKEN_FILE",
            "GEMINI_CLI_DERM_CHAT_TOKEN_FILE",
        ]
        .iter()
        .any(|k| env.contains_key(*k));
        if daemon.is_some() && token && !env.contains_key("DERM_CHAT_ID") {
            given.push(("DERM_CHAT_ID".into(), "chat-fake".into()));
        }
    }
    if !given.is_empty() {
        let dir = match call["env"]["HOME"].as_str() {
            Some(h) => PathBuf::from(subst(h, &map)),
            None => home.clone(),
        };
        super::given::give(&dir, "replay", &given);
    }
    cmd.current_dir(subst(call["cwd"].as_str().unwrap(), &map));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn derm: {e}"))?;
    let stdin = subst_stdin(call["stdin"].as_str().unwrap(), &map);
    if let Some(mut s) = child.stdin.take() {
        let _ = s.write_all(stdin.as_bytes());
    }
    let limit =
        Duration::from_millis(call["ms"].as_u64().unwrap_or(0) * 3).max(Duration::from_secs(20));
    let t0 = Instant::now();
    loop {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            break;
        }
        if t0.elapsed() > limit {
            let _ = child.kill();
            return Err(format!("derm hook ran past {limit:?}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let want = &call["want"];
    let mut why = Vec::new();
    let got_exit = out.status.code().unwrap_or(-1);
    if i64::from(got_exit) != want["exit"].as_i64().unwrap() {
        why.push(format!("exit {got_exit}, want {}", want["exit"]));
    }
    let got_out = String::from_utf8_lossy(&out.stdout);
    let want_out = subst(want["stdout"].as_str().unwrap(), &map);
    if norm_stdout(&got_out) != norm_stdout(&want_out) {
        why.push(format!(
            "stdout {:?}, want {:?}",
            got_out.trim(),
            want_out.trim()
        ));
    }
    let got_err = String::from_utf8_lossy(&out.stderr);
    let want_err = subst(want["stderr"].as_str().unwrap(), &map);
    if norm_stderr(&got_err) != norm_stderr(&want_err) {
        why.push(format!(
            "stderr {:?}, want {:?}",
            got_err.trim(),
            want_err.trim()
        ));
    }
    // What a call's own text was must never reach a reply it did not have
    // in the TypeScript either (case 77): checked through rule 4.
    if let Some(d) = &daemon {
        let got: Vec<Value> = d
            .lines()
            .into_iter()
            .map(|(_, l)| l)
            .filter(|l| l["op"] != "hello")
            // Taint (wave 6, lane 6D) came after these recordings: the
            // TypeScript hooks had none, so its op and its records are left
            // out of the comparison, and `gate::taint`'s tests hold them
            // (integration w6, phase 2, request 6D-1). Its verdict still
            // reaches the reply, which is compared whole above.
            .filter(|l| {
                l["op"] != "taint"
                    && !(l["op"] == "event"
                        && l["event"]["kind"]
                            .as_str()
                            .is_some_and(|k| k.starts_with("taint.")))
            })
            .map(|l| match l["op"].as_str() {
                Some("event") => serde_json::json!({"op": "event", "kind": l["event"]["kind"], "harness": l["event"]["harness"], "decision": l["event"]["detail"]["decision"], "tool": l["event"]["detail"]["tool"]}),
                Some("approve") => serde_json::json!({"op": "approve", "harness": l["request"]["harness"], "tool": l["request"]["tool"]}),
                other => serde_json::json!({"op": other}),
            })
            .collect();
        if Value::Array(got.clone()) != call["sent"] {
            why.push(format!("daemon lines {got:?}, want {}", call["sent"]));
        }
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(why.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_is_compared_by_its_first_two_words() {
        assert_eq!(reason_head("derm: rule bash deny; x"), "derm: rule bash");
        assert_eq!(reason_head("derm: rule bash"), "derm: rule bash");
        assert_eq!(reason_head("no rule (no policy file)"), "no rule");
        assert_eq!(
            reason_head("derm: network, reject list: anthropic_base_url"),
            "derm: reject list:"
        );
        assert_eq!(
            reason_head("derm asks: secrets, secret-like value in input"),
            "derm asks: secret-like value"
        );
        // Only one of the eight names is passed over.
        assert_eq!(reason_head("derm: secret, x y"), "derm: secret, x");
    }
}
