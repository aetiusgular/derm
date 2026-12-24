//! derm's gate on Codex's own command line (request PA-2, N-1 (d)). Moved here unchanged
//! from `project.rs`, which only Linux builds and which uses it as before.

/// Codex's key for a hook from its session flags (`-c`): the synthetic
/// layer path (Codex 0.167.2 `hooks/src/engine/discovery.rs:472`, resolved
/// against `/` by `utils/absolute-path/src/lib.rs:46-57`) and the event,
/// group and handler (`hooks/src/lib.rs:125-135`).
const CODEX_FLAGS_KEY: &str = "/<session-flags>/config.toml";

/// derm's two Codex hooks and their trust, as one `-c hooks=...` pair, and
/// `features.hooks` on (default on in 0.167.2, `features/src/lib.rs:1469-
/// 1473`; a project home's own `config.toml` could turn it off). Codex
/// loads hooks from every config layer, its session flags too
/// (`discovery.rs:156-215`, `load_toml_hooks_from_layer` at 433-451), and
/// reads hook state from the user layer and the session flags, the later
/// winning field by field (`config_rules.rs:15-68`), so `enabled = true` and
/// derm's `trusted_hash` here outrank anything the project home's
/// `config.toml` says for these keys. A `-c` path is split on `.`
/// (`config/src/overrides.rs:22`), so the state goes in as one value. The
/// hash is Codex's own: SHA-256 of the key-sorted JSON of `{event_name,
/// matcher, hooks: [the normalized handler]}` (`discovery.rs:972-990`,
/// `config/src/fingerprint.rs:54-66`; the same formula as derm's Codex
/// plugin contract check, `tests/cli-contract/checks/dermCodex.mjs`, run at
/// 0.163.0). `None` when `derm` is not a plain absolute path.
pub(crate) fn codex_gate_args(derm: &str, bridge: Option<&str>) -> Option<Vec<String>> {
    let hooks = codex_hooks(derm, bridge.map(|b| ["--bridge", b]))?;
    Some(vec![
        "-c".into(),
        hooks_pair(hooks),
        "-c".into(),
        "features.hooks=true".into(),
        // SBT-4 (S box test, high; lane PG): Codex 0.167.2's own sandbox is
        // bubblewrap with no fallback (`linux-sandbox/src/linux_run_main.rs:
        // 263-266`), and no bubblewrap runs inside an account chat's
        // Landlock domain (a mount there is refused, kernel docs; "bwrap:
        // setting up uid map: Permission denied" on the box, every command
        // failed). Off, as under srt (case 195): the chat's domain and
        // derm's mount layer are its sandbox.
        "-c".into(),
        crate::run::plan::CODEX_SANDBOX_OFF.into(),
    ])
}

/// `hooks` as a `-c` pair gives them to Codex.
pub(crate) fn hooks_pair(hooks: toml_edit::InlineTable) -> String {
    let hooks = toml_edit::Value::InlineTable(hooks).to_string();
    format!("hooks={}", hooks.trim())
}

/// Whether derm's hooks stand on Codex's line `args`. They name the derm that judges.
pub(crate) fn on_line(args: &[String]) -> bool {
    let is_derms = |w: &String| w.starts_with("hooks=") && w.contains(CODEX_FLAGS_KEY);
    args.iter().any(is_derms)
}

/// The value of that `hooks` pair: derm's two hooks ([`codex_hook_lines`]) and their
/// trust.
pub(crate) fn codex_hooks(derm: &str, named: Option<[&str; 2]>) -> Option<toml_edit::InlineTable> {
    let events = codex_hook_lines(derm, named)?;
    let mut hooks = toml_edit::InlineTable::new();
    let mut state = toml_edit::InlineTable::new();
    for (event, label, command, timeout) in events.iter() {
        let event: &str = event;
        let mut handler = toml_edit::InlineTable::new();
        handler.insert("type", "command".into());
        handler.insert("command", command.as_str().into());
        handler.insert("timeout", i64::try_from(*timeout).ok()?.into());
        let mut handlers = toml_edit::Array::new();
        handlers.push(handler);
        let mut group = toml_edit::InlineTable::new();
        group.insert("matcher", "*".into());
        group.insert("hooks", toml_edit::Value::Array(handlers));
        let mut groups = toml_edit::Array::new();
        groups.push(group);
        hooks.insert(event, toml_edit::Value::Array(groups));
        let mut st = toml_edit::InlineTable::new();
        st.insert("enabled", true.into());
        st.insert(
            "trusted_hash",
            codex_hook_hash(label, "*", command, *timeout).into(),
        );
        state.insert(
            format!("{CODEX_FLAGS_KEY}:{label}:0:0"),
            toml_edit::Value::InlineTable(st),
        );
    }
    hooks.insert("state", toml_edit::Value::InlineTable(state));
    Some(hooks)
}

/// An event of derm's Codex gate: its name, its label in a trust key, the
/// command line and the timeout.
pub(crate) type CodexHook = (&'static str, &'static str, String, u64);

/// derm's two Codex hooks, each naming its chat with `named`, a flag and a
/// path. `None` when a path is not a plain absolute one.
pub(crate) fn codex_hook_lines(derm: &str, named: Option<[&str; 2]>) -> Option<[CodexHook; 2]> {
    let plain = |p: &str| {
        p.starts_with('/')
            && !p.chars().any(|c| {
                c.is_control()
                    || matches!(c, '\'' | '"' | '\\' | '$' | '`' | '\u{2018}' | '\u{2019}')
            })
    };
    if !plain(derm) || !named.is_none_or(|[_, path]| plain(path)) {
        return None;
    }
    let named = named.map_or_else(String::new, |[flag, path]| format!(" {flag} '{path}'"));
    // A derm that does not start would exit 127, which Codex reads as a
    // non-blocking error and lets the call through. Codex blocks on exit 2
    // only with a reason on stderr; exit 2 with an empty stderr is a failed
    // hook and the call runs (`hooks/src/events/pre_tool_use.rs:268-283`,
    // security review PI-S2). So any exit but 0 and 2 prints a reason and
    // exits 2. derm's own exit 2 is its decision, with the reason already on
    // stderr (`hook::fail_closed`, `claude_format::codex::block_pre`, the
    // usage line in `main.rs`), and passes as it is: the fallback said "no
    // decision" under every real deny (BT2-4, P box test 2). Codex runs the
    // line with its turn's shell and `-c` (`core/src/session/mod.rs:5805-5813`,
    // `derive_exec_args("", false)`), the passwd shell when it is one Codex
    // knows, else bash or zsh (`shell-command/src/shell_detect.rs:61-65,
    // 363-383`; an account's is `/usr/sbin/nologin`, so bash), and with
    // `$SHELL -lc` only when no turn shell is set
    // (`hooks/src/engine/command_runner.rs:444-460`); so the line is plain
    // POSIX (review F5R-3). A hook killed with bash itself (SIGINT to the shell)
    // still has no status and fails open, which is why `expected` stays
    // false.
    let pre = format!(
        "'{derm}' hook codex pre{named}; s=$?; [ \"$s\" -eq 0 ] || [ \"$s\" -eq 2 ] || {{ echo 'derm gate: no decision, blocked' >&2; s=2; }}; exit \"$s\""
    );
    let post = format!("'{derm}' hook codex post{named}");
    Some([
        ("PreToolUse", "pre_tool_use", pre, 120),
        ("PostToolUse", "post_tool_use", post, 30),
    ])
}

/// Codex 0.167.2's trust hash for one command hook (`hook_hash`,
/// `discovery.rs:972-990`): `commandWindows` and `statusMessage` are `None`
/// and left out by TOML, `async` is false, the timeout as normalized.
pub(crate) fn codex_hook_hash(
    event_label: &str,
    matcher: &str,
    command: &str,
    timeout: u64,
) -> String {
    use sha2::{Digest, Sha256};
    // serde_json's map is ordered by key (no `preserve_order` feature), as
    // Codex's `sort_all_objects` makes it.
    let identity = serde_json::json!({
        "event_name": event_label,
        "matcher": matcher,
        "hooks": [{"type": "command", "command": command, "timeout": timeout, "async": false}],
    });
    let bytes = serde_json::to_vec(&identity).unwrap_or_default();
    let hash = Sha256::digest(&bytes);
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}
