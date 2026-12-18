// derm main 0348587d's crates/derm-cli/src/run/user/project.rs, codex_gate_args and codex_hook_lines (:703-), byte for byte (8b5475e2).
pub(crate) fn codex_gate_args(derm: &str, bridge: Option<&str>) -> Option<Vec<String>> {
    let events = codex_hook_lines(derm, bridge.map(|b| ["--bridge", b]))?;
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
    Some(vec![
        "-c".into(),
        format!(
            "hooks={}",
            toml_edit::Value::InlineTable(hooks).to_string().trim()
        ),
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

/// An event of derm's Codex gate: its name, its label in a trust key, the
/// command line and the timeout.
type CodexHook = (&'static str, &'static str, String, u64);

/// derm's two Codex hooks, each naming its chat with `named`, a flag and a
/// path. `None` when a path is not a plain absolute one.
fn codex_hook_lines(derm: &str, named: Option<[&str; 2]>) -> Option<[CodexHook; 2]> {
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
