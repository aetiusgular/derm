//! derm's gate on Codex's own command line for an agent account's chat
//! (request PA-2, N-1 (d)), OS-free (G2b, design section 3.2, "Code
//! location"): Linux's account route (`project::harness_gate`, `chat.rs`)
//! and macOS's (`macos::wire`) both put these words on Codex's line. Moved
//! here unchanged from `project.rs` and `chat.rs`, which use them as
//! before; what is macOS's only is at the end ([`MACOS_PINS`]).

/// derm's gateway entry's server name (contracts/project-tools.md section 1).
pub(crate) const SERVER: &str = "derm_project";
/// The variables `derm-daemon project-mcp` reads (`computer_use/relay.rs`'s
/// rules, `contracts/project-tools.md` section 1): passed by name, never by
/// value, so no token lands in a config file.
pub(crate) const SERVER_VARS: &[&str] = &[
    "DERM_CHAT_TOKEN",
    "DERM_CHAT_TOKEN_FILE",
    "DERM_DAEMON_SOCKET",
];

/// Codex's key for a hook from its session flags (`-c`): the synthetic
/// layer path (Codex 0.167.2 `hooks/src/engine/discovery.rs:472`, resolved
/// against `/` by `utils/absolute-path/src/lib.rs:46-57`) and the event,
/// group and handler (`hooks/src/lib.rs:125-135`).
const CODEX_FLAGS_KEY: &str = "/<session-flags>/config.toml";

/// N-1 (d), the `-c` pins (`auto_A3_n1.md`, Recommendation): derm's
/// gateway entry, when derm wrote one (`daemon` is the root-owned
/// `derm-daemon` it names), and `model_provider="openai"` when the chat's
/// own line (`line`, the harness's words, the tap's included) names no
/// provider. A `-c` pair is the session-flags layer, above the user and
/// project layers (`config/src/loader/README.md`); scalars and arrays are
/// replaced, tables merged key by key (`config/src/merge.rs:99-153`), so
/// `command`, `args`, `env_vars` and `enabled` can be pinned and `env` and
/// `cwd` cannot (a trusted project layer's are refused at the start,
/// `codex_project::refusal`). With the Codex home out of the tool domain's
/// reach these are a second layer for the gateway entry and the provider
/// only (review R-5): a user-layer `openai_base_url` still redirects the
/// built-in provider (`core/src/config/mod.rs:4037-4043`), and hooks and
/// `.env` are not pinned; against Codex's own `apply_patch` writing its
/// home the gate asks, by the path and where its links lead (review C-1,
/// R-1). N-1 fix round 1: `notify=[]` (an array is replaced, and an empty
/// one is skipped, `hooks/src/registry.rs:180-181`), so even a patch the
/// person approves adds no `notify` (review R-1 fix 3); and
/// `project_root_markers=[".git"]` (read from the merged config with the
/// `-c` layer before the root is found, `config/src/loader/mod.rs:
/// 345-367`), so Codex's project layers are the ones derm's start refusal
/// reads (`codex_project::layer_dirs`; review R-4). Their costs: the
/// person's own `notify` program, and root markers set in the account's
/// Codex config, are overridden. Values are written as TOML by `toml_edit`;
/// `None` daemon gets no gateway pins.
pub(crate) fn codex_pins(daemon: Option<&str>, line: &[String]) -> Vec<String> {
    let mut pins: Vec<(String, toml_edit::Value)> = Vec::new();
    if let Some(entry) = daemon.filter(|d| plain_daemon(d)) {
        let strings = |v: &[&str]| {
            let mut a = toml_edit::Array::new();
            for s in v {
                a.push(*s);
            }
            toml_edit::Value::Array(a)
        };
        let key = |k: &str| format!("mcp_servers.{SERVER}.{k}");
        pins.push((key("command"), entry.into()));
        pins.push((key("args"), strings(&["project-mcp"])));
        pins.push((key("env_vars"), strings(SERVER_VARS)));
        pins.push((key("enabled"), true.into()));
    }
    if !names_provider(line) {
        pins.push(("model_provider".into(), "openai".into()));
    }
    pins.push((
        "notify".into(),
        toml_edit::Value::Array(toml_edit::Array::new()),
    ));
    let mut markers = toml_edit::Array::new();
    markers.push(".git");
    pins.push((
        "project_root_markers".into(),
        toml_edit::Value::Array(markers),
    ));
    pins.into_iter()
        .flat_map(|(k, v)| ["-c".to_string(), format!("{k}={}", v.to_string().trim())])
        .collect()
}

/// Whether Codex's line already sets `model_provider` by `-c` or `--config`
/// (the tap's provider, or the person's own choice; clap takes `-cX` and
/// `--config=X` too, `utils/cli/src/config_override.rs`).
fn names_provider(line: &[String]) -> bool {
    let is = |v: &str| v.trim_start().starts_with("model_provider=");
    line.iter().enumerate().any(|(i, a)| {
        let next = || line.get(i + 1).is_some_and(|v| is(v));
        match a.as_str() {
            "-c" | "--config" => next(),
            _ => a
                .strip_prefix("--config=")
                .or_else(|| a.strip_prefix("-c"))
                .is_some_and(is),
        }
    })
}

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

/// A plain absolute path derm can write into a config value for
/// `derm-daemon` (no `$`, quote, backslash or control character), the check
/// `project::gateway_entry` makes before it writes derm's gateway entry.
pub(crate) fn plain_daemon(daemon: &str) -> bool {
    daemon.starts_with('/')
        && !daemon.contains('$')
        && !daemon.contains('"')
        && !daemon.contains('\\')
        && !daemon.chars().any(char::is_control)
}

/// The pins `project::harness_gate` adds for Codex beside derm's hooks, in
/// this order: the update check, plugins and apps, and the install of a
/// skill's MCP servers, each off.
///
/// Box research BR-4's Codex half: Codex 0.167.2 checks for a new release
/// at start and writes `$CODEX_HOME/version.json`, the project home's
/// (`tui/src/updates.rs:27-48`, `updates_cache.rs:20-22`; the chat's own
/// Codex home since N-1 (d)), then offers to run the update; off by its own
/// key on its command line, beside derm's hooks, so the project home's
/// `config.toml` cannot turn it on (`config_toml.rs:533`,
/// `core/src/config/mod.rs:4316`).
///
/// BT2-3, Tony's call (P fix 6): no plugins and no apps. Codex 0.167.2
/// turns `plugins` on by default and, at each start, refetches the plugin
/// catalog into `$CODEX_HOME` and installs every plugin the ChatGPT account
/// has installed (`core-plugins/src/manager.rs:2900-3030`, all under
/// `plugins_enabled`, which is the feature, `core/src/config/mod.rs:1831`):
/// code and MCP servers chosen in a browser, not in the project. Off,
/// plugin hooks and plugin MCP servers go too (`ext/mcp/src/plugin.rs:
/// 458-462`, `core/src/mcp.rs:323`); the chat's own `mcp_servers` stay
/// (`core/src/config/mod.rs:1922-1927`). `apps` (default on,
/// `features/src/lib.rs:1663-1666`) adds the hosted `codex_apps` server,
/// the account's connectors (`ext/mcp/src/lib.rs:44-55`; review F6R-4), as
/// Claude Code's claude.ai connectors, which these chats turn off. A
/// workspace's feature pin wins over both with no word (`core/src/config/
/// managed_features.rs:176-191`; review F6R-2); a tool such a pin brings
/// still meets derm's gate.
///
/// F-1 fix round 4, review RR3-3: `skill_mcp_dependency_install` (stable,
/// on by default, `features/src/lib.rs:1980-1985` at `rust-v0.167.2`) has
/// Codex, for a skill the person mentions, write the MCP servers the
/// skill's `agents/openai.yaml` declares into `$CODEX_HOME/config.toml`
/// itself and start them at once (`core/src/mcp_skill_dependencies.rs:
/// 40-243`): not an `apply_patch`, so derm's gate never sees it, and not
/// routed. A project skill sits in `.agents/skills` between the root and
/// the folder (`ext/skills/src/host_roots.rs:216-240`), which commands
/// write. The pin is the key Codex's own `features list` reads (V by run,
/// `rr3_3_the_real_codex_…`); a workspace pin wins, as above.
pub(crate) fn codex_extra_args() -> Vec<String> {
    [
        "check_for_update_on_startup=false",
        "features.plugins=false",
        "features.apps=false",
        "features.skill_mcp_dependency_install=false",
    ]
    .iter()
    .flat_map(|p| ["-c".to_string(), p.to_string()])
    .collect()
}

/// What [`codex_extra_args`] adds to the gate's start line.
pub(crate) const CODEX_EXTRA_LINE: &str = "; Codex loads no plugins or apps in this chat (features.plugins and features.apps off, unless a workspace pins them on): its tools are derm's and the project's, not the ChatGPT account's; Codex installs no MCP server a skill declares (features.skill_mcp_dependency_install off, unless a workspace pins it on)";

/// Puts derm's gate words before the harness's own (request PA-2): for
/// Codex past a session subcommand, beside the tap's and the export's `-c`
/// pairs, so every `-c` derm adds is on one side of it (case 184).
///
/// Returns where the words after derm's start (F-1 puts its route pairs
/// there).
pub(crate) fn place_gate_args(
    args: &mut Vec<String>,
    words_at: Option<usize>,
    harness: &str,
    gate: &[String],
) -> usize {
    let mut at = words_at.unwrap_or(0).min(args.len());
    if gate.is_empty() {
        return at;
    }
    if harness == "codex"
        && args
            .get(at)
            .is_some_and(|w| crate::run::tap::CODEX_SESSION_SUBCOMMANDS.contains(&w.as_str()))
    {
        at += 1;
    }
    args.splice(at..at, gate.iter().cloned());
    at + gate.len()
}

/// N-1 (d), review C-4: the folder Codex's `-C`/`--cd` names on the chat's
/// line, if any (Codex 0.167.2 `utils/cli/src/shared_options.rs:67`, `--cd`,
/// short `-C`), as written: relative to the chat's folder when not
/// absolute. The one Codex uses (fix round 2, review RR-3): the last before
/// `--`, since a subcommand's `-C` wins over the root's
/// (`apply_subcommand_overrides`, `shared_options.rs:205-207`) and one level
/// takes one ("cannot be used multiple times"; V by run); clap reads
/// `-C=DIR` as `DIR` (run). The values of `-c`, `-p` and the feature flags
/// are skipped, as `codex_mcp::scan_line` (Linux)
/// reads them.
pub(crate) fn codex_cd(args: &[String]) -> Option<String> {
    let mut cd = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => break,
            "-C" | "--cd" => {
                cd = args.get(i + 1).cloned();
                i += 1;
            }
            "-c" | "--config" | "-p" | "--profile" | "--enable" | "--disable" => i += 1,
            _ => {
                if let Some(v) = a.strip_prefix("--cd=").or_else(|| {
                    a.strip_prefix("-C")
                        .filter(|r| !r.is_empty())
                        .map(|r| r.strip_prefix('=').unwrap_or(r))
                }) {
                    cd = Some(v.to_string());
                }
            }
        }
        i += 1;
    }
    cd
}
/// G2b PA-8: MCP servers' OAuth sign-ins in Codex's own home, never the
/// keychain. Codex 0.167.2's default, `auto`, tries the keyring first
/// (`mcp_oauth_credentials_store`, `config/src/config_toml.rs:313`;
/// `OAuthCredentialsStoreMode`, `config/src/types.rs:150-163`: `file` is
/// `CODEX_HOME/.credentials.json`). A macOS account chat's keychain is
/// locked (PR-8), and its Codex home is closed to every other program.
pub(crate) const MACOS_PINS: &[&str] = &["-c", "mcp_oauth_credentials_store=\"file\""];

/// What a macOS account chat adds to Codex's line beside Linux's pins:
/// [`MACOS_PINS`], then PA-18's Code Mode pins
/// (`codex_words::CODE_MODE_PINS`, lane L-A's).
pub(crate) fn macos_pins() -> Vec<String> {
    MACOS_PINS
        .iter()
        .chain(super::codex_words::CODE_MODE_PINS)
        .map(|w| w.to_string())
        .collect()
}
