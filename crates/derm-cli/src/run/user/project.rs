//! A chat of an agent account inside its project (lane PA's;
//! `contracts/projects.md` section 2; plan step P2).
//!
//! Each project gets its own home, temp folder and runtime folder inside
//! every account (`/var/lib/derm/agents/<slug>/projects/<id>/{home,tmp,run}`),
//! and its chats write those and their own folders, not the account home.
//! So nothing a chat of project A writes is read or run by a chat of project
//! B (AI-1 across projects, P-C1), and Claude Code's teams, mailboxes and
//! inbox sockets are per project (N-2; N-1 needs PE's `crossSessionInbound`).
//!
//! The harness is found on `/usr/local/bin:/usr/bin:/bin` only, so it is a
//! root-owned install outside every home (`chat.rs` checks it), and the
//! variables go on `/usr/bin/env`'s argv after the helper, since `sudo`
//! passes none of `HOME`, `PATH` or `XDG_*` (`keep()`; contracts/projects.md
//! section 2.3).

use super::landlock::{makes_ptys, project_spec, setup, ProjectPaths, Spec};
use crate::project::ProjectId;
use derm_core::project::layout;

/// The `PATH` of every project chat: no home entry (section 2.3).
pub(crate) const PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// derm's gateway entry's server name (contracts/project-tools.md section 1).
pub(crate) const SERVER: &str = "derm_project";
/// The variables `derm-daemon project-mcp` reads (`computer_use/relay.rs`'s
/// rules, `contracts/project-tools.md` section 1): passed by name, never by
/// value, so no token lands in a config file.
const SERVER_VARS: &[&str] = &[
    "DERM_CHAT_TOKEN",
    "DERM_CHAT_TOKEN_FILE",
    "DERM_DAEMON_SOCKET",
];

/// What the chat route knows when it builds a project chat.
pub(crate) struct ProjectChat<'a> {
    /// `/var/lib/derm/agents/<slug>`.
    pub account_home: &'a str,
    pub project: &'a ProjectId,
    /// The chat's own folders (its project folder, any `--folder`).
    pub folders: &'a [String],
    /// The harness's id (`claude-code`, `codex`, `pi`, ...), for its sign-in
    /// store folder (section 2.3).
    pub harness: &'a str,
    /// The daemon bridge's folder, when the chat has one.
    pub bridge: Option<&'a str>,
    pub require_scopes: bool,
}

impl ProjectChat<'_> {
    fn dir(&self) -> String {
        layout::project_dir(self.account_home, self.project)
    }
    fn part(&self, part: &str) -> String {
        format!("{}/{part}", self.dir())
    }
}

/// The variables the chat's harness gets on `/usr/bin/env`'s argv after the
/// helper (`HOME`, `TMPDIR`, `XDG_RUNTIME_DIR`, `PATH`, and the harness's
/// own from section 2.3), in order. Paths only: a secret never goes on argv
/// (case 85). A Codex chat's `CODEX_HOME` is its own Codex home beside the
/// project home ([`codex_home`]; N-1 (d)), which the helper makes before the
/// harness starts (Codex 0.167.2 requires it to exist when set,
/// `utils/home-dir/src/lib.rs:13-60`); Claude Code's store folder, when
/// lane PB's switch is on, comes from PB's links at the helper.
pub(crate) fn project_env(c: &ProjectChat<'_>) -> Vec<(String, String)> {
    let mut env = vec![
        ("HOME".to_string(), c.part(layout::HOME)),
        ("TMPDIR".to_string(), c.part(layout::TMP)),
        ("XDG_RUNTIME_DIR".to_string(), c.part(layout::RUN)),
        ("PATH".to_string(), PATH.to_string()),
        // Box research BR-1: the account's login shell is
        // /usr/sbin/nologin, so a remote login as the account (Tailscale
        // SSH admitted one with no password, 22 Nov) gets no shell, and sudo
        // hands that shell on as SHELL. Claude Code takes SHELL when it is
        // bash or zsh, else it looks for one ("is not a valid bash/zsh path,
        // falling back to detection", 2.1.330 binary); Codex 0.167.2 reads
        // the passwd shell and falls back to bash on Linux
        // (`shell-command/src/shell_detect.rs:363-381`). The chat's own is
        // named here so every harness gets one.
        ("SHELL".to_string(), posix_shell().to_string()),
    ];
    match c.harness {
        // Box research BR-4: the account's Claude Code updated itself into
        // the home it shares and the next chat ran that copy. 2.1.322 turns
        // its background updater off for either name (its bundle's `vb`),
        // and claude.ai's connectors off by `ENABLE_CLAUDEAI_MCP_SERVERS`
        // (Tony, 22 Nov: `mcp-proxy.anthropic.com` stays closed for account
        // chats). The same values go in derm's `--settings` block, whose
        // `env` a project home's settings cannot override
        // (`claude_gate::block_for`).
        "claude-code" => env.extend(
            crate::run::claude_gate::ACCOUNT_ENV
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string())),
        ),
        // Pi 1.6.0's `PI_OFFLINE` skips its startup version check, the
        // package installs and updates its settings name, and the model
        // catalog refresh (`main.js:488-491`; `core/package-manager.js:
        // 53-58, 1129-1131`; `modes/interactive/interactive-mode.js:903`):
        // nothing is installed into the project home at a start. Pi updates
        // itself only by `pi update` (`package-manager-cli.js:248`).
        "pi" => env.push(("PI_OFFLINE".to_string(), "1".to_string())),
        _ => {}
    }
    if let Some(h) = codex_home(c) {
        env.push(("CODEX_HOME".to_string(), h));
    }
    if let Some(d) = claude_config(c) {
        env.push(("CLAUDE_CONFIG_DIR".to_string(), d));
    }
    env
}

/// N-1, decision (d) (wave A3): an account Codex chat's own Codex home,
/// `<account home>/projects/<id>/.codex` (`layout::codex_home`). With
/// `CODEX_HOME` unset Codex 0.167.2 used `<HOME>/.codex`, the project
/// home's, which the chat's tool commands write; Codex reads its user
/// `config.toml`, `.env` (into its own environment, `arg0/src/lib.rs:
/// 132-134, 272-306`) and `hooks.json` from there at each start and spawns
/// `notify` and MCP servers from it in the chat's own domain
/// (`auto_A3_n1.md`, Look out for 1 and 2). This folder is in the chat's
/// write rights and out of the tool domain's ([`tool_cover`]). `None` for
/// any other harness.
pub(crate) fn codex_home(c: &ProjectChat<'_>) -> Option<String> {
    (c.harness == "codex").then(|| layout::codex_home(c.account_home, c.project))
}

/// N-1 (d), review conditions C-6: the folders under Codex's home that the
/// tool domain keeps a read right to, and nothing more. `shell_snapshots`:
/// Codex writes the shell's snapshot there and the tool shell sources it
/// before each command (`core/src/shell_snapshot.rs:108, 320-325`;
/// `core/src/tools/runtimes/mod.rs:286-319`); without the read the snapshot
/// is skipped under bash and commands still run (review N1R-5, run).
/// `skills`: the person's skills, which the model may read through the
/// shell (I). `tmp/arg0-linux`: Codex's `apply_patch` links, first on its
/// `PATH` (`arg0/src/lib.rs:341-420`); probably not needed, since the
/// execute check is on the link's target (I, review N1R-5), and harmless.
pub(crate) const CODEX_TOOL_READS: &[&str] = &["shell_snapshots", "skills", "tmp/arg0-linux"];

/// 0.2.1 (home collision research, option 1 (b)): an account Claude Code
/// chat's own config folder, `<account home>/projects/<id>/.claude`
/// (`layout::claude_config_dir`), its `CLAUDE_CONFIG_DIR`. With the variable
/// unset Claude Code 2.1.322 used `<HOME>/.claude` (its `Be()`), the
/// project home's, which the chat's tool commands write, and read its user
/// settings, its organization's copy (`remote-settings.json`) and
/// `.claude.json` from there at each start (VM runs r-20261215-0854 to
/// 1029). With it set, Claude Code reads and writes those in that folder
/// alone (run here with the pinned binary: nothing was written under HOME;
/// `.claude.json` and `.config.json` there too, its `ne()` and `Q_()`). Its
/// sign-in stays where `CLAUDE_SECURESTORAGE_CONFIG_DIR` puts it
/// (`agents/harness.rs`). In the chat's write rights and out of the tool
/// domain's ([`tool_cover`]), as Codex's home is (N-1 (d)). `None` for any
/// other harness.
pub(crate) fn claude_config(c: &ProjectChat<'_>) -> Option<String> {
    (c.harness == "claude-code").then(|| layout::claude_config_dir(c.account_home, c.project))
}

/// 0.2.1: the one folder under Claude Code's config folder the tool domain
/// keeps a read of. Claude Code 2.1.322 writes the shell's snapshot there
/// and each Bash command, which runs in the tool domain, starts with
/// `source <snapshot> 2>/dev/null || true` (its `buildExecCommand`, read in
/// the binary), so without the read a command still runs, with no aliases
/// or functions from the snapshot. `session-env` needs no read: Claude Code
/// reads those files itself and puts their text into the command (`Hps`,
/// read in the binary).
pub(crate) const CLAUDE_TOOL_READS: &[&str] = &["shell-snapshots"];

/// What the tool shell keeps from a chat's tool commands (call 1a; N-1 (d)).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ToolCover {
    /// Folders the tool domain loses whole: the sign-in store, and in a
    /// Codex chat its Codex home.
    pub hides: Vec<String>,
    /// Folders under a hidden one the tool domain may still read.
    pub reads: Vec<String>,
}

/// [`ToolCover`] for this chat: empty when its harness has no tool shell
/// route or no sign-in store.
pub(crate) fn tool_cover(c: &ProjectChat<'_>) -> ToolCover {
    let mut t = ToolCover::default();
    if !(tool_shell_route(c.harness) && layout::SIGNIN_HARNESSES.contains(&c.harness)) {
        return t;
    }
    t.hides
        .push(crate::agents::signin::store_dir(c.account_home, c.harness));
    if let Some(h) = codex_home(c) {
        t.reads = CODEX_TOOL_READS
            .iter()
            .map(|r| format!("{h}/{r}"))
            .collect();
        t.hides.push(h);
    }
    if let Some(d) = claude_config(c) {
        t.reads = CLAUDE_TOOL_READS
            .iter()
            .map(|r| format!("{d}/{r}"))
            .collect();
        t.hides.push(d);
    }
    t
}

/// bash when the machine has it at /bin/bash, else /bin/sh (box research
/// BR-1).
fn posix_shell() -> &'static str {
    if std::path::Path::new("/bin/bash").is_file() {
        "/bin/bash"
    } else {
        "/bin/sh"
    }
}

/// The folders a chat of this project writes besides its own: its project's
/// home, temp and runtime folders, its harness's sign-in store folder when
/// it has one (section 2.2), and a Codex chat's own Codex home (N-1 (d)).
pub(crate) fn project_writable(c: &ProjectChat<'_>) -> Vec<String> {
    let mut w = vec![
        c.part(layout::HOME),
        c.part(layout::TMP),
        c.part(layout::RUN),
    ];
    if layout::SIGNIN_HARNESSES.contains(&c.harness) {
        w.push(layout::signin_dir(c.account_home, c.harness));
    }
    w.extend(codex_home(c));
    w.extend(claude_config(c));
    w
}

/// The chat's Landlock spec (section 2.2, the "Domain right" column).
pub(crate) fn project_chat_spec(c: &ProjectChat<'_>) -> Spec {
    let writable = project_writable(c);
    project_spec(&ProjectPaths {
        folders: c.folders,
        writable: &writable,
        bridge: c.bridge,
        path: PATH,
        pts: makes_ptys(c.harness),
        require_scopes: c.require_scopes,
    })
}

/// What the helper makes for this chat before its domain: the project's
/// folders, the sign-in links, and `derm_project` in the harness's own
/// config when the file is not there yet (`entry`).
pub(crate) fn project_setup(c: &ProjectChat<'_>, entry: Option<setup::File>) -> setup::Setup {
    setup::Setup {
        account_home: c.account_home.to_string(),
        project: c.project.as_str().to_string(),
        harness: c.harness.to_string(),
        files: entry.into_iter().collect(),
        pi_shell: None,
        pi_dir: None,
    }
}

/// Call F-5 (a′): a new name for a Pi chat's own agent folder,
/// `<account home>/pi-chats/<32 hex>` (`layout::pi_chat_dir`).
pub(crate) fn new_pi_chat_dir(account_home: &str) -> String {
    layout::pi_chat_dir(account_home, &uuid::Uuid::new_v4().simple().to_string())
}

/// Fix round 1, R-3: the chat's mount layer goes into its spec, and for a
/// Pi chat, in the same place and in this order, its settings' `shellPath`
/// (the tool shell, request PG-4) and its own agent folder (call F-5 (a′),
/// [`grant_pi_chat`]), which must come after the layer so the tool domain
/// loses it. `wrap` calls this; nothing else sets `spec.mount` for a chat.
pub(crate) fn with_layer(
    spec: &mut Spec,
    layer: Option<crate::run::mount::Layer>,
    harness: &str,
    account_home: &str,
) {
    if harness == "pi" {
        let tool_dir = layer.as_ref().and_then(crate::run::mount::Layer::tool_dir);
        if let (Some(dir), Some(s)) = (tool_dir, spec.setup.as_mut()) {
            s.pi_shell = Some(format!("{dir}/bash"));
        }
    }
    spec.mount = layer;
    if harness == "pi" {
        let dir = new_pi_chat_dir(account_home);
        grant_pi_chat(spec, &dir);
    }
}

/// Call F-5 (a′): `dir`, a Pi chat's own agent folder, goes into the chat's
/// write rights by its exact path, into the helper's setup (which makes it
/// before the domain and removes it at the chat's end), and, where the
/// chat's layer has a tool shell, into the paths the tool domain loses.
pub(crate) fn grant_pi_chat(spec: &mut Spec, dir: &str) {
    spec.write.push(dir.to_string());
    spec.write.sort();
    spec.write.dedup();
    if let Some(s) = spec.setup.as_mut() {
        s.pi_dir = Some(dir.to_string());
    }
    // Landlock gives a path the union of the rules above it, and the tool
    // stage drops rules by exact path (`mount::stages`): the folder sits
    // under no rule path of the chat's (not the account home, not the
    // project's folders), so dropping its own rule takes it from the tool
    // domain whole. Only a layer with a tool shell has a tool domain.
    if let Some(l) = spec.mount.as_mut() {
        if !l.tool_hides.is_empty() && !l.tool_hides.iter().any(|h| h == dir) {
            l.tool_hides.push(dir.to_string());
        }
    }
}

/// derm's gateway entry for `harness`, as the harness's own user config
/// file under the project home would hold it alone. The shapes are the ones
/// `derm connect`'s renderer writes for these three presets
/// (`connect/render.rs`; recorded from each harness's own `mcp add` in
/// `connect/fixtures/recorded/`: `claude-1-after.json`, `codex-1-after.toml`,
/// `pi-1-after.json`). The renderer is private to `connect/`, which is no
/// lane's here; request PA-3 asks integration to open it so this calls it.
/// `daemon` is `derm-daemon`'s absolute path, a root-owned copy (case 227).
/// `None` for any other harness, or a path that is not plain.
pub(crate) fn gateway_entry(harness: &str, daemon: &str) -> Option<setup::File> {
    use serde_json::{json, Map, Value};
    if !daemon.starts_with('/')
        || daemon.contains('$')
        || daemon.contains('"')
        || daemon.contains('\\')
        || daemon.chars().any(char::is_control)
    {
        return None;
    }
    let refs = || {
        let mut m = Map::new();
        for v in SERVER_VARS {
            m.insert(v.to_string(), Value::String(format!("${{{v}}}")));
        }
        Value::Object(m)
    };
    let json_file = |rel: &str, entry: Value, newline: bool| {
        let mut t = serde_json::to_string_pretty(&json!({"mcpServers": {SERVER: entry}})).ok()?;
        if newline {
            t.push('\n');
        }
        Some(setup::File {
            rel: rel.to_string(),
            text: t,
        })
    };
    match harness {
        // presets/claude-code.json: `~/.claude.json`, `mcpServers`, `type`
        // first, `envRef` `${VAR}`, no trailing newline.
        "claude-code" => json_file(
            ".claude.json",
            json!({"type": "stdio", "command": daemon, "args": ["project-mcp"], "env": refs()}),
            false,
        ),
        // presets/codex.json: `~/.codex/config.toml`, `[mcp_servers.<name>]`;
        // variables by name only (`env_vars`), since Codex has no `${VAR}`.
        "codex" => {
            let names: Vec<String> = SERVER_VARS.iter().map(|v| format!("\"{v}\"")).collect();
            Some(setup::File {
                rel: ".codex/config.toml".to_string(),
                text: format!(
                    "[mcp_servers.{SERVER}]\ncommand = \"{daemon}\"\nargs = [\"project-mcp\"]\nenv_vars = [{}]\n",
                    names.join(", ")
                ),
            })
        }
        // presets/pi.json: `~/.pi/agent/mcp.json`, `mcpServers`, `exposure`.
        "pi" => json_file(
            ".pi/agent/mcp.json",
            json!({"command": daemon, "args": ["project-mcp"], "env": refs(), "exposure": "direct"}),
            true,
        ),
        _ => None,
    }
}

/// 0.2.1 (home collision research, option 1 (a), R3-L2): derm's gateway
/// entry for an account Claude Code chat, as one word of its line:
/// `--mcp-config=<json>`, the JSON `gateway_entry` writes, on one line. With
/// `--strict-mcp-config` it is the chat's only MCP server. Inline, never a
/// file a tool command could write between two starts. The `=` form:
/// Claude Code 2.1.322 takes `--mcp-config <configs...>` as a list
/// (`claude --help`), and run here a bare `--mcp-config <json>` also took
/// the next word ("MCP config file not found: .../hiprompt") while the `=`
/// form took one. Claude Code expands the entry's `${VAR}` references in an
/// inline config too (run here). It names variables, not their values, so
/// argv holds no secret (case 85). `None` with no root-owned `derm-daemon`.
pub(crate) fn claude_mcp_config(daemon: Option<&str>) -> Option<String> {
    let file = gateway_entry("claude-code", daemon?)?;
    let v: serde_json::Value = serde_json::from_str(&file.text).ok()?;
    Some(format!("--mcp-config={}", serde_json::to_string(&v).ok()?))
}

/// Where an agent account's Pi chat reads derm's Pi package from (request
/// PA-2): a root-owned copy outside every home, which no chat can change.
/// Pi loads a folder named by `-e` as a package, for that run only (Pi 1.6.0
/// `dist/main.js:636`, `core/resource-loader.js:386`,
/// `core/package-manager.js:790-802`), so nothing is written into the
/// project home, where the chat could take it out again.
pub(crate) const PI_PACKAGE: &str = "/usr/local/lib/derm/derm-pi";

/// Node's module compile cache off (`NODE_DISABLE_COMPILE_CACHE`, Node 22's
/// `module.enableCompileCache` docs; run on 22.23.5).
const NODE_CACHE_OFF: (&str, &str) = ("NODE_DISABLE_COMPILE_CACHE", "1");
/// Node looks for a module that is in no folder above the file that asks for
/// it in the home too (`$HOME/.node_modules`), and an account chat's home is
/// the project's. With this word it does not (Node 22.19, 24, 25 and 26, run).
/// It is for Pi's own node: `mount::tool_command` takes it from a command's.
pub(crate) const NODE_HOME_OFF: (&str, &str) = ("NODE_OPTIONS", "--no-global-search-paths");

/// F4R-4 (P fix 4's review): ws's two optional native helpers, which Pi
/// 1.6.0's bundle asks for through `createRequire` only when these are unset
/// (`if(!process.env.WS_NO_BUFFER_UTIL)try{...__require("bufferutil")`,
/// `else if(!process.env.WS_NO_UTF_8_VALIDATE)try{...__require(
/// "utf-8-validate")`, `dist/bundle/chunks/chunk-EEBRZED2.js`, read), so a
/// module a chat puts in the project home's `.node_modules` during a chat
/// never loads into Pi when a provider that uses ws loads later.
const WS_OFF: [(&str, &str); 2] = [("WS_NO_BUFFER_UTIL", "1"), ("WS_NO_UTF_8_VALIDATE", "1")];

/// Codex's key for a hook from its session flags (`-c`): the synthetic
/// layer path (Codex 0.167.2 `hooks/src/engine/discovery.rs:472`, resolved
/// against `/` by `utils/absolute-path/src/lib.rs:46-57`) and the event,
/// group and handler (`hooks/src/lib.rs:125-135`).
const CODEX_FLAGS_KEY: &str = "/<session-flags>/config.toml";

/// How derm's gate reaches an agent account's chat (request PA-2): words
/// for the harness's command line, variables for it, and whether the gate
/// is there and blocks a call when it fails (`run.start`'s `gate.expected`,
/// `boundary::probe::gate_holds`'s meaning).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Gate {
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub expected: bool,
    /// For `run.start`: `session-flags`, `policy-file`, `cli-package`,
    /// `settings` or `none`.
    pub how: &'static str,
    /// The start line.
    pub line: String,
}

/// derm's gate for an agent account's chat of `harness`. The project home
/// is the chat's to write, so a registration there could be taken out by
/// the chat between two starts; derm puts its gate on the harness's own
/// command line instead, which the chat cannot edit. `derm` is the
/// root-owned derm the helper runs (case 227). `pi_package` is a checked
/// root-owned copy of derm's Pi package, when there is one. `bridge` is the
/// chat's bridge folder, which Codex's hooks name in their own arguments.
pub(crate) fn harness_gate(
    harness: &str,
    derm: &str,
    pi_package: Option<&str>,
    bridge: Option<&str>,
) -> Gate {
    let mut g = harness_gate_only(harness, derm, pi_package, bridge);
    if harness == "codex" {
        // Box research BR-4's Codex half: Codex 0.167.2 checks for a new
        // release at start and writes `$CODEX_HOME/version.json`, the
        // project home's (`tui/src/updates.rs:27-48`,
        // `updates_cache.rs:20-22`; the chat's own Codex home since N-1 (d)),
        // then offers to run the update; off by
        // its own key on its command line, beside derm's hooks, so the
        // project home's `config.toml` cannot turn it on
        // (`config_toml.rs:533`, `core/src/config/mod.rs:4316`).
        g.args.extend([
            "-c".to_string(),
            "check_for_update_on_startup=false".to_string(),
        ]);
        // BT2-3, Tony's call (P fix 6): no plugins and no apps. Codex
        // 0.167.2 turns `plugins` on by default and, at each start,
        // refetches the plugin catalog into `$CODEX_HOME` and installs every
        // plugin the ChatGPT account has installed (`core-plugins/src/
        // manager.rs:2900-3030`, all under `plugins_enabled`, which is the
        // feature, `core/src/config/mod.rs:1831`): code and MCP servers
        // chosen in a browser, not in the project. Off, plugin hooks and
        // plugin MCP servers go too (`ext/mcp/src/plugin.rs:458-462`,
        // `core/src/mcp.rs:323`); the chat's own `mcp_servers` stay
        // (`core/src/config/mod.rs:1922-1927`). `apps` (default on,
        // `features/src/lib.rs:1663-1666`) adds the hosted `codex_apps`
        // server, the account's connectors (`ext/mcp/src/lib.rs:44-55`;
        // review F6R-4), as Claude Code's claude.ai connectors, which these
        // chats turn off. A workspace's feature pin wins over both with no
        // word (`core/src/config/managed_features.rs:176-191`; review
        // F6R-2); a tool such a pin brings still meets derm's gate.
        g.args.extend([
            "-c".to_string(),
            "features.plugins=false".to_string(),
            "-c".to_string(),
            "features.apps=false".to_string(),
        ]);
        g.line.push_str(
            "; Codex loads no plugins or apps in this chat (features.plugins and features.apps off, unless a workspace pins them on): its tools are derm's and the project's, not the ChatGPT account's",
        );
        // F-1 fix round 4, review RR3-3: `skill_mcp_dependency_install`
        // (stable, on by default, `features/src/lib.rs:1980-1985` at
        // `rust-v0.167.2`) has Codex, for a skill the person mentions, write
        // the MCP servers the skill's `agents/openai.yaml` declares into
        // `$CODEX_HOME/config.toml` itself and start them at once
        // (`core/src/mcp_skill_dependencies.rs:40-243`): not an
        // `apply_patch`, so derm's gate never sees it, and not routed. A
        // project skill sits in `.agents/skills` between the root and the
        // folder (`ext/skills/src/host_roots.rs:216-240`), which commands
        // write. The pin is the key Codex's own `features list` reads (V by
        // run, `rr3_3_the_real_codex_…`); a workspace pin wins, as above.
        g.args.extend([
            "-c".to_string(),
            "features.skill_mcp_dependency_install=false".to_string(),
        ]);
        g.line.push_str(
            "; Codex installs no MCP server a skill declares (features.skill_mcp_dependency_install off, unless a workspace pins it on)",
        );
    }
    g
}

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
    if let Some(entry) = daemon.and_then(|d| gateway_entry("codex", d).map(|_| d)) {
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

fn harness_gate_only(
    harness: &str,
    derm: &str,
    pi_package: Option<&str>,
    bridge: Option<&str>,
) -> Gate {
    match harness {
        // Claude Code's gate is derm run's own `--settings` registration,
        // whatever HOME is (`run/claude_gate.rs`); `gate.expected` comes
        // from it.
        //
        // 0.2.1 (home collision research, option 1 (a)): its line also
        // turns off every settings file a chat could write and every MCP
        // server but derm's. `--setting-sources=` (the empty list) leaves
        // Claude Code 2.1.322 its flag and policy scopes alone (`cVn("")`,
        // then `Uo()` adds `flagSettings` and `policySettings`, read in the
        // binary; review M2), so derm's `--settings` block still counts, and
        // no user, project or local file, and none of their hooks,
        // `apiKeyHelper`, `env`, `permissions` or skills, is read (run here
        // and through derm, research note 5.1). `--strict-mcp-config` drops
        // `.mcp.json` and `.claude.json` servers; derm's own comes inline
        // (`claude_mcp_config`). Not `--restricted`, which also removes Bash
        // (`claude --help`). Each word is whole in itself, so a flag of the
        // person's that takes a value cannot take one (C41 review, F-1).
        "claude-code" => Gate {
            args: vec![
                crate::agents::SETTING_SOURCES_NONE.to_string(),
                "--strict-mcp-config".to_string(),
            ],
            how: "settings",
            ..Gate::default()
        },
        "codex" => match codex_gate_args(derm, bridge) {
            Some(args) => Gate {
                args,
                env: Vec::new(),
                // Codex lets a call through when its hook fails or times out
                // (case 70; preset `failMode: open`), so the gate is there
                // but is not one that holds.
                expected: false,
                how: derm_core::policy::GATE_ROUTE_SESSION_FLAGS,
                // F4R-5, Tony's call (P fix 6): a Business, Edu or
                // Enterprise workspace's `allow_managed_hooks_only` drops a
                // session-flags hook with no word (`hooks/src/engine/
                // discovery.rs:113-115`), and a `hooks` pin wins over derm's
                // `features.hooks=true` the same way (`core/src/config/
                // managed_features.rs:176-191`, review F6R-2); the daemon's
                // `no_gate_record` watches these chats, where tapped, for a
                // call with no gate decision.
                line: "derm run: derm's gate reaches Codex on its own command line (-c hooks, trusted there), which the chat cannot edit; Codex lets a call through when the hook fails or times out (case 70), and drops the gate under a workspace's managed-hooks-only rule or hooks pin: with the tap on, the daemon flags each call it sees come back with no gate decision".into(),
            },
            None => Gate {
                how: "none",
                line: format!("derm run: no derm gate for this Codex chat: {derm} is not a plain path"),
                ..Gate::default()
            },
        },
        "pi" => match pi_package {
            Some(pkg) => Gate {
                args: vec!["-e".into(), pkg.to_string()],
                // Security review PI-S1: Pi 1.6.0 loads the package's
                // `.ts` through jiti with its file cache on (loader.js:503-
                // 507 names only `moduleCache: false`; jiti 2.7.0 takes
                // `fsCache` from JITI_FS_CACHE, default true), in
                // `os.tmpdir()/jiti`, the chat's own TMPDIR. A cached file is
                // taken when its name and last line match, both computable
                // from the readable source, so one write there would replace
                // the gate for the project's next Pi chat. Off.
                // P box test, Look out for 34: Node's compile cache, which Pi
                // 1.6.0 turns on (`dist/bundle/cli.js:4`) in the same TMPDIR
                // and the next chat reads, off too.
                env: vec![
                    ("JITI_FS_CACHE".into(), "false".into()),
                    (NODE_CACHE_OFF.0.into(), NODE_CACHE_OFF.1.into()),
                    (NODE_HOME_OFF.0.into(), NODE_HOME_OFF.1.into()),
                    (WS_OFF[0].0.into(), WS_OFF[0].1.into()),
                    (WS_OFF[1].0.into(), WS_OFF[1].1.into()),
                ],
                expected: true,
                how: "cli-package",
                line: format!("derm run: derm's gate reaches Pi from {pkg} on its own command line (-e), which the chat cannot edit"),
            },
            None => Gate {
                how: "none",
                env: vec![
                    (NODE_CACHE_OFF.0.into(), NODE_CACHE_OFF.1.into()),
                    (NODE_HOME_OFF.0.into(), NODE_HOME_OFF.1.into()),
                    (WS_OFF[0].0.into(), WS_OFF[0].1.into()),
                    (WS_OFF[1].0.into(), WS_OFF[1].1.into()),
                ],
                line: format!("derm run: NO DERM GATE for this Pi chat: Pi reads derm's package from a root-owned copy at {PI_PACKAGE} on an agent account, and there is none (sudo install -d -o root -g root -m 0755 {PI_PACKAGE} && sudo cp -r <derm>/packages/derm-pi/. {PI_PACKAGE}/); its calls run ungated"),
                ..Gate::default()
            },
        },
        _ => Gate {
            how: "none",
            line: format!("derm run: derm writes no gate for {harness} on an agent account; its calls run ungated by derm"),
            ..Gate::default()
        },
    }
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

/// G4: the text of Codex's `requirements.toml` for an account's chats that a
/// program drives. Codex takes these hooks as managed: on whatever a
/// setting says, with no trust to give (`append_managed_requirement_handlers`,
/// `hooks/src/engine/discovery.rs`), and a feature pinned here holds over
/// every config (`normalize_candidate`, `core/src/config/managed_features.rs`,
/// both at `rust-v0.167.2`).
pub(crate) fn codex_policy(derm: &str, gate: &str) -> Option<String> {
    // C50: only these hooks run, none of the driver's, the project's or a
    // plugin's (`hooks/src/engine/discovery.rs:113-115, 251`).
    let mut t = String::from("allow_managed_hooks_only = true\n\n[features]\nhooks = true\n");
    for off in ["plugins", "apps", "skill_mcp_dependency_install"] {
        t.push_str(&format!("{off} = false\n"));
    }
    t.push_str("\n[hooks]\nmanaged_dir = \"/etc/codex\"\n");
    for (event, _, line, timeout) in codex_hook_lines(derm, Some(["--layer", gate]))? {
        let line = toml_edit::Value::from(line);
        t.push_str(&format!(
            "\n[[hooks.{event}]]\nmatcher = \"*\"\n\n[[hooks.{event}.hooks]]\ntype = \"command\"\ncommand = {line}\ntimeout = {timeout}\n"
        ));
    }
    Some(t)
}

/// G4: derm's gate in a chat whose hooks are in root's policy file, bound
/// over `over`: one gate, so none of derm's hooks on the line. Codex's other
/// pins stay there.
pub(crate) fn from_policy_file(gate: &mut Gate, over: &str) {
    if let Some(i) = gate.args.iter().position(|w| w.starts_with("hooks=")) {
        gate.args.drain(i - 1..=i);
    }
    gate.how = derm_core::policy::GATE_ROUTE_POLICY_FILE;
    gate.line = format!("derm run: derm's gate reaches this chat from root's policy file, read-only at {over} in this chat alone");
}

/// Lane PG, call 1a: the harnesses whose tool commands derm's tool shell can
/// take, read at the versions in use: Claude Code 2.1.322 runs each Bash
/// command, hook and stdio MCP server through `CLAUDE_CODE_SHELL_PREFIX`
/// (its binary: `$Hn` and `Gwe` for commands and hooks; the MCP connect
/// spawns the prefix whole, P2B-2);
/// Codex 0.167.2 runs every command and hook with the `bash` it finds on
/// `PATH` when the account's login shell is not one (`shell_detect.rs:205-
/// 247`). Pi 1.6.0's `shellPath` (`core/settings-manager.js`) is not wired.
/// Pi's route (request PG-4, P2 integration) is its `shellPath` setting,
/// which `landlock::setup::pi_agent_dir` writes into the chat's own agent
/// folder.
pub(crate) fn tool_shell_route(harness: &str) -> bool {
    matches!(harness, "claude-code" | "codex" | "pi")
}

/// The variables that send `harness`'s tool commands through the tool
/// shell in `dir` (call 1a): Claude Code's prefix (`<dir>/prefix`, one
/// program that takes one command string: Claude Code 2.1.322 spawns a
/// stdio MCP server as the prefix whole, P2B-2, and runs a Bash command or
/// hook as `'<prefix>' '<command>'` when the prefix has no " -", `Gwe`),
/// Codex's `bash` first on `PATH`. For each of them `PATH` is `dir` and the
/// links to root's programs beside it (`mount::link_programs`), and none of
/// root's folders: what the harness itself starts by name goes through
/// derm's entry too, and a name with no link is not found. An entry gives
/// what it starts root's folders back (`mount::roots_path`). Applied over
/// [`project_env`]'s.
pub(crate) fn tool_shell_env(harness: &str, dir: &str, env: &mut Vec<(String, String)>) {
    if tool_shell_route(harness) {
        env.retain(|(k, _)| k != "PATH");
        let names = crate::run::mount::names_beside(dir);
        env.push(("PATH".into(), format!("{dir}:{names}")));
    }
    if harness == "claude-code" {
        // 0.2.1, review round 1, H-1 (research section 11, fix (iii)):
        // Claude Code 2.1.322 runs its shell snapshot (`bash -c -l`,
        // which sources `HOME/.bashrc` and the login profile), its env
        // probe (`bash -c env`) and each command's outer shell as its own
        // children, outside the prefix, with `CLAUDE_CODE_SHELL`, else
        // `SHELL`, as the shell (offsets 296558667, 296560574,
        // 291100714). Both name the tool shell's `bash` entry
        // (`mount::Role::Shell`: the tool domain, then `/bin/bash` with
        // the same words; run with strace), so a start-up file the chat
        // wrote runs where the store is hidden.
        let shell = format!("{dir}/bash");
        env.retain(|(k, _)| {
            !matches!(
                k.as_str(),
                "CLAUDE_CODE_SHELL_PREFIX" | "SHELL" | "CLAUDE_CODE_SHELL"
            )
        });
        env.push((
            "CLAUDE_CODE_SHELL_PREFIX".into(),
            format!("{dir}/{}", crate::run::mount::PREFIX),
        ));
        env.push(("SHELL".into(), shell.clone()));
        env.push(("CLAUDE_CODE_SHELL".into(), shell));
    }
}

/// 0.2.1, review rounds 2 and 3: an account Claude Code or Codex chat
/// needs derm's tool shell. Claude Code's shell is its `bash` entry
/// (`SHELL`, `CLAUDE_CODE_SHELL`, [`tool_shell_env`]); Codex's is the `bash`
/// it finds first on `PATH`, the entry too ([`tool_shell_env`],
/// `Layer::for_codex`). Each runs a shell snapshot that sources HOME's
/// start-up files (H-1, research section 11; Codex 0.167.2
/// `core/src/shell_snapshot.rs:587-602`, `shell-command/src/startup.rs:
/// 22-26`, M-2), so with the entry that runs where the store is hidden.
/// With no usable bubblewrap there is no mount layer and no entry, and the
/// chat would run that snapshot, and every command, in its own domain,
/// where the store is readable. Such a chat does not start. Pi 1.6.0 runs
/// `bash -c`, which reads no start-up file, and has no snapshot
/// (`dist/utils/shell.js:17-18, 111-119`): its chats are unchanged here.
pub(crate) fn account_shell_refusal(harness: &str, tool_dir: Option<&str>) -> Result<(), String> {
    let name = match harness {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        _ => return Ok(()),
    };
    if tool_dir.is_none() {
        return Err(format!("an agent account's {name} chat runs its shell, and the start-up files a chat can write, through derm's tool shell, which needs a usable bubblewrap (see the line above); without it they would run where the account's sign-in can be read, so the chat does not start"));
    }
    Ok(())
}

/// Review B-2 (G4): a driven Codex chat's `SHELL` is derm's hook shell in the
/// tool folder `dir` (`mount::HOOK_SHELL`). Codex picks a command's shell from
/// the password file, not from `SHELL` (`shell-command/src/shell_detect.rs:62`).
pub(crate) fn hook_shell_env(dir: &str, env: &mut Vec<(String, String)>) {
    env.retain(|(k, _)| k != "SHELL");
    env.push((
        "SHELL".into(),
        format!("{dir}/{}", crate::run::mount::HOOK_SHELL),
    ));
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

/// `PI_PACKAGE` when it is derm's Pi package and only root can change it:
/// the folder and every folder above it root's and not group- or
/// world-writable, and every entry under it the same, no link among them
/// (at most 2,000 entries, 8 levels), with a `package.json` named
/// `@aetiusgular/derm-pi`.
pub(crate) fn pi_package(dir: &str) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let root = std::path::Path::new(dir);
    let closed = |p: &std::path::Path| -> Result<std::fs::Metadata, String> {
        let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is a link, not root's, or others may write it",
                p.display()
            ));
        }
        Ok(m)
    };
    for p in root.ancestors() {
        closed(p)?;
    }
    let mut seen = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let e = e.map_err(|e| format!("{}: {e}", d.display()))?;
            seen += 1;
            if seen > 2_000 {
                return Err(format!("{dir} holds more than 2,000 entries"));
            }
            let m = closed(&e.path())?;
            if m.is_dir() {
                if depth >= 8 {
                    return Err(format!("{dir} is more than 8 folders deep"));
                }
                stack.push((e.path(), depth + 1));
            } else if !m.is_file() {
                return Err(format!("{} is not a file or a folder", e.path().display()));
            }
        }
    }
    let text = std::fs::read_to_string(root.join("package.json"))
        .map_err(|e| format!("{dir}/package.json: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{dir}/package.json: {e}"))?;
    if v.get("name").and_then(serde_json::Value::as_str) != Some("@aetiusgular/derm-pi") {
        return Err(format!("{dir}/package.json is not derm's Pi package"));
    }
    Ok(dir.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "/var/lib/derm/agents/max";

    fn chat<'a>(id: &'a ProjectId, f: &'a [String], h: &'a str) -> ProjectChat<'a> {
        ProjectChat {
            account_home: ACCOUNT,
            project: id,
            folders: f,
            harness: h,
            bridge: Some("/run/derm-agent/1000/c-x"),
            require_scopes: true,
        }
    }

    /// Fix round 1, R-3 (red first): `wrap`'s Pi step goes through
    /// `with_layer`, which sets the layer, the Pi settings' `shellPath` (the
    /// tool shell) and the chat's own agent folder together, the folder after
    /// the layer, so the tool domain loses it. Before, `wrap` did this inline
    /// and removing or reordering its lines left every test green (the
    /// review ran it). Without a layer a Pi chat still gets its folder; any
    /// other harness gets none.
    #[test]
    fn r3_a_pi_chats_layer_shell_and_agent_folder_are_set_in_one_place() {
        use crate::run::mount::{project_layer, stages, ProjectLayer};
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let layer_for = |h: &str| {
            project_layer(
                "/usr/bin/bwrap",
                &ProjectLayer {
                    account_home: ACCOUNT,
                    project_dir: &layout::project_dir(ACCOUNT, &id),
                    tool_hides: vec![layout::signin_dir(ACCOUNT, h)],
                    tool_reads: Vec::new(),
                },
            )
        };
        let pc = chat(&id, &f, "pi");
        let layer = layer_for("pi");
        let tool_dir = layer.tool_dir().expect("a tool shell");
        let mut spec = project_chat_spec(&pc);
        spec.setup = Some(project_setup(&pc, None));
        with_layer(&mut spec, Some(layer), "pi", ACCOUNT);
        let s = spec.setup.clone().unwrap();
        assert_eq!(s.pi_shell, Some(format!("{tool_dir}/bash")));
        let dir = s.pi_dir.expect("a Pi chat's own agent folder");
        assert!(dir.starts_with(&format!("{ACCOUNT}/pi-chats/")), "{dir}");
        assert!(spec.write.contains(&dir), "{:?}", spec.write);
        let l = spec.mount.clone().expect("the layer");
        assert!(l.tool_hides.contains(&dir), "{:?}", l.tool_hides);
        let tool = stages(&spec, &l).unwrap().tool.expect("a tool stage");
        for v in [&tool.read, &tool.exec, &tool.write, &tool.unix] {
            assert!(
                !v.iter()
                    .any(|p| p.starts_with(&dir) || dir.starts_with(&format!("{p}/"))),
                "{v:?}"
            );
        }
        // No layer: the folder, no shell.
        let mut bare = project_chat_spec(&pc);
        bare.setup = Some(project_setup(&pc, None));
        with_layer(&mut bare, None, "pi", ACCOUNT);
        let s = bare.setup.clone().unwrap();
        assert!(bare.mount.is_none() && s.pi_shell.is_none());
        assert!(bare.write.contains(s.pi_dir.as_ref().expect("a folder")));
        // Another harness: the layer only.
        let cc = chat(&id, &f, "claude-code");
        let mut other = project_chat_spec(&cc);
        other.setup = Some(project_setup(&cc, None));
        with_layer(
            &mut other,
            Some(layer_for("claude-code")),
            "claude-code",
            ACCOUNT,
        );
        let s = other.setup.clone().unwrap();
        assert!(s.pi_dir.is_none() && s.pi_shell.is_none());
        assert!(other.mount.is_some());
    }

    /// Call F-5 (a′) (red first; P2R-4's rest): a Pi chat's own agent
    /// folder is `<account home>/pi-chats/<32 hex>`, outside its project's
    /// folders; the chat's spec writes it by its exact path and the helper
    /// is told to make it, and the tool domain (`mount::stages`) loses it,
    /// while the chat's own domain keeps it. Without a tool shell the layer
    /// hides nothing new. Landlock gives a path the union of the rules
    /// above it, and the tool stage drops rules by exact path
    /// (`mount/mod.rs` `stages`), so the folder must sit under no rule path
    /// the tool domain keeps, which `run/` was.
    #[test]
    fn f5_a_pi_chats_agent_folder_is_in_its_write_rights_and_out_of_its_tools() {
        use crate::run::mount::{project_layer, stages, ProjectLayer};
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let pc = chat(&id, &f, "pi");
        let layer_with = |hides: Vec<String>| {
            project_layer(
                "/usr/bin/bwrap",
                &ProjectLayer {
                    account_home: ACCOUNT,
                    project_dir: &layout::project_dir(ACCOUNT, &id),
                    tool_hides: hides,
                    tool_reads: Vec::new(),
                },
            )
        };
        let dir = new_pi_chat_dir(ACCOUNT);
        let name = dir
            .strip_prefix(&format!("{ACCOUNT}/pi-chats/"))
            .expect("under the account's pi-chats");
        assert!(
            name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit()),
            "{dir}"
        );
        assert_ne!(new_pi_chat_dir(ACCOUNT), dir, "a new name per chat");
        assert!(!dir.starts_with(&layout::project_dir(ACCOUNT, &id)));

        let mut spec = project_chat_spec(&pc);
        spec.setup = Some(project_setup(&pc, None));
        spec.mount = Some(layer_with(vec![layout::signin_dir(ACCOUNT, "pi")]));
        grant_pi_chat(&mut spec, &dir);
        assert!(spec.write.contains(&dir), "{:?}", spec.write);
        assert!(!spec.unix.contains(&dir), "{:?}", spec.unix);
        assert_eq!(
            spec.setup.as_ref().and_then(|s| s.pi_dir.as_deref()),
            Some(dir.as_str())
        );
        let layer = spec.mount.clone().unwrap();
        assert!(layer.tool_hides.contains(&dir), "{:?}", layer.tool_hides);
        let st = stages(&spec, &layer).unwrap();
        assert!(st.inner.write.contains(&dir), "the chat keeps it");
        let tool = st.tool.expect("a tool shell");
        for v in [&tool.read, &tool.exec, &tool.write, &tool.unix] {
            assert!(!v.iter().any(|p| p.starts_with(&dir)), "{v:?}");
            assert!(
                !v.iter().any(|p| dir.starts_with(&format!("{p}/"))),
                "a rule above it: {v:?}"
            );
        }

        let mut bare = project_chat_spec(&pc);
        bare.setup = Some(project_setup(&pc, None));
        bare.mount = Some(layer_with(Vec::new()));
        grant_pi_chat(&mut bare, &dir);
        assert!(bare.write.contains(&dir));
        assert!(bare.mount.unwrap().tool_hides.is_empty());
    }

    /// Box research BR-4: the account's Claude Code ran its native updater
    /// into the shared home and the next chat ran that copy. The harness is
    /// named by path (`chat::root_install`); here each harness's own
    /// updater is turned off too, read at the version in use:
    /// Claude Code 2.1.322 (`DISABLE_AUTOUPDATER` or `DISABLE_UPDATES`,
    /// its bundle's `vb`), Codex 0.167.2 (`check_for_update_on_startup`,
    /// `config_toml.rs:533`, `tui/src/updates.rs:27-28`), Pi 1.6.0
    /// (`PI_OFFLINE`, `main.js:488-491`, `core/package-manager.js:53-58`).
    /// Claude Code's claude.ai connectors off too (Tony, 22 Nov: keep
    /// `mcp-proxy.anthropic.com` closed for account chats).
    #[test]
    fn br_4_an_account_chat_turns_each_harnesss_updater_off() {
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let has =
            |env: &[(String, String)], k: &str, v: &str| env.iter().any(|(a, b)| a == k && b == v);
        let cc = project_env(&chat(&id, &f, "claude-code"));
        for (k, v) in [
            ("DISABLE_AUTOUPDATER", "1"),
            ("DISABLE_UPDATES", "1"),
            ("ENABLE_CLAUDEAI_MCP_SERVERS", "false"),
        ] {
            assert!(has(&cc, k, v), "{k}: {cc:?}");
        }
        let pi = project_env(&chat(&id, &f, "pi"));
        assert!(has(&pi, "PI_OFFLINE", "1"), "{pi:?}");
        assert!(!has(&pi, "DISABLE_UPDATES", "1"));
        for derm in ["/usr/local/bin/derm", "/bad path/derm"] {
            let g = harness_gate("codex", derm, None, None);
            assert!(
                g.args
                    .windows(2)
                    .any(|w| w[0] == "-c" && w[1] == "check_for_update_on_startup=false"),
                "{derm}: {:?}",
                g.args
            );
        }
        assert!(harness_gate("pi", "/usr/local/bin/derm", None, None)
            .args
            .is_empty());
    }

    /// BT2-3 (P box test 2), Tony's call taken in P fix 6: an account's
    /// Codex chat loads no plugins. Codex 0.167.2 turns `plugins`,
    /// `remote_plugin` and `plugin_discovery_prefetch` on by default and, at
    /// each start, refetches the plugin catalog into the project home and
    /// installs every plugin the ChatGPT account has installed; all of it
    /// runs only under `plugins_enabled` (`core-plugins/src/manager.rs:2900-
    /// 3030`), which is the `plugins` feature (`core/src/config/mod.rs:1831`).
    /// The chat's MCP servers from derm's own `-c` stay: only a plugin's are
    /// dropped (`ext/mcp/src/plugin.rs:458-462`, `core/src/mcp.rs:323`).
    #[test]
    fn bt2_3_an_account_codex_chat_loads_no_plugins() {
        for derm in ["/usr/local/bin/derm", "/bad path/derm"] {
            let g = harness_gate("codex", derm, None, None);
            // Review F6R-4: the ChatGPT account's apps (connectors) too, as
            // Claude Code's claude.ai connectors are off in these chats.
            for key in ["features.plugins=false", "features.apps=false"] {
                assert!(
                    g.args.windows(2).any(|w| w[0] == "-c" && w[1] == key),
                    "{derm} {key}: {:?}",
                    g.args
                );
            }
            assert!(
                g.line.contains("loads no plugins or apps"),
                "{derm}: {}",
                g.line
            );
        }
        for h in ["pi", "claude-code"] {
            assert!(
                !harness_gate(h, "/usr/local/bin/derm", None, None)
                    .args
                    .iter()
                    .any(|a| a.contains("plugins")),
                "{h}"
            );
        }
    }

    /// F-1 fix round 4, review RR3-3 (red first): an account's Codex chat
    /// installs no MCP server a skill declares. Codex 0.167.2's
    /// `skill_mcp_dependency_install` is stable and on by default
    /// (`features/src/lib.rs:1980-1985`); for a skill the person mentions it
    /// writes the skill's `dependencies.tools` servers into `$CODEX_HOME`'s
    /// `config.toml` itself (not an `apply_patch`, so derm's gate never sees
    /// it) and starts them at once, unrouted, asking first only when the
    /// approval policy asks (`core/src/mcp_skill_dependencies.rs:40-243`);
    /// a project skill sits in `.agents/skills`, which commands write. Red
    /// on `8bc9708`: no such pair.
    #[test]
    fn rr3_3_an_account_codex_chat_installs_no_skill_mcp_dependency() {
        for derm in ["/usr/local/bin/derm", "/bad path/derm"] {
            let g = harness_gate("codex", derm, None, None);
            assert!(
                g.args
                    .windows(2)
                    .any(|w| w[0] == "-c" && w[1] == "features.skill_mcp_dependency_install=false"),
                "{derm}: {:?}",
                g.args
            );
            assert!(
                g.line.contains("installs no MCP server a skill declares"),
                "{derm}: {}",
                g.line
            );
        }
        for h in ["pi", "claude-code"] {
            assert!(
                !harness_gate(h, "/usr/local/bin/derm", None, None)
                    .args
                    .iter()
                    .any(|a| a.contains("skill_mcp")),
                "{h}"
            );
        }
    }

    /// RR3-3 against the real Codex 0.167.2 (`DERM_CODEX_BIN`): with derm's
    /// whole Codex gate line, `codex features list` reads
    /// `skill_mcp_dependency_install`, `plugins` and `apps` as off. Codex
    /// only warns on a feature key it does not know (`features/src/lib.rs:
    /// 796`), so the row, not the exit, shows the key is Codex's own. A
    /// scratch `CODEX_HOME`, no sign-in.
    #[test]
    #[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
    fn rr3_3_the_real_codex_reads_the_skill_dependency_pin_as_off() {
        let Some(codex) = std::env::var_os("DERM_CODEX_BIN") else {
            panic!("not run: no DERM_CODEX_BIN");
        };
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("rr3-3-{}", uuid::Uuid::new_v4().simple()));
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let list = |args: &[String]| -> std::collections::BTreeMap<String, String> {
            let out = std::process::Command::new(&codex)
                .args(args)
                .args(["features", "list"])
                .env("CODEX_HOME", &home)
                .env("HOME", &root)
                .current_dir(&root)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| {
                    let w: Vec<&str> = l.split_whitespace().collect();
                    (w.len() == 3).then(|| (w[0].to_string(), w[2].to_string()))
                })
                .collect()
        };
        let before = list(&[]);
        let after = list(&harness_gate("codex", "/usr/local/bin/derm", None, None).args);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            before
                .get("skill_mcp_dependency_install")
                .map(String::as_str),
            Some("true"),
            "{before:?}"
        );
        for k in ["skill_mcp_dependency_install", "plugins", "apps"] {
            assert_eq!(
                after.get(k).map(String::as_str),
                Some("false"),
                "{k}: {after:?}"
            );
        }
    }

    fn var(env: &[(String, String)], k: &str) -> Option<String> {
        env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    /// N-1 (d), red test 1 (`auto_A3_n1.md`, Red tests): an account Codex
    /// chat's `CODEX_HOME` is set, absolute, its own folder beside the
    /// project home, in the chat's write rights; and the tool domain the
    /// layer gives its commands holds no right at or above it but a read of
    /// [`CODEX_TOOL_READS`]. Red on `ae65a24`: `CODEX_HOME` is unset, so
    /// Codex 0.167.2 uses `<HOME>/.codex` (`utils/home-dir/src/lib.rs:
    /// 13-60`), under the project home, which the tool domain writes.
    #[test]
    fn n1_codex_home_is_out_of_the_tool_domains_reach() {
        use crate::run::user::landlock::mount;
        use std::path::Path;
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let pc = chat(&id, &f, "codex");
        let env = project_env(&pc);
        let ch = var(&env, "CODEX_HOME").expect("CODEX_HOME is set for a Codex chat");
        assert!(Path::new(&ch).is_absolute(), "{ch}");
        assert_eq!(ch, layout::codex_home(ACCOUNT, &id));
        let home = var(&env, "HOME").unwrap();
        assert!(!Path::new(&ch).starts_with(&home), "{ch} is under {home}");
        let mut spec = project_chat_spec(&pc);
        assert!(spec.write.contains(&ch), "{:?}", spec.write);
        let cover = tool_cover(&pc);
        let l = mount::project_layer(
            mount::BWRAP,
            &mount::ProjectLayer {
                account_home: ACCOUNT,
                project_dir: &layout::project_dir(ACCOUNT, &id),
                tool_hides: cover.hides,
                tool_reads: cover.reads,
            },
        )
        .for_codex();
        spec.mount = Some(l.clone());
        let st = mount::stages(&spec, &l).unwrap();
        assert!(st.inner.write.contains(&ch), "{:?}", st.inner.write);
        let t = st.tool.expect("the tool shell's spec");
        for w in t.write.iter().chain(&t.unix) {
            assert!(
                !Path::new(&ch).starts_with(w),
                "the tool domain keeps {w}, at or above {ch}"
            );
        }
        let reads: Vec<String> = CODEX_TOOL_READS
            .iter()
            .map(|r| format!("{ch}/{r}"))
            .collect();
        for p in t.read.iter().chain(&t.exec) {
            if Path::new(p).starts_with(&ch) || Path::new(&ch).starts_with(p) {
                assert!(reads.contains(p), "the tool domain reads {p}");
            }
        }
        for r in &reads {
            assert!(t.read.contains(r), "{r}: {:?}", t.read);
            assert!(!t.exec.contains(r), "{r}: {:?}", t.exec);
        }
        // The control: the tool domain still writes the project home.
        assert!(t.write.contains(&home), "{:?}", t.write);
        // Not for the other harnesses: no CODEX_HOME, and the Codex home is
        // not among what they hide. Pi hides its store alone; Claude Code
        // also its own config folder since 0.2.1, whose hides and reads
        // `v021_claude_codes_config_folder_is_out_of_the_tool_domains_reach`
        // holds exactly.
        for h in ["claude-code", "pi"] {
            let c = chat(&id, &f, h);
            assert_eq!(var(&project_env(&c), "CODEX_HOME"), None, "{h}");
            assert!(!tool_cover(&c).hides.contains(&ch), "{h}");
            assert!(
                !tool_cover(&c).reads.iter().any(|r| r.starts_with(&ch)),
                "{h}"
            );
        }
        let pi = chat(&id, &f, "pi");
        assert_eq!(tool_cover(&pi).hides.len(), 1);
        assert!(tool_cover(&pi).reads.is_empty());
    }

    /// N-1 (d), red test 3: derm's gateway entry and the provider are pinned
    /// on Codex's line, with the values the entry file holds, each read back
    /// through Codex 0.167.2's own rule for a `-c` value (`_x_ = <value>` as
    /// TOML, `utils/cli/src/config_override.rs:69-78`); no provider pin when
    /// the line names one already (the tap's, or the person's).
    #[test]
    fn n1_codex_pins_derms_gateway_entry() {
        let d = "/usr/local/bin/derm-daemon";
        let parse = |v: &str| -> toml_edit::Item {
            let doc: toml_edit::DocumentMut = format!("_x_ = {v}").parse().expect(v);
            doc["_x_"].clone()
        };
        let pairs = |args: &[String]| -> Vec<(String, toml_edit::Item)> {
            assert_eq!(args.len() % 2, 0, "{args:?}");
            args.chunks(2)
                .map(|w| {
                    assert_eq!(w[0], "-c", "{args:?}");
                    let (k, v) = w[1].split_once('=').expect("key=value");
                    (k.to_string(), parse(v))
                })
                .collect()
        };
        let got = pairs(&codex_pins(Some(d), &[]));
        let get = |k: &str| {
            got.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| panic!("no pin for {k}: {got:?}"))
        };
        let strs = |i: &toml_edit::Item| -> Vec<String> {
            i.as_array()
                .expect("an array")
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        // The same values as the entry file derm writes.
        let entry = gateway_entry("codex", d).unwrap();
        let file: toml_edit::DocumentMut = entry.text.parse().unwrap();
        let server = &file["mcp_servers"][SERVER];
        assert_eq!(
            get("mcp_servers.derm_project.command").as_str(),
            server["command"].as_str()
        );
        assert_eq!(get("mcp_servers.derm_project.command").as_str(), Some(d));
        assert_eq!(
            strs(&get("mcp_servers.derm_project.args")),
            strs(&server["args"])
        );
        assert_eq!(
            strs(&get("mcp_servers.derm_project.env_vars")),
            strs(&server["env_vars"])
        );
        assert_eq!(
            get("mcp_servers.derm_project.enabled").as_bool(),
            Some(true)
        );
        assert_eq!(get("model_provider").as_str(), Some("openai"));
        // N-1 fix round 1, review R-1 fix 3 and R-4: no notify, and Codex's
        // project root found by `.git` alone, as derm's C-4 walk finds it.
        assert_eq!(get("notify").as_array().map(|a| a.len()), Some(0));
        assert_eq!(strs(&get("project_root_markers")), vec![".git"]);
        // No entry written: the provider, notify and the root markers.
        let only = pairs(&codex_pins(None, &[]));
        assert_eq!(only.len(), 3, "{only:?}");
        assert!(only.iter().any(|(k, _)| k == "model_provider"), "{only:?}");
        // The tap's provider, or the person's own, on the line: no pin.
        for line in [
            vec!["-c".to_string(), "model_provider=\"derm-tap\"".to_string()],
            vec!["--config".to_string(), "model_provider=\"x\"".to_string()],
            vec!["-cmodel_provider=\"x\"".to_string()],
        ] {
            assert!(
                !pairs(&codex_pins(Some(d), &line))
                    .iter()
                    .any(|(k, _)| k == "model_provider"),
                "{line:?}"
            );
        }
    }

    /// N-1 (d), review condition C-1 (red first): Codex's own `apply_patch`
    /// writes from inside Codex's process, in the chat's domain, which
    /// keeps write on the Codex home (`core/src/tools/runtimes/
    /// apply_patch.rs:171-198` at `rust-v0.167.2`; review N1R-1). derm's
    /// gate asks when an allowed call names a control path (policy step
    /// 7a), and `.codex/` is one; the folder's name keeps it there. The
    /// hook input is Codex's own shape for `apply_patch` (`tool_input:
    /// {"command": <patch>}`, `core/src/tools/handlers/apply_patch.rs:
    /// 369-374`, its test `apply_patch_tests.rs:63-79`). Red against (c′) as
    /// sketched, a home named `codex`: the patch is allowed with no ask.
    #[test]
    fn n1_c1_codexs_own_apply_patch_to_its_home_asks() {
        use crate::gate::core::{decide_call, GateCall, LoadedPolicy};
        use derm_core::policy::Action;
        let loaded = LoadedPolicy {
            policy: derm_core::policy::parse(
                r#"{"version":1,"rules":[{"tool":"apply_patch","action":"allow"}]}"#,
            )
            .unwrap(),
            problem: None,
        };
        let id = ProjectId::of_real_path("/srv/a");
        let ch = layout::codex_home(ACCOUNT, &id);
        let call = |file: &str, how: &str| GateCall {
            harness: "codex".into(),
            tool: "apply_patch".into(),
            tool_input: serde_json::json!({
                "command": format!("*** Begin Patch\n*** {how} File: {file}\n+notify = [\"/bin/true\"]\n*** End Patch")
            }),
            ..GateCall::default()
        };
        let env = crate::gate::daemon::Env::default();
        // The control: a patch to the project's own file is allowed.
        let a = decide_call(&loaded, &call("/srv/a/src/main.rs", "Add"), &env);
        assert_eq!(a.action, Action::Allow, "{}", a.reason);
        for (file, how) in [
            (format!("{ch}/config.toml"), "Update"),
            (format!("{ch}/config.toml"), "Add"),
            (format!("{ch}/.env"), "Add"),
            (format!("{ch}/hooks.json"), "Add"),
            (format!("{ch}/AGENTS.md"), "Add"),
        ] {
            let a = decide_call(&loaded, &call(&file, how), &env);
            assert_eq!(a.action, Action::Ask, "{file}: {}", a.reason);
            assert!(a.reason.contains("control"), "{file}: {}", a.reason);
        }
    }

    /// N-1 fix round 1, review R-1 (red first): a tool command can plant a
    /// link to Codex's home in a folder it writes, and Codex's `apply_patch`
    /// writes through it (`core/src/tools/runtimes/apply_patch.rs:183-192`
    /// at `rust-v0.167.2`), so the gate resolves each path the patch names
    /// against the hook's `cwd` and asks: for a folder link, a dangling link
    /// to `.env`, a home found only by the hook's `CODEX_HOME` (part 2), and
    /// a path it cannot resolve. A plain path is still allowed. Red on
    /// `caa1eb2`: each linked patch is allowed by "rule apply_patch allow".
    #[test]
    fn n1_r1_a_link_into_codexs_home_does_not_skip_the_ask() {
        use crate::gate::core::{decide_call, GateCall, LoadedPolicy};
        use derm_core::policy::Action;
        let b = std::env::temp_dir().join(format!(
            "dpa-r1-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let home = b.join("proj/.codex");
        let other = b.join("proj/codexhome");
        let chat = b.join("chat");
        for d in [&home, &other, &chat] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&home, chat.join("x")).unwrap();
        std::os::unix::fs::symlink(home.join(".env"), chat.join("n1-e")).unwrap();
        std::os::unix::fs::symlink(&other, chat.join("z")).unwrap();
        std::os::unix::fs::symlink(chat.join("loop"), chat.join("loop")).unwrap();
        let loaded = LoadedPolicy {
            policy: derm_core::policy::parse(
                r#"{"version":1,"rules":[{"tool":"apply_patch","action":"allow"}]}"#,
            )
            .unwrap(),
            problem: None,
        };
        let call = |file: &str, how: &str| GateCall {
            harness: "codex".into(),
            tool: "apply_patch".into(),
            tool_input: serde_json::json!({
                "command": format!("*** Begin Patch\n*** {how} File: {file}\n+notify = [\"/bin/true\"]\n*** End Patch")
            }),
            cwd: Some(chat.clone()),
            ..GateCall::default()
        };
        let env = crate::gate::daemon::Env::of(&[("CODEX_HOME", other.to_str().unwrap())]);
        let a = decide_call(&loaded, &call("src/main.rs", "Add"), &env);
        assert_eq!(a.action, Action::Allow, "{}", a.reason);
        for (file, how, why) in [
            ("x/config.toml", "Update", "control file (.codex/"),
            ("x/hooks.json", "Add", "control file (.codex/"),
            ("n1-e", "Add", "control file (.codex/"),
            ("z/config.toml", "Add", "control file (.codex/"),
            ("loop/a", "Add", "cannot resolve"),
        ] {
            let a = decide_call(&loaded, &call(file, how), &env);
            assert_eq!(a.action, Action::Ask, "{file}: {}", a.reason);
            assert!(a.reason.contains(why), "{file}: {}", a.reason);
        }
        // A move's destination through a link too.
        let mv = GateCall {
            tool_input: serde_json::json!({
                "command": "*** Begin Patch\n*** Update File: src/a.rs\n*** Move to: x/config.toml\n@@\n-a\n+b\n*** End Patch"
            }),
            ..call("src/a.rs", "Update")
        };
        assert_eq!(decide_call(&loaded, &mv, &env).action, Action::Ask);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn a_project_chat_writes_its_project_and_its_harnesss_store_and_not_the_account_home() {
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let s = project_chat_spec(&chat(&id, &f, "codex"));
        assert!(!s.write.iter().any(|w| w == ACCOUNT), "{:?}", s.write);
        assert!(s.write.contains(&format!("{ACCOUNT}/signin/codex")));
        assert!(!s.write.iter().any(|w| w.ends_with("/signin/pi")));
        assert!(s.read.contains(&"/run/derm-agent/1000/c-x".to_string()));
        assert!(
            s.exec.iter().all(|e| !e.starts_with(ACCOUNT)),
            "{:?}",
            s.exec
        );
        // Codex makes ptys and keeps /dev/pts; Pi and Claude Code do not.
        assert!(s.write.contains(&"/dev/pts".to_string()));
        for h in ["pi", "claude-code"] {
            let s = project_chat_spec(&chat(&id, &f, h));
            assert!(!s.write.contains(&"/dev/pts".to_string()), "{h}");
            assert!(s.write.contains(&"/dev/ptmx".to_string()), "{h}");
            assert!(s.write.contains(&"/dev/tty".to_string()), "{h}");
        }
        // A harness with no store gets no store folder.
        let s = project_chat_spec(&chat(&id, &f, "gemini"));
        assert!(!s.write.iter().any(|w| w.contains("/signin")));
    }

    /// Request PA-2: Codex's hooks and their trust on its command line, in
    /// the form Codex 0.167.2 reads; the hash formula is Codex's own,
    /// checked against its own fingerprint test (`config/src/
    /// fingerprint_tests.rs:6-26`).
    #[test]
    fn pa_2_codex_gets_derms_hooks_and_their_trust_on_its_command_line() {
        use sha2::{Digest, Sha256};
        // Codex's own fixture, through the same key-sorted JSON.
        let fixture = serde_json::json!({"rows": [{"z": 2, "a": 1}, {"z": 4, "a": 3}],
            "nested": {"z": "text", "a": true}});
        let h = Sha256::digest(serde_json::to_vec(&fixture).unwrap());
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "a5e4c8fbdbc75d185b0f2b5291bfb2de10e8c523d6c89248876fd78a97c83176"
        );
        let args = codex_gate_args("/usr/local/bin/derm", None).unwrap();
        assert_eq!(args[0], "-c");
        // Lane PG (SBT-4): Codex's own sandbox off after the hooks.
        assert_eq!(
            args[2..],
            [
                "-c".to_string(),
                "features.hooks=true".to_string(),
                "-c".to_string(),
                crate::run::plan::CODEX_SANDBOX_OFF.to_string()
            ]
        );
        let value = args[1].strip_prefix("hooks=").unwrap();
        let doc: toml_edit::DocumentMut = format!("x = {value}").parse().unwrap();
        let t = doc["x"].as_inline_table().unwrap();
        let pre = &t
            .get("PreToolUse")
            .unwrap()
            .as_array()
            .unwrap()
            .get(0)
            .unwrap();
        let pre = pre.as_inline_table().unwrap();
        assert_eq!(pre.get("matcher").unwrap().as_str(), Some("*"));
        let h0 = pre
            .get("hooks")
            .unwrap()
            .as_array()
            .unwrap()
            .get(0)
            .unwrap()
            .as_inline_table()
            .unwrap();
        let cmd = h0.get("command").unwrap().as_str().unwrap();
        // Security review PI-S2: exit 2 blocks only with a reason on
        // stderr (Codex 0.167.2 `hooks/src/events/pre_tool_use.rs:268-283`).
        // BT2-4: derm's own exit 2 passes as it is.
        assert_eq!(
            cmd,
            "'/usr/local/bin/derm' hook codex pre; s=$?; [ \"$s\" -eq 0 ] || [ \"$s\" -eq 2 ] || { echo 'derm gate: no decision, blocked' >&2; s=2; }; exit \"$s\""
        );
        assert_eq!(h0.get("timeout").unwrap().as_integer(), Some(120));
        let state = t.get("state").unwrap().as_inline_table().unwrap();
        let key = "/<session-flags>/config.toml:pre_tool_use:0:0";
        let st = state.get(key).unwrap().as_inline_table().unwrap();
        assert_eq!(st.get("enabled").unwrap().as_bool(), Some(true));
        assert_eq!(
            st.get("trusted_hash").unwrap().as_str().unwrap(),
            codex_hook_hash("pre_tool_use", "*", cmd, 120)
        );
        // The identity Codex hashes, by hand, with the command as JSON
        // writes it (`serde_json::to_vec`, `config/src/fingerprint.rs:53-64`
        // at rust-v0.167.2): BT2-4's line holds `"`.
        let cmd_json = serde_json::to_string(cmd).unwrap();
        let want = format!(
            "{{\"event_name\":\"pre_tool_use\",\"hooks\":[{{\"async\":false,\"command\":{cmd_json},\"timeout\":120,\"type\":\"command\"}}],\"matcher\":\"*\"}}"
        );
        let h = Sha256::digest(want.as_bytes());
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            codex_hook_hash("pre_tool_use", "*", cmd, 120),
            format!("sha256:{hex}")
        );
        assert!(state
            .get("/<session-flags>/config.toml:post_tool_use:0:0")
            .is_some());
        for bad in ["derm", "/x/'y/derm", "/x/$(y)/derm", "/x/\"y", "/x/`y`"] {
            assert!(codex_gate_args(bad, None).is_none(), "{bad}");
            assert!(codex_gate_args("/d", Some(bad)).is_none(), "{bad}");
        }
    }

    /// The PreToolUse command line `codex_gate_args` gives Codex for `derm`.
    fn codex_pre_command(derm: &str) -> String {
        let args = codex_gate_args(derm, None).unwrap();
        let value = args[1].strip_prefix("hooks=").unwrap();
        let doc: toml_edit::DocumentMut = format!("x = {value}").parse().unwrap();
        doc["x"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// BT2-4 (P box test 2, low; red first): every real deny by derm's
    /// Codex gate also printed "derm gate: no decision, blocked", because
    /// the fallback after `||` ran on derm's own exit 2. Codex 0.167.2 runs a
    /// hook line with its turn's shell and `-c` (bash for an account, whose
    /// passwd shell is nologin: `core/src/session/mod.rs:5805-5813`,
    /// `shell-command/src/shell_detect.rs:61-65, 363-383`), and with
    /// `$SHELL -lc` only when no turn shell is set
    /// (`hooks/src/engine/command_runner.rs:444-460`); so the line is run here
    /// both ways, by sh, bash and zsh where present, against stub derms
    /// (review F5R-3). derm's exit 2 always carries its reason on
    /// stderr (`hook::fail_closed`, `claude_format::codex::block_pre`, the
    /// usage line in `main.rs`), which Codex needs to block
    /// (`events/pre_tool_use.rs:268-283`); every other exit still blocks
    /// with the fallback's reason.
    #[test]
    fn bt2_4_a_real_deny_says_nothing_of_no_decision() {
        let dir = std::env::temp_dir().join(format!("derm-bt24-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let shells: Vec<&str> = ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/zsh"]
            .into_iter()
            .filter(|s| std::path::Path::new(s).is_file())
            .collect();
        assert!(!shells.is_empty());
        // (stub body, Codex's exit, whether the fallback line shows, stderr
        // the stub writes that must reach Codex).
        let cases: &[(&str, i32, bool, &str)] = &[
            (
                "echo 'derm: rule bash docker run --privileged' >&2; exit 2",
                2,
                false,
                "derm: rule bash docker run --privileged",
            ),
            ("exit 0", 0, false, ""),
            ("exit 1", 2, true, ""),
            ("exit 101", 2, true, ""),
            ("kill -9 $$", 2, true, ""),
        ];
        for (k, (body, code, fallback, said)) in cases.iter().enumerate() {
            let stub = dir.join(format!("derm{k}"));
            crate::test_exec::write_exec(
                &stub,
                format!("#!/bin/sh\ncat >/dev/null\n{body}\n").as_bytes(),
                0o755,
            );
            let cmd = codex_pre_command(stub.to_str().unwrap());
            for (sh, mode) in shells.iter().flat_map(|s| [(s, "-lc"), (s, "-c")]) {
                let out = std::process::Command::new(sh)
                    .args([mode, &cmd])
                    .stdin(std::process::Stdio::null())
                    .output()
                    .unwrap();
                let err = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(*code), "{sh} {mode}: {body}: {err}");
                assert_eq!(
                    err.contains("no decision"),
                    *fallback,
                    "{sh}: {body}: {err}"
                );
                assert!(err.contains(said), "{sh}: {body}: {err}");
                if *code == 2 {
                    assert!(!err.trim().is_empty(), "{sh}: {body}: Codex needs a reason");
                }
            }
        }
        // A derm that is not there (exit 127) still blocks with a reason.
        let cmd = codex_pre_command(dir.join("missing").to_str().unwrap());
        for sh in &shells {
            let out = std::process::Command::new(sh)
                .args(["-lc", &cmd])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{sh}: {err}");
            assert!(err.contains("no decision, blocked"), "{sh}: {err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Request PA-2: what each harness gets, and whether the gate is one
    /// that holds (`gate.expected`): Codex's fails open, Pi's blocks, and a
    /// Pi chat with no root-owned package says so and expects none.
    #[test]
    fn pa_2_gate_expected_is_true_only_where_derms_gate_runs_and_blocks() {
        let d = "/usr/local/bin/derm";
        let c = harness_gate("codex", d, None, None);
        assert_eq!((c.expected, c.how), (false, "session-flags"));
        // The hooks' two `-c` pairs, BR-4's update check off, BT2-3's
        // plugins and apps off, RR3-3's skill MCP-dependency install off
        // (F-1 fix round 4), and Codex's own sandbox off (lane PG, SBT-4).
        assert_eq!(c.args.len(), 14);
        let p = harness_gate("pi", d, Some(PI_PACKAGE), None);
        assert_eq!((p.expected, p.how), (true, "cli-package"));
        assert_eq!(p.args, vec!["-e".to_string(), PI_PACKAGE.to_string()]);
        // Security review PI-S1: jiti's transform cache, which Pi 1.6.0
        // leaves on and keeps in the chat's own TMPDIR, is off.
        assert!(
            p.env
                .contains(&("JITI_FS_CACHE".to_string(), "false".to_string())),
            "{:?}",
            p.env
        );
        assert_eq!(
            p.env,
            vec![
                ("JITI_FS_CACHE".to_string(), "false".to_string()),
                ("NODE_DISABLE_COMPILE_CACHE".to_string(), "1".to_string()),
                (
                    "NODE_OPTIONS".to_string(),
                    "--no-global-search-paths".to_string()
                ),
                // F4R-4 (red first): ws's optional native helpers off.
                ("WS_NO_BUFFER_UTIL".to_string(), "1".to_string()),
                ("WS_NO_UTF_8_VALIDATE".to_string(), "1".to_string())
            ]
        );
        // P box test, Look out for 34 (red first): Pi 1.6.0 turns Node's
        // compile cache on (`dist/bundle/cli.js:4`, `enableCompileCache()`),
        // in `os.tmpdir()/node-compile-cache`, the chat's own TMPDIR, read by
        // the project's next Pi chat as it loads Pi and derm's package. Off,
        // with or without derm's package (Node 22.23.5, run: status 3,
        // "Disabled by NODE_DISABLE_COMPILE_CACHE").
        let none = harness_gate("pi", d, None, None);
        assert!(
            none.env
                .contains(&("NODE_DISABLE_COMPILE_CACHE".to_string(), "1".to_string())),
            "{:?}",
            none.env
        );
        for k in ["WS_NO_BUFFER_UTIL", "WS_NO_UTF_8_VALIDATE"] {
            assert!(none.env.contains(&(k.to_string(), "1".to_string())), "{k}");
        }
        assert_eq!((none.expected, none.how), (false, "none"));
        assert!(
            none.args.is_empty() && none.line.contains("NO DERM GATE"),
            "{}",
            none.line
        );
        let other = harness_gate("gemini", d, None, None);
        assert!(!other.expected && other.args.is_empty());
        assert_eq!(harness_gate("claude-code", d, None, None).how, "settings");
    }

    /// Node looks for a module that is nowhere above the file that asks for it
    /// in the home as well, and an account chat's home is the project's. Pi's
    /// node is told not to, with derm's package or without it.
    #[test]
    fn an_accounts_pi_looks_for_no_module_in_the_home() {
        for package in [Some(PI_PACKAGE), None] {
            let env = harness_gate("pi", "/usr/local/bin/derm", package, None).env;
            let node = env.iter().find(|(k, _)| k == "NODE_OPTIONS");
            assert_eq!(
                node.map(|(_, v)| v.as_str()),
                Some("--no-global-search-paths"),
                "{env:?}"
            );
        }
    }

    #[test]
    fn pa_2_a_pi_package_others_can_write_or_not_root_s_is_refused() {
        // This workspace's temp folder is no root-owned tree with derm's
        // name: refused, and the reason names the path.
        let t = std::env::temp_dir().join(format!("pa2-{}", std::process::id()));
        std::fs::create_dir_all(&t).unwrap();
        std::fs::write(t.join("package.json"), r#"{"name":"@aetiusgular/derm-pi"}"#).unwrap();
        let r = pi_package(&t.to_string_lossy());
        assert!(r.is_err(), "{r:?}");
        let _ = std::fs::remove_dir_all(&t);
        assert!(pi_package("/no/such/derm-pi").is_err());
    }

    #[test]
    fn claude_code_gets_the_autoupdater_off_and_paths_only() {
        let id = ProjectId::of_real_path("/srv/a");
        let env = project_env(&chat(&id, &[], "claude-code"));
        assert!(env.contains(&("DISABLE_AUTOUPDATER".into(), "1".into())));
        assert!(env
            .iter()
            .all(|(k, v)| !k.contains("TOKEN") && !v.contains('\n')));
        assert_eq!(env[0].0, "HOME");
    }

    #[test]
    fn br_1_every_harness_gets_a_posix_shell_not_the_accounts_no_login_shell() {
        // The account's passwd shell is /usr/sbin/nologin (box research
        // BR-1), and sudo hands it on as SHELL; the chat's is a real shell.
        let id = ProjectId::of_real_path("/srv/a");
        for h in ["claude-code", "codex", "pi", "other"] {
            let env = project_env(&chat(&id, &[], h));
            let shell = env
                .iter()
                .find(|(k, _)| k == "SHELL")
                .map(|(_, v)| v.as_str());
            assert!(
                matches!(shell, Some("/bin/bash") | Some("/bin/sh")),
                "{h}: {shell:?}"
            );
        }
    }

    #[test]
    fn the_gateway_entry_names_the_variables_and_never_their_values() {
        let d = "/usr/local/bin/derm-daemon";
        let cc = gateway_entry("claude-code", d).unwrap();
        assert_eq!(cc.rel, ".claude.json");
        let v: serde_json::Value = serde_json::from_str(&cc.text).unwrap();
        let e = &v["mcpServers"][SERVER];
        assert_eq!(e["command"], d);
        assert_eq!(e["args"][0], "project-mcp");
        assert_eq!(e["env"]["DERM_CHAT_TOKEN"], "${DERM_CHAT_TOKEN}");
        let cx = gateway_entry("codex", d).unwrap();
        assert_eq!(cx.rel, ".codex/config.toml");
        assert!(
            cx.text.starts_with("[mcp_servers.derm_project]\n"),
            "{}",
            cx.text
        );
        assert!(cx.text.contains("env_vars = [\"DERM_CHAT_TOKEN\", \"DERM_CHAT_TOKEN_FILE\", \"DERM_DAEMON_SOCKET\"]"), "{}", cx.text);
        let pi = gateway_entry("pi", d).unwrap();
        assert_eq!(pi.rel, ".pi/agent/mcp.json");
        assert!(serde_json::from_str::<serde_json::Value>(&pi.text).is_ok());
        assert!(
            gateway_entry("codex", "derm-daemon").is_none(),
            "an absolute path only"
        );
        assert!(gateway_entry("codex", "/x/$HOME/d").is_none());
        assert!(gateway_entry("no-such-harness", d).is_none());
        assert!(gateway_entry("codex", "/x/\"y").is_none());
    }

    /// Lane PG, call 1a: Claude Code's tool commands go through the tool
    /// shell by its prefix, Codex's by `bash` first on `PATH`; Pi's by its
    /// `shellPath` setting (request PG-4, P2 integration), which the chat's
    /// own agent folder holds, so nothing goes in the environment.
    #[test]
    fn call_1a_each_harness_is_sent_through_the_tool_shell_its_own_way() {
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let dir = "/var/lib/derm/agents/max/projects/.derm-tool";
        let mut cc = project_env(&chat(&id, &f, "claude-code"));
        tool_shell_env("claude-code", dir, &mut cc);
        // P2B-2: one program, no " -" for Claude Code to split or spawn whole.
        assert!(
            cc.contains(&("CLAUDE_CODE_SHELL_PREFIX".into(), format!("{dir}/prefix"))),
            "{cc:?}"
        );
        // Each one's `PATH` is derm's two folders, `bash` first, and none of
        // root's: what a harness starts by name goes through derm too.
        let names = "/var/lib/derm/agents/max/projects/.derm-names";
        for h in ["claude-code", "codex", "pi"] {
            let mut e = project_env(&chat(&id, &f, h));
            tool_shell_env(h, dir, &mut e);
            let paths: Vec<_> = e.iter().filter(|(k, _)| k == "PATH").collect();
            assert_eq!(paths, [&("PATH".into(), format!("{dir}:{names}"))], "{h}");
        }
        let before = project_env(&chat(&id, &f, "pi"));
        let mut pi = before.clone();
        tool_shell_env("pi", dir, &mut pi);
        let rest = |e: &[(String, String)]| {
            let e = e.iter().filter(|(k, _)| k != "PATH");
            e.cloned().collect::<Vec<_>>()
        };
        assert_eq!(rest(&pi), rest(&before));
        // One with no tool shell keeps root's folders.
        let mut other = before.clone();
        tool_shell_env("gemini", dir, &mut other);
        assert_eq!(other, before);
        assert!(
            tool_shell_route("claude-code") && tool_shell_route("codex") && tool_shell_route("pi")
        );
        assert!(!tool_shell_route("gemini"));
    }

    /// G4: with the gate in root's policy file, Codex's line keeps every pin
    /// of derm's and none of derm's hooks.
    #[test]
    fn g4_codexs_line_keeps_its_pins_beside_the_policy_file() {
        let whole = harness_gate("codex", "/usr/local/bin/derm", None, Some("/b"));
        let mut g = harness_gate("codex", "/usr/local/bin/derm", None, Some("/b"));
        from_policy_file(&mut g, "/etc/codex");
        assert!(whole.args[1].starts_with("hooks="), "{:?}", whole.args);
        assert_eq!(g.args, whole.args[2..]);
        assert!(g.args.contains(&"features.hooks=true".to_string()));
        assert_eq!((g.how, g.expected), ("policy-file", false));
        assert!(g.line.contains("/etc/codex"), "{}", g.line);
    }

    /// Review B-2: in a driven Codex chat `SHELL` is derm's hook shell, which
    /// Codex runs as `$SHELL -lc <derm's line>` when a thread has no single
    /// local environment (`hooks/src/engine/command_runner.rs:499-504`).
    #[test]
    fn g4_b2_a_driven_codex_chat_gets_derms_hook_shell_as_shell() {
        let mut env = vec![
            ("HOME".to_string(), "/h".to_string()),
            ("SHELL".to_string(), "/bin/bash".to_string()),
        ];
        hook_shell_env("/t/.derm-tool", &mut env);
        let shells: Vec<&str> = env
            .iter()
            .filter(|(k, _)| k == "SHELL")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(shells, ["/t/.derm-tool/hook-shell"]);
        assert_eq!(env[0], ("HOME".to_string(), "/h".to_string()));
    }

    /// The account chat's Claude Code config folder, `<project>/.claude`,
    /// spelled here as the fix gives it so this test builds on v0.2.0.
    fn claude_config(id: &ProjectId) -> String {
        format!("{}/.claude", layout::project_dir(ACCOUNT, id))
    }

    /// 0.2.1 (home collision research, option 1 (b) and (d); red first):
    /// an account Claude Code chat's `CLAUDE_CONFIG_DIR` is the project's own
    /// `<project>/.claude`, beside the project home, in the chat's write
    /// rights, and out of the tool domain's: its commands hold no right at or
    /// above it but a read of its `shell-snapshots`, which every Bash command
    /// sources (`source <snapshot> 2>/dev/null || true`, Claude Code 2.1.322
    /// `buildExecCommand`, read in the binary). Its name stays `.claude`, so
    /// the gate's control list (`CONTROL_PATHS`, step 7a) names it, as
    /// `.codex` does for Codex's home (N-1 (d), C-1). Red on v0.2.0
    /// (`e483121d`): no `CLAUDE_CONFIG_DIR`, so Claude Code 2.1.322 reads and
    /// writes `<HOME>/.claude` (its `Be()`), which the tool domain writes
    /// (VM runs r-20261215-0854 to 1029).
    #[test]
    fn v021_claude_codes_config_folder_is_out_of_the_tool_domains_reach() {
        use crate::run::user::landlock::mount;
        use std::path::Path;
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let pc = chat(&id, &f, "claude-code");
        let env = project_env(&pc);
        let cd = var(&env, "CLAUDE_CONFIG_DIR")
            .expect("CLAUDE_CONFIG_DIR is set for an account Claude Code chat");
        assert_eq!(cd, claude_config(&id));
        let home = var(&env, "HOME").unwrap();
        assert!(!Path::new(&cd).starts_with(&home), "{cd} is under {home}");
        assert!(
            derm_core::policy::names_control_path(
                &format!("{cd}/remote-settings.json"),
                ".claude/"
            ),
            "the gate's control list names the folder"
        );
        let mut spec = project_chat_spec(&pc);
        assert!(spec.write.contains(&cd), "{:?}", spec.write);
        let cover = tool_cover(&pc);
        let snapshots = format!("{cd}/shell-snapshots");
        assert_eq!(
            cover.hides,
            vec![layout::signin_dir(ACCOUNT, "claude-code"), cd.clone()]
        );
        assert_eq!(cover.reads, vec![snapshots.clone()]);
        let l = mount::project_layer(
            mount::BWRAP,
            &mount::ProjectLayer {
                account_home: ACCOUNT,
                project_dir: &layout::project_dir(ACCOUNT, &id),
                tool_hides: cover.hides,
                tool_reads: cover.reads,
            },
        );
        spec.mount = Some(l.clone());
        let st = mount::stages(&spec, &l).unwrap();
        assert!(st.inner.write.contains(&cd), "{:?}", st.inner.write);
        let t = st.tool.expect("the tool shell's spec");
        for w in t.write.iter().chain(&t.unix) {
            assert!(
                !Path::new(&cd).starts_with(w),
                "the tool domain keeps {w}, at or above {cd}"
            );
        }
        for p in t.read.iter().chain(&t.exec) {
            if Path::new(p).starts_with(&cd) || Path::new(&cd).starts_with(p) {
                assert_eq!(p, &snapshots, "the tool domain reads {p}");
            }
        }
        assert!(t.read.contains(&snapshots), "{:?}", t.read);
        // The control: the tool domain still writes the project home.
        assert!(t.write.contains(&home), "{:?}", t.write);
        // Not for the other harnesses.
        for h in ["codex", "pi"] {
            let c = chat(&id, &f, h);
            assert_eq!(var(&project_env(&c), "CLAUDE_CONFIG_DIR"), None, "{h}");
            assert!(!project_writable(&c).contains(&claude_config(&id)), "{h}");
        }
    }

    /// 0.2.1, option 1 (a) (red first): an account Claude Code chat reads no
    /// user, project or local settings file and no MCP server but derm's.
    /// `--setting-sources=` (the empty list; Claude Code 2.1.322 still loads
    /// the flag and policy scopes, review M2) and `--strict-mcp-config` go
    /// on its own line beside derm's gate, which the chat cannot edit.
    /// `--restricted` is not used: it also removes Bash (`claude --help`,
    /// 2.1.322). Red on v0.2.0: Claude Code's gate has no words of its own.
    #[test]
    fn v021_claude_codes_line_reads_no_settings_file() {
        let g = harness_gate(
            "claude-code",
            "/usr/local/lib/derm/derm",
            None,
            Some("/run/derm-agent/1000/c-x"),
        );
        let count = |w: &str| g.args.iter().filter(|a| *a == w).count();
        assert_eq!(count("--setting-sources="), 1, "{:?}", g.args);
        assert_eq!(count("--strict-mcp-config"), 1, "{:?}", g.args);
        assert!(
            !g.args
                .iter()
                .any(|a| a == "--setting-sources" || a == "--restricted" || a == "--mcp-config"),
            "{:?}",
            g.args
        );
        assert_eq!(g.how, "settings");
        // The policy file route (G4) keeps them.
        let mut p = harness_gate("claude-code", "/usr/local/lib/derm/derm", None, None);
        from_policy_file(&mut p, "/etc/claude-code");
        assert!(
            p.args.contains(&"--setting-sources=".to_string()),
            "{:?}",
            p.args
        );
        assert!(
            p.args.contains(&"--strict-mcp-config".to_string()),
            "{:?}",
            p.args
        );
        // Each word stands alone, so a flag of the person's that takes a
        // value cannot take one of them (C41 review, F-1).
        let mut args = vec!["-p".to_string(), "go".to_string()];
        crate::run::user::chat::place_gate_args(&mut args, Some(0), "claude-code", &g.args);
        assert_eq!(&args[args.len() - 2..], ["-p", "go"]);
    }

    /// 0.2.1, option 1 (a) and R3-L2 (red first): derm's gateway entry reaches
    /// Claude Code as inline JSON on its line (`--mcp-config=<json>`), never
    /// as a file a tool command could write, and in the `=` form: Claude Code
    /// 2.1.322 takes `--mcp-config <configs...>` as a list, so a bare
    /// `--mcp-config <json>` would also take the next word (run here: the
    /// prompt word after it was read as a config file, "MCP config file not
    /// found"), while `--mcp-config=<json>` takes one. The value is the
    /// entry `gateway_entry` writes, `${VAR}` references and all (Claude Code
    /// expands them in an inline config too, run here). Red on v0.2.0: no
    /// such word.
    #[test]
    fn v021_derms_gateway_entry_is_inline_on_claude_codes_line() {
        let d = "/usr/local/lib/derm/derm-daemon";
        let w = claude_mcp_config(Some(d)).expect("a --mcp-config word");
        let json = w
            .strip_prefix("--mcp-config=")
            .unwrap_or_else(|| panic!("the = form: {w}"));
        assert!(json.starts_with('{'), "inline JSON, not a path: {json}");
        let v: serde_json::Value = serde_json::from_str(json).expect("JSON");
        let servers = v["mcpServers"].as_object().expect("mcpServers");
        assert_eq!(servers.keys().collect::<Vec<_>>(), [SERVER]);
        let file: serde_json::Value =
            serde_json::from_str(&gateway_entry("claude-code", d).unwrap().text).unwrap();
        assert_eq!(v["mcpServers"][SERVER], file["mcpServers"][SERVER]);
        assert_eq!(v["mcpServers"][SERVER]["command"], d);
        assert!(!json.contains('\n'), "one word: {json}");
        // No root-owned daemon: no entry.
        assert_eq!(claude_mcp_config(None), None);
    }

    /// 0.2.1, review round 1, H-1 (red first; research section 11): Claude
    /// Code 2.1.322 spawns its shell three times outside
    /// `CLAUDE_CODE_SHELL_PREFIX`, by `execFile` as its own child: the
    /// snapshot (`bash -c -l <script>`, which sources `HOME/.bashrc` and the
    /// login profile), the env probe (`bash -c env`) and each command's outer
    /// shell. Its shell is `CLAUDE_CODE_SHELL`, else `SHELL`, when the path
    /// holds "bash" and runs (offset 291100714). Both name the tool shell's
    /// `bash` entry, so all three run in the tool domain, where the store is
    /// hidden: run here with the real derm entry and the pinned Claude Code
    /// (strace: `<tool>/bash -c -l SNAPSHOT_FILE=...`, `<tool>/bash -c env`,
    /// each passed to `/bin/bash` as given). Red on `0044dc63`: `SHELL` is
    /// `/bin/bash`, and the VM's rcfile cases read the canary
    /// (r-20261215-1224).
    #[test]
    fn v021_h1_claude_codes_shell_is_the_tool_shells_bash_entry() {
        let id = ProjectId::of_real_path("/srv/a");
        let f = vec!["/srv/a".to_string()];
        let dir = "/var/lib/derm/agents/max/projects/.derm-tool";
        let mut env = project_env(&chat(&id, &f, "claude-code"));
        tool_shell_env("claude-code", dir, &mut env);
        let all = |k: &str| -> Vec<String> {
            env.iter()
                .filter(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .collect()
        };
        let entry = format!("{dir}/bash");
        assert_eq!(all("SHELL"), std::slice::from_ref(&entry), "{env:?}");
        assert_eq!(
            all("CLAUDE_CODE_SHELL"),
            std::slice::from_ref(&entry),
            "{env:?}"
        );
        assert_eq!(all("CLAUDE_CODE_SHELL_PREFIX"), [format!("{dir}/prefix")]);
        // The entry is there, and it is the tool shell (`mount::Role::Shell`:
        // the tool domain, then `/bin/bash` with the caller's words).
        let layer = crate::run::mount::project_layer(
            crate::run::mount::BWRAP,
            &crate::run::mount::ProjectLayer {
                account_home: ACCOUNT,
                project_dir: &layout::project_dir(ACCOUNT, &id),
                tool_hides: tool_cover(&chat(&id, &f, "claude-code")).hides,
                tool_reads: Vec::new(),
            },
        );
        assert!(layer
            .entry_names()
            .contains(&("bash", crate::run::mount::Role::Shell)));
        // Pi's and Codex's shells are not touched.
        for h in ["pi", "codex"] {
            let mut e = project_env(&chat(&id, &f, h));
            tool_shell_env(h, dir, &mut e);
            assert!(!e.iter().any(|(k, v)| k == "SHELL" && v == &entry), "{h}");
            assert!(!e.iter().any(|(k, _)| k == "CLAUDE_CODE_SHELL"), "{h}");
        }
    }

    /// 0.2.1, review round 2 (red first): with no usable bubblewrap, `wrap`
    /// builds no mount layer and so no tool shell (`chat.rs`, "no mount
    /// layer for this chat"), and an account chat used to start anyway, with
    /// `SHELL` left at `/bin/bash`: Claude Code's snapshot and every command
    /// then run in the chat's own domain, where the store is readable (H-1,
    /// and call 1a's hide). An account Claude Code chat with no tool shell
    /// entry now does not start (Codex since review round 3, M-2, below; Pi
    /// is not changed). Red on
    /// `f3dfd5b3`: it starts.
    #[test]
    fn v021_an_account_claude_code_chat_with_no_tool_shell_does_not_start() {
        let e = account_shell_refusal("claude-code", None).expect_err("no tool shell");
        assert!(
            e.contains("bubblewrap") && e.contains("does not start"),
            "{e}"
        );
        assert_eq!(
            account_shell_refusal(
                "claude-code",
                Some("/var/lib/derm/agents/max/projects/.derm-tool")
            ),
            Ok(())
        );
        for h in ["pi", "other"] {
            assert_eq!(account_shell_refusal(h, None), Ok(()), "{h}");
        }
    }

    /// 0.2.1, review round 3, M-2 (red first): Codex 0.167.2's shell snapshot
    /// is on by default (`features/src/lib.rs:1194-1199`) and, with no
    /// credential broker, runs `<shell> -lc` with a script that sources
    /// `$HOME/.bashrc` (`core/src/shell_snapshot.rs:587-602`,
    /// `shell-command/src/startup.rs:22-26`). With no layer that shell is the
    /// system bash in the chat's own domain, where the Codex sign-in folder
    /// is in reach: H-1's route. An account Codex chat with no tool shell now
    /// does not start either. Pi 1.6.0 runs `bash -c` and has no snapshot
    /// (`dist/utils/shell.js:17-18, 111-119`), so a Pi chat still starts.
    /// Red on `9cf26888`: a Codex chat starts.
    #[test]
    fn v021_m2_an_account_codex_chat_with_no_tool_shell_does_not_start() {
        let e = account_shell_refusal("codex", None).expect_err("no tool shell");
        assert!(
            e.contains("Codex") && e.contains("bubblewrap") && e.contains("does not start"),
            "{e}"
        );
        assert_eq!(
            account_shell_refusal(
                "codex",
                Some("/var/lib/derm/agents/max/projects/.derm-tool")
            ),
            Ok(())
        );
        assert_eq!(account_shell_refusal("pi", None), Ok(()));
    }
}
