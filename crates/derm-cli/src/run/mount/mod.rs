//! Lane PG (plan P9, P8's middle part, call 1a; `plans/parallel_build_
//! accounts.md` 8.4): one mount layer per account chat, made by bubblewrap
//! run as the account before the chat's Landlock domain, and the tool shell
//! that keeps the sign-in store from the commands a harness's tools run.
//!
//! Why bubblewrap, and why there (research in `plans/parallel/acctP_PG.md`):
//! - A thread with a Landlock filesystem domain cannot mount ("cannot modify
//!   filesystem topology, whether via mount(2) or pivot_root(2)", the
//!   kernel's Landlock docs; run in P fix 2, note CE 1.1 to 1.3), so the
//!   layer is made before the domain, by the helper as the account.
//! - On Ubuntu with `kernel.apparmor_restrict_unprivileged_userns = 1` only a
//!   program with an AppArmor profile that allows `userns` gets a working
//!   user namespace: `/usr/bin/bwrap` has one (`bwrap-userns-restrict`,
//!   apparmor 5.0.0~beta1-0ubuntu7 in resolute, the box's 3028 bytes, read);
//!   the box ran it as the account and `unshare` failed (box test Look out
//!   for 42). Its children are stacked `&bwrap//&unpriv_bwrap`, which allows
//!   every file, network and unix access and denies every capability.
//! - Unprivileged, bubblewrap maps the caller's uid alone (`write_uid_gid_map`,
//!   `bubblewrap.c:956-997` at v0.11.1): inside, root's and the person's files
//!   show the overflow uid (run here). Rule paths are therefore checked and
//!   made real outside ([`resolve`]) and opened inside with no link followed.
//! - No PID namespace: the daemon's join reads host pids (case 212), so the
//!   pids inside stay the host's. User and mount namespaces only.
//!
//! What it makes, in the chat's own mount namespace:
//! - a private `/tmp` and `/var/tmp` (tmpfs), and a private `/dev` with its
//!   own devpts instance (`--dev`, `bubblewrap.c:1370-1430`), so one chat
//!   opens no other chat's terminal (AI-4) and shares no temporary file;
//! - resolved's varlink sockets and the system bus covered by `/dev/null`
//!   (a connect to a path that is not a socket fails, `unix(7)`), so DNS and
//!   D-Bus do not leave by those sockets (P8, call 21), and so is a Codex
//!   app-server daemon's socket in the project home, where one started
//!   outside derm would run commands outside the chat's domain (SBT-5);
//! - the account's `projects/` covered by a tmpfs with this chat's own
//!   project bound back, so another project's home, temp and runtime
//!   folders, and the sockets in them, are not there (BT-18);
//! - the tool shell (call 1a), in a folder of that tmpfs the domain gives no
//!   write right to: its entries (`bash`, Claude Code's `prefix`, and in a
//!   Codex chat `sh`, `zsh`, `pwsh`, `powershell` and `cmd`, each a script
//!   whose interpreter is derm, F-2), its spec, and a marker, each a
//!   read-only bind of data the helper wrote (`--ro-bind-data`); the tool
//!   `bash` also covers bash's own file ([`BASH`]), in a Codex chat the tool
//!   `sh` `/bin/sh`'s;
//! - with the tool shell, a folder of links ([`NAMES_DIR`]), one for each of
//!   root's programs, each to the tool folder's `program` entry: with the
//!   tool folder, the agent's whole `PATH`;
//! - with the tool shell, the account's home and its `projects/` read-only,
//!   but for what the chat writes: Landlock covers no change of a mode, an
//!   owner or a time, and the tool shell's folder stands on these;
//! - in a Codex chat with the tool shell, the `.codex` of each folder on
//!   Codex's folder chain that its commands could write in, read-only for
//!   the chat's life, each such folder bound on itself so it cannot be
//!   renamed away (F-1 fix round 3, review RR2-1, [`config_args`]), bound
//!   before every mount inside them (fix round 4, RR3-1); a file there with
//!   another name refuses the start (RR3-2, [`ready_config_dir`]).
//!
//! Linux only, as `run/landlock`.

use serde::{Deserialize, Serialize};

use crate::run::user::landlock::{self, Spec};

/// Ubuntu's bubblewrap, the one program its AppArmor profile lets make a
/// user namespace (`profile bwrap /usr/bin/bwrap`).
pub(crate) const BWRAP: &str = "/usr/bin/bwrap";
/// The release derm's layer was read and run at (resolute's `bubblewrap
/// 0.11.1-1`, 80,424 bytes, the box's; `v0.11.1` at `124c4cdf`).
pub(crate) const VERIFIED_AT: &str = "0.11.1";
/// Sockets that would let a chat ask another process for a name or a
/// service: systemd-resolved's varlink sockets and the system D-Bus.
pub(crate) const HIDDEN_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/systemd/resolve/io.systemd.Resolve.Monitor",
    "/run/dbus/system_bus_socket",
];
/// SBT-5 (S box test): Codex 0.167.2's app-server control socket, under the
/// Codex home (`app_server_control_socket_path`, `app-server-transport/src/
/// transport/mod.rs:56-73`), which in an account chat was the project
/// home's `.codex` (`CODEX_HOME` unset, `HOME` the project home), and since
/// N-1 (d) is the project's own `.codex`; both are covered. Codex's TUI run
/// as the account outside derm starts a detached daemon that listens there
/// (`tui/src/startup_orchestration.rs:570-645`, `daemon_auto_start` on by
/// default, `features/src/lib.rs:1103-1108`); derm's own chats never use it,
/// since their `-c` pairs make Codex run embedded (`tui/src/daemon_startup.
/// rs:61-106`). Relative to the project home.
#[cfg(test)]
pub(crate) const CODEX_APP_SERVER_SOCKET: &str =
    ".codex/app-server-control/app-server-control.sock";
/// Review P2R-8: the socket's folder, which the layer covers whole.
pub(crate) const CODEX_APP_SERVER_DIR: &str = ".codex/app-server-control";
/// The tool shell's folder, under the account's `projects/` tmpfs.
pub(crate) const TOOL_DIR: &str = ".derm-tool";
/// The marker the tool shell probes: readable in the chat's domain, not in
/// a tool command's, so a tool shell inside one adds no second layer.
pub(crate) const MARKER: &str = "outer";
/// The tool shell's own `bash` entry, which a tool command may read: beside
/// it the marker says something ([`marker_says`]).
pub(crate) const SHELL_ENTRY: &str = "bash";
/// bash by its system path (`/usr/bin/bash` names the same file). In a layer
/// with the tool shell that file is the tool `bash`: an agent that does not
/// find the shell derm names looks there (read and run: Pi 1.6.0's
/// `getShellConfig` with no `shellPath`; Codex 0.167.2 after `which`; Claude
/// Code 2.1.322 and 2.1.357 when `SHELL` does not start).
pub(crate) const BASH: &str = "/bin/bash";
/// Where the tool folder holds bash's own file, which the entries start.
pub(crate) const REAL_BASH: &str = "real/bash";
/// The tool folder's entry for every program the agent starts by its name
/// ([`Role::Program`]).
pub(crate) const PROGRAM: &str = "program";
/// The folder of links to [`PROGRAM`], beside the tool folder: a private
/// tmpfs the stage inside the layer fills before the chat's domain
/// ([`link_programs`]), which gives it no write right.
pub(crate) const NAMES_DIR: &str = ".derm-names";
/// P2B-2: Claude Code's `CLAUDE_CODE_SHELL_PREFIX`, one program that takes
/// one command string. Claude Code 2.1.322 runs a stdio MCP server as the
/// whole prefix with the server's quoted command line as its one argument
/// (no split), and a Bash command or hook as `'<prefix>' '<command>'` when
/// the prefix has no " -" (`Gwe`); `<dir>/bash -c` split for the second and
/// was spawned whole, and failed, for the first ([`prefix_script`]).
pub(crate) const PREFIX: &str = "prefix";
/// Review B-2 (G4): a driven Codex chat's `SHELL`, which Codex 0.167.2 runs
/// as `$SHELL -lc <line>` for a hook when the thread has no single local
/// environment (`hooks/src/engine/command_runner.rs:444-460, 499-504`), and a
/// driver picks the environments. [`Role::Hook`].
pub(crate) const HOOK_SHELL: &str = "hook-shell";

/// The layer's description, inside the chat's spec.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Layer {
    /// bubblewrap, by its checked real path.
    pub bwrap: String,
    /// Folders that get a private tmpfs.
    pub tmpfs: Vec<String>,
    /// A private `/dev` with its own devpts instance.
    pub dev: bool,
    /// Socket files covered by `/dev/null`, where they are sockets.
    pub hide: Vec<String>,
    /// The account's `projects/`, covered by a tmpfs...
    pub projects: Option<String>,
    /// ...with this project's own folder bound back.
    pub project: Option<String>,
    /// The tool shell (call 1a): the store paths a tool command may not reach.
    /// Empty: no tool shell.
    pub tool_hides: Vec<String>,
    /// Review P2R-8: folders covered by an empty read-only tmpfs, made if
    /// missing, so a socket bound there after the chat starts (Codex's
    /// app-server daemon, run as the account outside derm) is not in its
    /// view. After the project is bound back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cover_dirs: Vec<String>,
    /// F-2 (P2R-2, wave A3): a Codex chat's tool folder also holds every
    /// shell name Codex 0.167.2 can resolve by `PATH` ([`CODEX_SHELL_NAMES`]):
    /// `sh` and `zsh` as the tool shell, `pwsh`, `powershell` and `cmd` as
    /// derm's refusal.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub codex_shells: bool,
    /// F-2: the system shell paths covered, inside the layer, by the tool
    /// folder's `sh` (Codex runs the literal `/bin/sh` for a shell name it
    /// does not know). Each is bound at its real path, outside links read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shell_over: Vec<String>,
    /// N-1 (d): folders under a [`Layer::tool_hides`] folder that the tool
    /// domain may still read (a Codex chat's `shell_snapshots`, `skills` and
    /// `tmp/arg0-linux`, `project::CODEX_TOOL_READS`), and nothing else.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_reads: Vec<String>,
    /// F-1 fix round 3, review RR2-1: in a Codex chat, each folder on
    /// Codex's folder chain that a tool command could write in, whose
    /// `.codex` (Codex's project config layer) is read-only in the layer for
    /// the chat's life ([`config_args`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_dirs: Vec<ConfigDir>,
    /// G4: in a chat that a program drives, root's folder with the harness's
    /// policy file, and the folder of `/etc` it goes over, read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<[String; 2]>,
    /// G4: what that file's hook reads in the tool folder ([`GATE_FILE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<LayerChat>,
    /// What the chat writes in the account's home outside `projects/` (its
    /// sign-in store, a Pi chat's agent folder), by real path: bound back
    /// writable over the read-only home ([`Layer::home`]). [`run`] sets it
    /// from the chat's own write rights.
    #[serde(skip)]
    pub writes: Vec<String>,
}

/// G4: in the tool folder, the [`LayerChat`] of a chat that a program drives.
pub(crate) const GATE_FILE: &str = "gate.json";

/// G4: the chat and its bridge folder, for the hook of root's policy file,
/// whose own arguments are the same in every chat of the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LayerChat {
    pub bridge: String,
    pub chat: String,
}

/// F-1 fix round 3, review RR2-1: one folder Codex 0.167.2 reads a project
/// config layer from (`<dir>/.codex/config.toml`, and that folder's
/// `hooks.json` and `rules`; `discover_project_layers`, `config/src/loader/
/// mod.rs:1835-1945` at `rust-v0.167.2`), again for every new thread, a
/// `/cd` and an MCP reload, not only at its start (V by run: a project
/// config created after the first thread started its server in the
/// second). `dir` is at or under `base`, a folder the chat's tool commands
/// write, so they could write `dir/.codex` too.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ConfigDir {
    pub base: String,
    pub dir: String,
}

/// The name of Codex's project config folder in each folder of its chain.
pub(crate) const CODEX_CONFIG_DIR: &str = ".codex";

impl Layer {
    /// The tool shell's folder inside the layer.
    pub(crate) fn tool_dir(&self) -> Option<String> {
        let p = self.projects.as_ref()?;
        (!self.tool_hides.is_empty()).then(|| format!("{}/{TOOL_DIR}", p.trim_end_matches('/')))
    }

    /// The account's home, by its real path, in a layer with the tool shell.
    fn home(&self) -> Option<String> {
        self.tool_dir()?;
        let home = std::path::Path::new(self.projects.as_ref()?).parent()?;
        Some(real(&home.to_string_lossy()))
    }

    /// F-2 (a′): the layer of a Codex chat, whose model picks the shell of
    /// each `exec_command` call. Only with a tool shell.
    pub(crate) fn for_codex(mut self) -> Layer {
        if self.tool_dir().is_some() {
            self.codex_shells = true;
            self.shell_over = CODEX_SHELL_OVER.iter().map(|s| s.to_string()).collect();
        }
        self
    }

    /// The program names the tool folder holds as entries (each derm, by
    /// its shebang), with their roles.
    pub(crate) fn entry_names(&self) -> Vec<(&'static str, Role)> {
        let mut v = vec![
            ("bash", Role::Shell),
            (PREFIX, Role::Prefix),
            (PROGRAM, Role::Program),
        ];
        if self.codex_shells {
            v.extend([("sh", Role::Sh), ("zsh", Role::Shell)]);
            v.extend(CODEX_REFUSED.iter().map(|n| (*n, Role::Refuse)));
            if self.gate.is_some() {
                v.push((HOOK_SHELL, Role::Hook));
            }
        }
        v
    }
}

/// [`NAMES_DIR`] beside the tool folder `dir`.
pub(crate) fn names_beside(dir: &str) -> String {
    let dir = std::path::Path::new(dir).with_file_name(NAMES_DIR);
    dir.to_string_lossy().into_owned()
}

/// What the stage inside the layer links, before the chat's domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Links {
    /// The links' folder.
    pub names: String,
    /// What each link names: the [`PROGRAM`] entry.
    pub entry: String,
}

/// `p` made real, or as written when it is not there.
fn real(p: &str) -> String {
    std::fs::canonicalize(p).map_or(p.to_string(), |r| r.to_string_lossy().into_owned())
}

/// F-2: the shell names Codex 0.167.2 resolves by `which` on its `PATH`
/// (`ShellType` by name, `shell-command/src/shell_detect.rs:39-59`, and
/// `get_shell_path`, `:205-229`, at `rust-v0.167.2`; copied from that
/// source, rules 9.12). A name it does not know runs the literal `/bin/sh`
/// (`ultimate_fallback_shell`, `:328-347`), which [`CODEX_SHELL_OVER`] covers.
#[cfg(test)]
pub(crate) const CODEX_SHELL_NAMES: &[&str] = &["zsh", "bash", "sh", "pwsh", "powershell", "cmd"];
/// F-2: the names derm refuses in an account Codex chat on Linux (bash
/// cannot run PowerShell's `-NoProfile -Command` or cmd's `/c`, `core/src/
/// shell.rs:24-51` at `rust-v0.167.2`).
pub(crate) const CODEX_REFUSED: &[&str] = &["pwsh", "powershell", "cmd"];
/// F-2: the system shell paths a Codex layer covers with the tool `sh`.
pub(crate) const CODEX_SHELL_OVER: &[&str] = &["/bin/sh", "/usr/bin/sh"];
/// F-2, condition C2-1: the first argument of every tool entry's shebang
/// (`#!<derm> --derm-tool-entry=<role>:<dir>`). Linux passes the rest of
/// the line after the interpreter as one argument, then the script's path,
/// then the caller's arguments (`load_script`, `fs/binfmt_script.c` at
/// v6.18), so derm itself is the first program that runs.
pub(crate) const ENTRY_FLAG: &str = "--derm-tool-entry=";
/// Linux reads a shebang line from the first `BINPRM_BUF_SIZE` (256) bytes
/// (`include/uapi/linux/binfmts.h` at v6.18): a line over 256 bytes is cut
/// silently (review R1-6, run); derm refuses a line (with its newline) over
/// 255.
pub(crate) const SHEBANG_MAX: usize = 255;
/// F-2: what a refused name prints, before exit 126.
pub(crate) const REFUSAL: &str = "derm: only bash runs in an account Codex chat";

/// What a tool entry does once derm runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The tool shell: the tool domain, then `/bin/bash` with the caller's
    /// arguments.
    Shell,
    /// As `Shell`, with bash named `sh` (POSIX mode, as `/bin/sh` is).
    Sh,
    /// Claude Code's prefix ([`PREFIX`]): one command string.
    Prefix,
    /// A shell derm does not run here: [`REFUSAL`], exit 126.
    Refuse,
    /// [`HOOK_SHELL`]: `-c` or `-lc` and one line, run by bash with no
    /// start-up file, no `BASH_ENV` or `ENV` and no exported function, in the
    /// tool domain.
    Hook,
    /// [`PROGRAM`]: the tool domain, then root's program of the name the
    /// entry was started by (a link's, [`link_programs`]).
    Program,
}

impl Role {
    fn word(self) -> &'static str {
        match self {
            Role::Shell => "shell",
            Role::Sh => "sh",
            Role::Prefix => "prefix",
            Role::Refuse => "refuse",
            Role::Hook => "hook",
            Role::Program => "program",
        }
    }
    fn from_word(w: &str) -> Option<Role> {
        [
            Role::Shell,
            Role::Sh,
            Role::Prefix,
            Role::Refuse,
            Role::Hook,
            Role::Program,
        ]
        .into_iter()
        .find(|r| r.word() == w)
    }
}

/// What the layer for a project chat is.
pub(crate) struct ProjectLayer<'a> {
    pub account_home: &'a str,
    pub project_dir: &'a str,
    /// The harness's sign-in store folder, when the harness has a tool
    /// shell route (Claude Code, Codex), and a Codex chat's Codex home
    /// (N-1 (d); `project::tool_cover`).
    pub tool_hides: Vec<String>,
    /// What the tool domain may still read under those (N-1 (d)).
    pub tool_reads: Vec<String>,
}

/// The layer for one project chat.
pub(crate) fn project_layer(bwrap: &str, p: &ProjectLayer) -> Layer {
    Layer {
        bwrap: bwrap.to_string(),
        tmpfs: vec!["/tmp".into(), "/var/tmp".into()],
        dev: true,
        hide: HIDDEN_SOCKETS.iter().map(|s| s.to_string()).collect(),
        projects: Some(format!("{}/projects", p.account_home.trim_end_matches('/'))),
        project: Some(p.project_dir.to_string()),
        tool_hides: p.tool_hides.clone(),
        // Every chat, whatever its harness: a Codex daemon in the project
        // home is in reach of any of the project's chats. N-1 (d): and in
        // the project's own Codex home, which an account Codex chat's
        // `CODEX_HOME` names (`layout::codex_home`); the socket's folder is
        // relative to the Codex home (`app-server-transport/src/transport/
        // mod.rs:56-73`), so it is `.codex/app-server-control` there too.
        cover_dirs: vec![
            format!(
                "{}/home/{CODEX_APP_SERVER_DIR}",
                p.project_dir.trim_end_matches('/')
            ),
            format!(
                "{}/{CODEX_APP_SERVER_DIR}",
                p.project_dir.trim_end_matches('/')
            ),
        ],
        codex_shells: false,
        shell_over: Vec::new(),
        tool_reads: p.tool_reads.clone(),
        config_dirs: Vec::new(),
        policy: None,
        gate: None,
        writes: Vec::new(),
    }
}

/// The chat's own spec with the layer in place: what the stage inside the
/// layer applies (`resolved`, no setup or checks, done outside), and the
/// tool shell's spec (the same domain without the store and the marker).
pub(crate) struct Stages {
    pub inner: Spec,
    pub tool: Option<Spec>,
}

/// Each path checked as [`landlock::rule_fd`] checks it (a link on the way must
/// be root's) and made real, outside the layer; a path that is not there
/// yet stays as written (a folder the layer itself makes), since inside it is
/// opened with no link followed at any part.
pub(crate) fn resolve(paths: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for p in paths {
        let real = match landlock::rule_fd(p)? {
            Some(_) => std::fs::canonicalize(p)
                .map_err(|e| format!("{p}: {e}"))?
                .to_string_lossy()
                .into_owned(),
            None => p.clone(),
        };
        out.push(real);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The two specs the layer runs: the chat's, and its tool commands'.
pub(crate) fn stages(spec: &Spec, layer: &Layer) -> Result<Stages, String> {
    let mut inner = spec.clone();
    inner.mount = None;
    inner.setup = None;
    inner.check_network = false;
    inner.reprobe_secs = 0;
    inner.resolved = true;
    if layer.dev {
        // Inside, `/dev/ptmx` is bubblewrap's link to `pts/ptmx`, which the
        // `/dev/pts` rule covers (`bubblewrap.c` SETUP_MOUNT_DEV).
        inner.write.retain(|w| w != "/dev/ptmx");
    }
    if let Some(dir) = layer.tool_dir() {
        inner.links = Some(Links {
            names: names_beside(&dir),
            entry: format!("{dir}/{PROGRAM}"),
        });
        // The agent runs each link in the names folder, which stands beside
        // the tool folder; both are read and run in its domain.
        inner.exec.push(names_beside(&dir));
        inner.exec.push(dir);
    }
    inner.read = resolve(&inner.read)?;
    inner.exec = resolve(&inner.exec)?;
    inner.write = resolve(&inner.write)?;
    inner.unix = resolve(&inner.unix)?;
    let tool = match layer.tool_dir() {
        None => None,
        Some(dir) => {
            let hides: Vec<String> = resolve(&layer.tool_hides)?;
            let mut t = inner.clone();
            // F-1: the listing is the chat's, never a tool command's.
            t.codex_mcp = None;
            t.links = None;
            let keep = |v: &mut Vec<String>| v.retain(|p| !hides.contains(p) && *p != dir);
            keep(&mut t.read);
            keep(&mut t.exec);
            keep(&mut t.write);
            keep(&mut t.unix);
            for (n, _) in layer.entry_names() {
                t.exec.push(format!("{dir}/{n}"));
            }
            t.exec.push(format!("{dir}/{REAL_BASH}"));
            // G4: Codex runs derm's hook through the tool shell.
            if layer.gate.is_some() {
                t.read.push(format!("{dir}/{GATE_FILE}"));
            }
            // N-1 (d): a read, and no more, of what the tool shell needs
            // under a hidden folder (a Codex chat's shell snapshot).
            t.read.extend(resolve(&layer.tool_reads)?);
            t.read.sort();
            t.read.dedup();
            Some(t)
        }
    };
    Ok(Stages { inner, tool })
}

/// F-2, condition C2-1: a tool entry, one script whose interpreter is
/// derm itself, so no shell starts in the chat's own domain before derm has
/// made the tool domain (review R-1: a `#!/bin/bash` entry read `BASH_ENV`
/// and `BASH_FUNC_*` there; a `#!/bin/sh` one bound over `/bin/sh` would
/// loop). The harness's shell route runs it with the shell's own arguments
/// (Codex's `bash` found on `PATH`, `shell_detect.rs:205-247` at
/// `rust-v0.167.2`; Claude Code reaches [`Role::Prefix`]).
pub(crate) fn entry_script(derm: &str, dir: &str, role: Role) -> String {
    format!("#!{derm} {ENTRY_FLAG}{}:{dir}\n", role.word())
}

/// Whether derm's path and the tool folder fit an entry's shebang: no
/// space or tab in derm's path (the kernel ends the interpreter there), and
/// the longest line within [`SHEBANG_MAX`].
pub(crate) fn entry_fits(derm: &str, dir: &str) -> Result<(), String> {
    if derm.contains([' ', '\t']) || !plain(derm) || !plain(dir) {
        return Err(format!(
            "{derm} or {dir} cannot be written in a script's first line"
        ));
    }
    let longest = [
        Role::Shell,
        Role::Sh,
        Role::Prefix,
        Role::Refuse,
        Role::Hook,
        Role::Program,
    ]
    .into_iter()
    .map(|r| entry_script(derm, dir, r).len())
    .max()
    .unwrap_or(0);
    if longest > SHEBANG_MAX {
        return Err(format!(
            "the tool shell's first line would be {longest} bytes, over Linux's {SHEBANG_MAX} (a shorter path for derm or the account's home)"
        ));
    }
    Ok(())
}

/// The tool shell's files, by name in its folder, as the layer binds them.
pub(crate) fn tool_files(
    layer: &Layer,
    derm: &str,
    dir: &str,
    spec: Vec<u8>,
) -> Vec<(&'static str, Vec<u8>)> {
    let mut v: Vec<(&'static str, Vec<u8>)> = layer
        .entry_names()
        .into_iter()
        .map(|(n, r)| (n, entry_script(derm, dir, r).into_bytes()))
        .collect();
    v.push(("tool.json", spec));
    v.push((
        MARKER,
        b"derm's tool shell adds its domain where this can be read\n".to_vec(),
    ));
    if let Some(json) = layer.gate.as_ref().and_then(|g| serde_json::to_vec(g).ok()) {
        v.push((GATE_FILE, json));
    }
    v
}

/// F-2: what the layer binds, each destination with its bytes: the tool
/// folder's files, then the tool `sh` over each of `covers` (the layer's
/// [`Layer::shell_over`], each made real outside, [`shell_covers`]).
pub(crate) fn layer_files(
    layer: &Layer,
    derm: &str,
    dir: &str,
    spec: Vec<u8>,
    covers: &[String],
) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = tool_files(layer, derm, dir, spec)
        .into_iter()
        .map(|(n, b)| (format!("{dir}/{n}"), b))
        .collect();
    for c in covers {
        v.push((c.clone(), entry_script(derm, dir, Role::Sh).into_bytes()));
    }
    v
}

/// F-2: the real files [`Layer::shell_over`] names, each checked as a rule
/// path is (a link on the way must be root's, [`resolve`]) and made real,
/// so bubblewrap binds the cover on the file itself (`/bin/sh` and
/// `/usr/bin/sh` are links to `dash` on Ubuntu); one that is not there is
/// left out.
///
/// Fix round 1, R1-2: each cover must be a plain POSIX shell that is not
/// bash ([`cover_problem`]), or the start is refused with the reason.
pub(crate) fn shell_covers(layer: &Layer) -> Result<Vec<String>, String> {
    let real = resolve(&layer.shell_over)?;
    let covers: Vec<String> = real
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .collect();
    if covers.is_empty() {
        return Ok(covers);
    }
    let bash = std::fs::canonicalize("/bin/bash")
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|e| format!("/bin/bash: {e}"))?;
    for c in &covers {
        if let Some(why) = cover_problem(c, &bash) {
            return Err(why);
        }
    }
    Ok(covers)
}

/// The POSIX shells a cover may be: each runs one program for one name.
pub(crate) const COVER_SHELLS: &[&str] = &["dash", "sh", "mksh", "ksh", "posh"];

/// R1-2: why the real file `cover` (what `/bin/sh` names) cannot be covered
/// by the tool `sh`, given bash's real file. Bash: the entry execs
/// `/bin/bash`, which would be the entry again, a loop. Anything else not a
/// plain POSIX shell (busybox, whose applets share its file): every program
/// linked to it would become the tool `sh`.
pub(crate) fn cover_problem(cover: &str, bash: &str) -> Option<String> {
    if cover == bash {
        return Some(format!(
            "this system's /bin/sh is bash ({cover}); a Codex account chat needs /bin/sh to be another program, such as dash"
        ));
    }
    let name = cover.rsplit('/').next().unwrap_or(cover);
    (!COVER_SHELLS.contains(&name)).then(|| {
        format!(
            "this system's /bin/sh is {cover}, not one of {}; derm covers /bin/sh in a Codex account chat only where it is its own program (busybox is not covered)",
            COVER_SHELLS.join(", ")
        )
    })
}

/// Whether `s` can sit inside a single-quoted shell word and a bubblewrap
/// argument: absolute, no quote, no control character.
pub(crate) fn plain(s: &str) -> bool {
    s.starts_with('/') && !s.contains('\'') && !s.chars().any(char::is_control)
}

/// Second review F3: makes `full` (a cover folder under the project folder
/// `base`) a real folder, walking from `base` one part at a time with no
/// link followed and making what is missing (0700, as the account), so
/// bubblewrap, which follows links on a destination, mounts the cover there
/// and nowhere else. A link or a file on the way refuses the start.
pub(crate) fn ensure_cover_dir(base: &str, full: &str) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let rel = full
        .strip_prefix(base.trim_end_matches('/'))
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| format!("{full} is not under {base}"))?;
    let open = |at: i32, name: &CString| -> std::io::Result<OwnedFd> {
        // SAFETY: `name` is a C string that lives across the call.
        let fd = unsafe {
            libc::openat(
                at,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a descriptor we just opened and own.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let c = |s: &str| CString::new(s).map_err(|_| format!("{full}: a NUL in the path"));
    let mut cur = open(libc::AT_FDCWD, &c(base)?).map_err(|e| format!("{base}: {e}"))?;
    let mut shown = base.trim_end_matches('/').to_string();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return Err(format!("{full}: not a plain path"));
        }
        shown = format!("{shown}/{part}");
        let name = c(part)?;
        let next = match open(cur.as_raw_fd(), &name) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                // SAFETY: as above; `cur` is an open folder.
                if unsafe { libc::mkdirat(cur.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        return Err(format!("{shown}: {e}"));
                    }
                }
                open(cur.as_raw_fd(), &name).map_err(|e| format!("{shown}: {e}"))?
            }
            Err(e) => {
                return Err(format!(
                    "{shown} is a link or not a folder ({e}); remove it and start the chat again"
                ))
            }
        };
        cur = next;
    }
    Ok(())
}

/// F-1 fix round 3, review RR2-1: readies one [`ConfigDir`] before the
/// layer, as the account. It walks from `base` to `dir` one part at a time
/// with no link followed, making nothing (a link, a missing part or a part
/// that is not a folder refuses the start: bubblewrap follows links on a
/// destination, and Codex keeps the links in its folder,
/// `canonicalize_existing_preserving_symlinks`). Then `dir/.codex`, with no
/// link followed: a folder or a file is bound read-only as it is; a missing
/// one is made (0755, empty) so it can be, which `Ok(true)` says (fail
/// safe: a tool command could otherwise make it during the chat, and Codex
/// reads a project layer from a folder made after its start, V by run);
/// anything else, such as a link, refuses the start, and so does a folder
/// holding a hard-linked file ([`no_hard_links`], RR3-2). Codex's own sandbox
/// does the same for its commands: `<root>/.codex` read-only, made as an
/// empty read-only folder when missing (`default_read_only_subpaths_for_
/// writable_root`, `protocol/src/permissions.rs:2360-2401`;
/// `append_missing_read_only_subpath_args`, `linux-sandbox/src/bwrap.rs:
/// 1299-1306` at `rust-v0.167.2`).
pub(crate) fn ready_config_dir(c: &ConfigDir) -> Result<bool, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let base = c.base.trim_end_matches('/');
    let rel = if c.dir == base {
        ""
    } else {
        c.dir
            .strip_prefix(base)
            .and_then(|r| r.strip_prefix('/'))
            .ok_or_else(|| format!("{} is not under {base}", c.dir))?
    };
    let open = |at: i32, name: &CString| -> std::io::Result<OwnedFd> {
        // SAFETY: `name` is a C string that lives across the call.
        let fd = unsafe {
            libc::openat(
                at,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a descriptor we just opened and own.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let cs = |s: &str| CString::new(s).map_err(|_| format!("{}: a NUL in the path", c.dir));
    let mut cur = open(libc::AT_FDCWD, &cs(base)?)
        .map_err(|e| format!("{base} is a link or not a folder ({e})"))?;
    let mut shown = base.to_string();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return Err(format!("{}: not a plain path", c.dir));
        }
        shown = format!("{shown}/{part}");
        cur = open(cur.as_raw_fd(), &cs(part)?).map_err(|e| {
            format!("{shown} is a link or not a folder ({e}); Codex reads its project config there, so derm cannot keep it from this chat's commands; remove the link and start the chat again")
        })?;
    }
    let name = cs(CODEX_CONFIG_DIR)?;
    // SAFETY: a zeroed stat filled by fstatat on an open folder.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::fstatat(
            cur.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    let at = format!("{shown}/{CODEX_CONFIG_DIR}");
    if r != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(format!("{at}: {e}"));
        }
        // SAFETY: as above; `cur` is an open folder.
        if unsafe { libc::mkdirat(cur.as_raw_fd(), name.as_ptr(), 0o755) } != 0 {
            return Err(format!("{at}: {}", std::io::Error::last_os_error()));
        }
        return Ok(true);
    }
    match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => {
            let codex = open(cur.as_raw_fd(), &name).map_err(|e| format!("{at}: {e}"))?;
            let mut seen = 0usize;
            no_hard_links(&codex, &at, 0, &mut seen)?;
            Ok(false)
        }
        libc::S_IFREG => Ok(false),
        _ => Err(format!(
            "{at} is a link or not a folder or file; Codex reads its project config there, so derm cannot keep it from this chat's commands; remove it and start the chat again"
        )),
    }
}

/// The most entries, and the deepest folder, [`no_hard_links`] reads in one
/// `.codex` before it refuses the start rather than leave a file unread.
const CONFIG_DIR_ENTRIES: usize = 4096;
const CONFIG_DIR_DEPTH: usize = 16;

/// F-1 fix round 4, review RR3-2: a read-only bind keeps out writes
/// through its own names only, so a regular file in a covered `.codex`
/// that has another name (a hard link made before the chat, from a folder
/// a command writes) could be written through that name mid-chat (V by run:
/// the re-review's `hardlinkBypass=1`). Every regular file in `dir` (an
/// open `.codex`, read with no link followed), at any depth, with
/// `st_nlink > 1` refuses the start, as a link at `.codex` does. A folder
/// over [`CONFIG_DIR_ENTRIES`] entries or [`CONFIG_DIR_DEPTH`] deep refuses
/// it too (fail closed). Links inside are left as they are: Codex refuses
/// none, and `config.toml` as a link already refuses the start
/// (`codex_project::refusal`).
fn no_hard_links(
    dir: &std::os::fd::OwnedFd,
    shown: &str,
    depth: usize,
    seen: &mut usize,
) -> Result<(), String> {
    use std::ffi::CStr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if depth > CONFIG_DIR_DEPTH {
        return Err(format!(
            "{shown} is more than {CONFIG_DIR_DEPTH} folders deep inside .codex, so derm cannot check it is not linked elsewhere; Codex reads its project config there; flatten it and start the chat again"
        ));
    }
    // SAFETY: dup of a descriptor we own; fdopendir takes the copy and
    // closedir closes it.
    let copy = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(format!("{shown}: {}", std::io::Error::last_os_error()));
    }
    let d = unsafe { libc::fdopendir(copy) };
    if d.is_null() {
        let e = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so the copy is still ours.
        unsafe { libc::close(copy) };
        return Err(format!("{shown}: {e}"));
    }
    let mut names: Vec<std::ffi::CString> = Vec::new();
    loop {
        // SAFETY: `d` is an open DIR stream, read on this thread only.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        // SAFETY: d_name is a NUL-terminated name in the entry just read.
        let n = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if n.to_bytes() == b"." || n.to_bytes() == b".." {
            continue;
        }
        *seen += 1;
        if *seen > CONFIG_DIR_ENTRIES {
            // SAFETY: closes the stream and the copy.
            unsafe { libc::closedir(d) };
            return Err(format!(
                "{shown} holds more than {CONFIG_DIR_ENTRIES} entries, so derm cannot check none is linked elsewhere; Codex reads its project config there; trim it and start the chat again"
            ));
        }
        names.push(n.to_owned());
    }
    // SAFETY: closes the stream and the copy.
    unsafe { libc::closedir(d) };
    for n in names {
        let at = format!("{shown}/{}", n.to_string_lossy());
        // SAFETY: a zeroed stat filled by fstatat on an open folder.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                n.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(format!("{at}: {}", std::io::Error::last_os_error()));
        }
        match st.st_mode & libc::S_IFMT {
            libc::S_IFREG if st.st_nlink > 1 => {
                return Err(format!(
                    "{at} has {} names (a hard link): a command could change it through another one while the chat runs, though derm keeps .codex read-only; Codex reads its project config there; replace it with a copy (cp, then mv over it) and start the chat again",
                    st.st_nlink
                ))
            }
            libc::S_IFDIR => {
                // SAFETY: as in `ready_config_dir`'s `open`.
                let fd = unsafe {
                    libc::openat(
                        dir.as_raw_fd(),
                        n.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(format!("{at}: {}", std::io::Error::last_os_error()));
                }
                // SAFETY: a descriptor we just opened and own.
                let sub = unsafe { OwnedFd::from_raw_fd(fd) };
                no_hard_links(&sub, &at, depth + 1, seen)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// RR2-1: the `.codex` folders [`ready_config_dir`] made, removed when the
/// chat ends if still empty (`rmdir` removes only an empty folder); one
/// line when one cannot be, and it stays (an empty folder Codex reads as
/// an empty layer).
fn remove_made(made: &[String]) {
    for m in made {
        if let Err(e) = std::fs::remove_dir(m) {
            eprintln!(
                "derm {}: {m}, which derm made for this chat, stays ({e})",
                landlock::SUBCOMMAND
            );
        }
    }
}

/// RR2-1: bubblewrap's words for [`Layer::config_dirs`]: each folder bound
/// on itself (shallowest first), so a command can neither rename nor
/// remove it and put another `.codex` in its place (V by run: a read-only
/// `.codex` alone let `mv <dir> <dir>2` and a new `<dir>/.codex` through),
/// then each `.codex` bound read-only on itself, for the chat and its
/// commands alike (one mount namespace; Landlock cannot take a path out of
/// a folder a domain writes, `auto_A3_n1.md` Look out for 4).
///
/// F-1 fix round 4, review RR3-1: bubblewrap binds from the old root, so a
/// later bind of a folder puts the host's tree back over every earlier
/// mount inside it (V by run, 0.9.0: a self-bind of the project home after
/// SBT-5's cover showed the host's socket again). So [`argv`] emits these
/// in two places, each before every mount that may sit inside them:
/// `in_project` true takes the folders at or under `project` (the project
/// bound back), emitted right after that bind and before the covers and
/// the tool folder; false takes the rest, emitted right after `/` is bound
/// and before `/dev`, the private temp folders and the covered
/// `projects/`. SBT-5's cover inside a covered `.codex` still mounts: the
/// helper made its folder before the layer ([`ensure_cover_dir`]), and
/// bubblewrap mounts on a folder there without writing (V by run).
pub(crate) fn config_args(
    dirs: &[ConfigDir],
    project: Option<&str>,
    in_project: bool,
) -> Vec<String> {
    let inside = |p: &str| {
        project.is_some_and(|own| {
            let own = own.trim_end_matches('/');
            p == own || p.strip_prefix(own).is_some_and(|r| r.starts_with('/'))
        })
    };
    let mut d: Vec<&str> = dirs
        .iter()
        .map(|c| c.dir.as_str())
        .filter(|p| inside(p) == in_project)
        .collect();
    d.sort_by_key(|p| (p.matches('/').count(), *p));
    d.dedup();
    let mut a = Vec::new();
    for p in &d {
        a.extend(["--bind".to_string(), p.to_string(), p.to_string()]);
    }
    for p in &d {
        let c = format!("{}/{CODEX_CONFIG_DIR}", p.trim_end_matches('/'));
        a.extend(["--ro-bind".to_string(), c.clone(), c]);
    }
    a
}

/// bubblewrap's arguments, before `--`. `data` names, per tool file, the
/// descriptor its bytes are read from (`--ro-bind-data FD DEST`), and `info`
/// the descriptor bubblewrap writes the child's pid to.
pub(crate) fn argv(layer: &Layer, data: &[(i32, String)], info: Option<i32>) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--unshare-user".into(),
        "--die-with-parent".into(),
        "--bind".into(),
        "/".into(),
        "/".into(),
    ];
    // RR3-1: chain folders outside the project, before anything mounts
    // inside them (the covered `projects/` may be).
    // Review RR4-1: `ConfigDir::dir` is a real path, so it is compared with
    // the project's real path: under a link on the account's path the
    // project home's binds went here, and the project's bind undid them.
    let own = layer
        .project
        .as_deref()
        .filter(|_| layer.projects.is_some())
        .map(real);
    let own = own.as_deref();
    // Before anything mounts inside it: the account's home read-only, then
    // what the chat writes there, each on itself.
    if let Some(home) = layer.home() {
        a.extend(["--ro-bind".into(), home.clone(), home]);
        for w in &layer.writes {
            a.extend(["--bind".into(), w.clone(), w.clone()]);
        }
    }
    a.extend(config_args(&layer.config_dirs, own, false));
    if layer.dev {
        a.extend(["--dev".into(), "/dev".into()]);
    }
    for t in &layer.tmpfs {
        a.extend([
            "--perms".into(),
            "01777".into(),
            "--tmpfs".into(),
            t.clone(),
        ]);
    }
    if let (Some(all), Some(project)) = (&layer.projects, &layer.project) {
        a.extend([
            "--perms".into(),
            "0755".into(),
            "--tmpfs".into(),
            all.clone(),
        ]);
        a.extend(["--bind".into(), project.clone(), project.clone()]);
        // RR3-1: chain folders in the project (its home), after it is bound
        // back and before SBT-5's covers and the tool folder, which their
        // binds would otherwise undo.
        a.extend(config_args(&layer.config_dirs, own, true));
        // Second review F3: before the tool shell's folder, so a cover that
        // lands on it fails bubblewrap's `--dir` there.
        for d in &layer.cover_dirs {
            a.extend([
                "--perms".into(),
                "0555".into(),
                "--tmpfs".into(),
                d.clone(),
                "--remount-ro".into(),
                d.clone(),
            ]);
        }
        if let Some(dir) = layer.tool_dir() {
            a.extend(["--perms".into(), "0755".into(), "--dir".into(), dir.clone()]);
            let names = layer.entry_names();
            let exec = |dest: &str| {
                dest.strip_prefix(&format!("{dir}/"))
                    .is_none_or(|n| names.iter().any(|(e, _)| *e == n))
            };
            for (fd, dest) in data {
                // F-2: an entry, or a cover outside the folder (a shell).
                let perms = if exec(dest) { "0555" } else { "0444" };
                a.extend([
                    "--perms".into(),
                    perms.into(),
                    "--ro-bind-data".into(),
                    fd.to_string(),
                    dest.clone(),
                ]);
            }
            // bash's own file, taken from outside the layer, for the entries;
            // then the tmpfs this folder is in, read-only: the project bound
            // back in it is a mount of its own and stays writable.
            let bash = format!("{dir}/{REAL_BASH}");
            a.extend(["--ro-bind".into(), real(BASH), bash]);
            let names = names_beside(&dir);
            a.extend(["--perms".into(), "0755".into(), "--tmpfs".into(), names]);
            a.extend(["--remount-ro".into(), all.clone()]);
        }
    }
    // Covers go last, after the project is bound back, so one inside the
    // project (SBT-5's Codex app-server socket) is not undone by the bind.
    for h in &layer.hide {
        a.extend(["--ro-bind".into(), "/dev/null".into(), h.clone()]);
    }
    if let Some([from, over]) = &layer.policy {
        a.extend(["--ro-bind".into(), from.clone(), over.clone()]);
    }

    if let Some(fd) = info {
        a.extend(["--info-fd".into(), fd.to_string()]);
    }
    a
}

/// Whether a socket file is there to cover (bubblewrap would make a missing
/// destination, and cannot in root's `/run`).
fn is_socket(p: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// bubblewrap's version line, e.g. "0.11.1".
pub(crate) fn version(bwrap: &str) -> Option<String> {
    let out = std::process::Command::new(bwrap)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim().strip_prefix("bubblewrap ").map(str::to_string)
}

/// Whether bubblewrap makes a working layer for this user here: the same
/// namespaces and mounts the chat's layer uses, around `/bin/true`. `Err`
/// names what is missing (P-C9).
pub(crate) fn probe(bwrap: &str) -> Result<(), String> {
    let out = std::process::Command::new(bwrap)
        .args([
            "--unshare-user",
            "--die-with-parent",
            "--bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--",
            "/bin/true",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{bwrap}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    let mut why = vec![format!(
        "{bwrap} could not make a user namespace and mounts here ({said})"
    )];
    if read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1")
        && std::fs::metadata("/etc/apparmor.d/bwrap-userns-restrict").is_err()
    {
        why.push("AppArmor restricts unprivileged user namespaces and /etc/apparmor.d/bwrap-userns-restrict is not installed (Ubuntu's apparmor package ships it)".into());
    }
    if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        why.push("user.max_user_namespaces is 0".into());
    }
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        why.push("kernel.unprivileged_userns_clone is 0".into());
    }
    Err(why.join("; "))
}

/// The person's side: bubblewrap by its trusted path and a passing probe,
/// or why the chat runs without the layer. The probe as the person stands
/// for the account's: AppArmor's profile is by path, for every uid (I; the
/// helper, as the account, refuses the start when its own run fails).
pub(crate) fn usable(trusted: impl Fn(&str) -> Result<String, String>) -> Result<String, String> {
    let bwrap = trusted(BWRAP)?;
    probe(&bwrap)?;
    Ok(bwrap)
}

// -------------------------------------------------------------------------
// The helper's side: run the harness inside the layer.

use std::sync::atomic::{AtomicI32, Ordering};

static PENDING: AtomicI32 = AtomicI32::new(0);
static INT_FROM_PROCESS: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(sig: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    if sig == libc::SIGINT {
        // Linux: a terminal's SIGINT comes with SI_KERNEL and no pid
        // (`run/exec.rs` `from_process`, read at torvalds/linux).
        let from = if info.is_null() {
            -1
        } else {
            // SAFETY: the kernel passed a valid siginfo to this handler.
            let (code, pid) = unsafe { ((*info).si_code, (*info).si_pid()) };
            i32::from(code != libc::SI_KERNEL && pid != 0)
        };
        INT_FROM_PROCESS.store(from, Ordering::SeqCst);
    }
    PENDING.store(sig, Ordering::SeqCst);
}

/// The signals bubblewrap's two processes ignore, so a terminal's Ctrl-C or
/// hang-up, which reaches the whole foreground group, does not end the
/// launcher (bubblewrap forwards no signal, `monitor_child`, and
/// `--die-with-parent` then kills the harness with SIGKILL). An ignored
/// signal stays ignored across exec (POSIX), so the stage inside sets each
/// back to its default before the harness starts ([`reset_signals`]).
pub(crate) const IGNORED_IN_BWRAP: &[libc::c_int] =
    &[libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];

/// Back to the default action for [`IGNORED_IN_BWRAP`]: the harness starts
/// as it would without the layer.
pub(crate) fn reset_signals() {
    for &s in IGNORED_IN_BWRAP {
        // SAFETY: SIG_DFL for a catchable signal.
        unsafe {
            libc::signal(s, libc::SIG_DFL);
        }
    }
}

fn memfd(name: &str, bytes: &[u8]) -> Result<std::fs::File, String> {
    use std::io::{Seek, Write};
    use std::os::fd::FromRawFd;
    let c = std::ffi::CString::new(name).map_err(|_| "a NUL in a name".to_string())?;
    // SAFETY: a valid name; no MFD_CLOEXEC, so bubblewrap inherits it.
    let fd = unsafe { libc::memfd_create(c.as_ptr(), 0) };
    if fd < 0 {
        return Err(format!("memfd_create: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.rewind().map_err(|e| e.to_string())?;
    Ok(f)
}

/// Runs `argv` inside the chat's layer: bubblewrap with the layer's
/// arguments, then `derm landlock` again inside it with the inner spec,
/// which makes the domain and execs the harness. This process stays as the
/// harness's parent's parent to pass on a SIGTERM or SIGHUP sent to it (by
/// sudo, from `derm run`), and a SIGINT a process sent, to the harness
/// (case 87), and exits as the harness did.
pub(crate) fn run(spec: &Spec, layer: &Layer, argv: &[String], extra: &[(String, String)]) -> u8 {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let name = argv.first().cloned().unwrap_or_default();
    // RR2-1: the `.codex` folders made for this chat, removed at its end.
    let made: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    let fail = |why: String| {
        eprintln!(
            "derm {}: the mount layer: {why}; not starting {name}",
            landlock::SUBCOMMAND
        );
        remove_made(&made.borrow());
        chat_end(spec);
        126u8
    };
    if !plain(&layer.bwrap) {
        return fail(format!("{:?} is not a plain absolute path", layer.bwrap));
    }
    let derm = match std::env::current_exe().and_then(std::fs::canonicalize) {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => return fail(format!("derm's own path: {e}")),
    };
    if !plain(&derm) {
        return fail(format!("{derm} is not a plain absolute path"));
    }
    let mut layer = layer.clone();
    layer.hide.retain(|h| is_socket(h));
    for d in &layer.cover_dirs {
        let Some(base) = layer.project.as_deref() else {
            return fail(format!("{d}: no project folder to cover it in"));
        };
        if let Err(why) = ensure_cover_dir(base, d) {
            return fail(why);
        }
    }
    for c in &layer.config_dirs {
        match ready_config_dir(c) {
            Ok(true) => made.borrow_mut().push(format!(
                "{}/{CODEX_CONFIG_DIR}",
                c.dir.trim_end_matches('/')
            )),
            Ok(false) => {}
            Err(why) => return fail(why),
        }
    }
    let stages = match stages(spec, &layer) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    if let (Some(home), Some(all)) = (layer.home(), &layer.projects) {
        let under = |p: &str, d: &str| p.strip_prefix(d).is_some_and(|r| r.starts_with('/'));
        let all = real(all);
        let there = |p: &str| std::path::Path::new(p).exists();
        layer.writes = stages.inner.write.clone();
        layer
            .writes
            .retain(|w| under(w, &home) && *w != all && !under(w, &all) && there(w));
    }
    // The tool shell's files, as data bubblewrap binds read-only.
    let mut held: Vec<std::fs::File> = Vec::new();
    let mut data: Vec<(i32, String)> = Vec::new();
    if let (Some(dir), Some(tool)) = (layer.tool_dir(), &stages.tool) {
        if !plain(&dir) {
            return fail(format!("{dir} is not a plain absolute path"));
        }
        let json = match serde_json::to_vec(tool) {
            Ok(j) => j,
            Err(e) => return fail(e.to_string()),
        };
        if let Err(why) = entry_fits(&derm, &dir) {
            return fail(why);
        }
        let covers = match shell_covers(&layer) {
            Ok(c) => c,
            Err(why) => return fail(why),
        };
        let mut files = layer_files(&layer, &derm, &dir, json, &covers);
        let bash = entry_script(&derm, &dir, Role::Shell).into_bytes();
        files.push((real(BASH), bash));
        for (dest, bytes) in files {
            let n = dest.rsplit('/').next().unwrap_or("entry").to_string();
            match memfd(&n, &bytes) {
                Ok(f) => {
                    data.push((f.as_raw_fd(), dest));
                    held.push(f);
                }
                Err(e) => return fail(e),
            }
        }
    }
    let (mut info_r, info_w) = match std::io::pipe() {
        Ok(p) => p,
        Err(e) => return fail(format!("pipe: {e}")),
    };
    // `std::io::pipe` opens both ends close-on-exec; bubblewrap must inherit
    // the write end.
    // SAFETY: fcntl on a descriptor this process owns.
    if unsafe { libc::fcntl(info_w.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
        return fail(format!("fcntl: {}", std::io::Error::last_os_error()));
    }
    let inner_json = match serde_json::to_string(&stages.inner) {
        Ok(j) => j,
        Err(e) => return fail(e.to_string()),
    };
    let mut args = argv_for(&layer, &data, info_w.as_raw_fd());
    args.extend([
        "--".into(),
        derm.clone(),
        landlock::SUBCOMMAND.into(),
        "--".into(),
    ]);
    args.extend(argv.iter().cloned());
    let mut cmd = std::process::Command::new(&layer.bwrap);
    cmd.args(&args)
        .envs(extra.iter().cloned())
        .env(landlock::SPEC_VAR, inner_json);
    // SAFETY: only async-signal-safe calls between fork and exec: prctl and
    // signal.
    unsafe {
        cmd.pre_exec(|| {
            // The launcher dies with this process; bubblewrap's own
            // `--die-with-parent` then ends the harness.
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            for &s in IGNORED_IN_BWRAP {
                libc::signal(s, libc::SIG_IGN);
            }
            Ok(())
        });
    }
    install_handlers();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("{}: {e}", layer.bwrap)),
    };
    // Review F2: this process stops only by [`relay_stop`], never by a
    // job-control stop the harness sends its group (`kill(0, SIGTSTP)`,
    // which reaches it where Landlock has no signal scope). Set after the
    // spawn: an ignored signal stays ignored across exec (POSIX), and the
    // harness must keep SIGTSTP's default.
    for s in [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
        // SAFETY: SIG_IGN for a catchable signal, in this process only.
        unsafe {
            libc::signal(s, libc::SIG_IGN);
        }
    }
    drop(info_w);
    drop(held);
    // bubblewrap writes `{"child-pid": N, ...}` ending "\n}\n" once the
    // child exists (`dump_info`, `bubblewrap.c:3190-3195`); its child keeps
    // the descriptor, so the end of the object is read, not the end of the
    // pipe. Nothing read means the layer did not start.
    let mut text = String::new();
    let mut buf = [0u8; 512];
    while !text.ends_with("\n}\n") && text.len() < 64 * 1024 {
        match info_r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => text.push_str(&String::from_utf8_lossy(&buf[..n])),
        }
    }
    drop(info_r);
    let harness: Option<i32> = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("child-pid").and_then(serde_json::Value::as_i64))
        .and_then(|p| i32::try_from(p).ok());
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => {
                // Fix round 1, R-4: the harness ends before its folder goes.
                let _ = child.kill();
                let _ = child.wait();
                return fail(format!("waiting for bubblewrap: {e}"));
            }
        }
        let sig = PENDING.swap(0, Ordering::SeqCst);
        let forward = sig == libc::SIGTERM
            || sig == libc::SIGHUP
            || (sig == libc::SIGINT && INT_FROM_PROCESS.load(Ordering::SeqCst) == 1);
        if let (true, Some(pid)) = (forward, harness) {
            // SAFETY: kill with the harness's pid and a valid signal.
            unsafe {
                libc::kill(pid, sig);
            }
            // Review F5: a stopped harness acts on an end only once
            // continued; without this the end waited and the stop was
            // passed on as a suspend.
            continue_group();
        } else if let Some(pid) = harness {
            relay_stop(pid);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    if harness.is_none() {
        return fail(format!("{} did not start ({status})", layer.bwrap));
    }
    // Before `exit_as`, which may raise the harness's signal on this process.
    remove_made(&made.borrow());
    chat_end(spec);
    exit_as(status)
}

/// Call F-5 (a′): when the chat ends, its own Pi agent folder goes, here,
/// as the account and outside the chat's domain (`setup::end`); one line
/// when it cannot, and the folder stays.
fn chat_end(spec: &Spec) {
    if let Err(why) = landlock::setup::end(spec.setup.as_ref()) {
        eprintln!(
            "derm {}: {why}; this Pi chat's agent folder stays until it is removed",
            landlock::SUBCOMMAND
        );
    }
}

/// P2B-5 (P2 box test): a harness that stopped itself (a TUI's Ctrl-Z) is
/// bubblewrap's child, and bubblewrap's monitor waits with `WNOHANG` only
/// (`monitor_child`, `bubblewrap.c:572` at v0.11.1), so no one above it saw
/// the stop and the chat froze. This process is sudo's command: it stops
/// itself, so sudo-rs's monitor sees its command stop (`use_pty/monitor.rs:
/// 435` at v0.2.13, `untraced`) and its parent stops its own group
/// (`parent.rs:627-628`), which `derm run` passes on to the person's shell;
/// when sudo continues it (`monitor.rs:328-346`, its pid alone), it
/// continues its whole group (review F1: Claude Code 2.1.322 stops its group
/// with `process.kill(0,"SIGTSTP")`, its MCP servers with it). It stops with
/// SIGSTOP, as util-linux `script` does (`term-utils/script.c:656-664` at
/// v2.41): sudo-rs passes the command's stop signal on to its own group,
/// which, session leader on `derm run`'s pty, has no parent in its session,
/// and the kernel drops a job-control stop there (`kernel/signal.c`
/// `get_signal`, `is_current_pgrp_orphaned`; review F4: not the helper's
/// group, which sudo-rs's monitor parents in its session). Read by the
/// harness's state in `/proc` (it is not this process's child); 't', a
/// tracer's stop, is not passed on.
fn relay_stop(pid: i32) {
    if harness_state(pid) != Some('T') {
        return;
    }
    // SAFETY: SIGSTOP to this process; it stops before kill returns and
    // runs on when continued.
    unsafe {
        libc::kill(libc::getpid(), libc::SIGSTOP);
    }
    continue_group();
}

/// SIGCONT to this process's group: the harness, what it started in its
/// group, and bubblewrap (review F1, F2). This process runs outside the
/// chat's Landlock domain, so its signal scope does not stop it.
fn continue_group() {
    // SAFETY: killpg on this process's own group with SIGCONT.
    unsafe {
        libc::killpg(libc::getpgrp(), libc::SIGCONT);
    }
}

/// The state letter of `/proc/<pid>/stat` (proc(5): the field after the
/// command name, which is in parentheses and may hold any byte, so read
/// after the last ')').
pub(crate) fn harness_state(pid: i32) -> Option<char> {
    let text = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    state_of(&text)
}

pub(crate) fn state_of(stat: &[u8]) -> Option<char> {
    let close = stat.iter().rposition(|b| *b == b')')?;
    let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
    rest.split_whitespace().next()?.chars().next()
}

fn argv_for(layer: &Layer, data: &[(i32, String)], info: i32) -> Vec<String> {
    argv(layer, data, Some(info))
}

fn install_handlers() {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: a zeroed sigaction with an SA_SIGINFO handler that only
        // stores to atomics.
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = on_signal as *const () as usize;
            libc::sigemptyset(&mut act.sa_mask);
            act.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
            libc::sigaction(sig, &act, std::ptr::null_mut());
        }
    }
}

/// bubblewrap exits with the child's code, or 128 + its signal
/// (`propagate_exit_status`, `bubblewrap.c:438-460` at v0.11.1); a signal is
/// raised again here, so sudo and `derm run` see it as one.
fn exit_as(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    let code = match (status.code(), status.signal()) {
        (Some(c), _) => c,
        (None, Some(s)) => 128 + s,
        _ => 1,
    };
    if (129..=128 + 64).contains(&code) {
        let sig = code - 128;
        if sig != libc::SIGKILL && sig != libc::SIGSTOP {
            // SAFETY: back to the default action, then the signal to self.
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::kill(libc::getpid(), sig);
            }
        }
    }
    u8::try_from(code).unwrap_or(1)
}

// -------------------------------------------------------------------------
// The tool shell: `derm landlock --tool <spec file> -- <shell> <args>`.

/// Review P2R-11: what opening the marker says. Opened: the chat's own
/// domain (add the tool domain). Refused with EACCES, which is how Landlock
/// refuses an open, while `beside`, a file of the same folder that a tool
/// command may read, opens: already in a tool domain. Anything else (EMFILE,
/// ENOMEM, a missing marker, a folder that lets nobody in) says neither, and
/// the tool shell stops rather than run the shell with the store in reach.
pub(crate) fn marker_says(
    marker: std::io::Result<()>,
    beside: impl FnOnce() -> std::io::Result<()>,
) -> Result<bool, String> {
    match marker {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            beside().map(|()| false).map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// `name` in the folder open as `dir`, or `name` as a path of its own with
/// no `dir`, with no link followed at its last part.
fn open_at(
    dir: Option<&std::fs::File>,
    name: &std::path::Path,
    flags: i32,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(name.as_os_str().as_bytes())?;
    let at = dir.map_or(libc::AT_FDCWD, |d| d.as_raw_fd());
    // SAFETY: `c` is a C string that lives across the call.
    let fd = unsafe { libc::openat(at, c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a descriptor we just opened and own.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Reads the tool spec the layer bound read-only, adds its domain unless
/// this process is already in one (the marker beside the spec cannot be
/// read), and execs the shell. Exit codes as [`landlock::enter_main`].
pub(crate) fn tool_main(file: &str, argv: &[String]) -> u8 {
    let Some(prog) = argv.first() else {
        return 2;
    };
    let rest: Vec<std::ffi::OsString> = argv[1..].iter().map(Into::into).collect();
    into_tool_domain_and_exec(std::path::Path::new(file), prog.as_ref(), None, &rest)
}

/// The tool domain (unless already in one), then `prog` with `args`, its
/// `argv[0]` as `arg0` when given.
fn into_tool_domain_and_exec(
    path: &std::path::Path,
    prog: &std::ffi::OsStr,
    arg0: Option<&std::ffi::OsStr>,
    args: &[std::ffi::OsString],
) -> u8 {
    use std::os::unix::process::CommandExt;
    let shown = arg0.unwrap_or(prog).to_string_lossy();
    let stop = |why: String| {
        eprintln!(
            "derm {} --tool: {why}; not starting {shown}",
            landlock::SUBCOMMAND
        );
        126u8
    };
    // The folder is opened once, and the marker, the file beside it and the
    // spec are all read in that one.
    let at = path.parent().unwrap_or(std::path::Path::new("/"));
    let dir = match open_at(None, at, libc::O_PATH | libc::O_DIRECTORY) {
        Ok(d) => d,
        Err(e) => return stop(format!("{}: {e}", at.display())),
    };
    let open = |n: &std::ffi::OsStr| open_at(Some(&dir), n.as_ref(), libc::O_RDONLY);
    let marker = open(MARKER.as_ref()).map(drop);
    match marker_says(marker, || open(SHELL_ENTRY.as_ref()).map(drop)) {
        Err(why) => return stop(format!("{}: {why}", at.join(MARKER).display())),
        Ok(false) => {}
        Ok(true) => {
            let spec = path
                .file_name()
                .map(open)
                .unwrap_or_else(|| Err(std::io::ErrorKind::InvalidInput.into()));
            let spec = spec.map_err(|e| format!("{}: {e}", path.display()));
            let applied = spec
                .and_then(|f| read_spec(f, path))
                .and_then(|s| landlock::apply(&s));
            if let Err(why) = applied {
                return stop(why);
            }
        }
    }
    let node = std::env::var_os("NODE_OPTIONS");
    let mut cmd = tool_command(prog, arg0, args, node);
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", roots_path(at, &path));
    }
    let err = cmd.exec();
    eprintln!("derm {} --tool: {shown}: {err}", landlock::SUBCOMMAND);
    127
}

/// `prog` with `args`, its `argv[0]` as `arg0` when given, in the caller's
/// environment, whose `NODE_OPTIONS` is `node`.
fn tool_command(
    prog: &std::ffi::OsStr,
    arg0: Option<&std::ffi::OsStr>,
    args: &[std::ffi::OsString],
    node: Option<std::ffi::OsString>,
) -> std::process::Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(prog);
    if let Some(a) = arg0 {
        cmd.arg0(a);
    }
    let (name, for_pi) = crate::run::user::project::NODE_HOME_OFF;
    if node.is_some_and(|v| v == for_pi) {
        cmd.env_remove(name);
    }
    cmd.args(args);
    cmd
}

/// `path`, an agent's `PATH`, for what runs in the tool domain: root's
/// folders where the tool folder `dir` and the links' folder stand
/// (`project::tool_shell_env`), so a command finds each of root's programs
/// at its own path, one installed since the start too, and writes no path of
/// derm's into a project. Any other folder stays.
fn roots_path(dir: &std::path::Path, path: &std::ffi::OsStr) -> std::ffi::OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let names = dir.with_file_name(NAMES_DIR);
    let ours = [dir.as_os_str().as_bytes(), names.as_os_str().as_bytes()];
    let mut roots = Some(crate::run::user::project::PATH.as_bytes());
    let kept: Vec<&[u8]> = path
        .as_bytes()
        .split(|b| *b == b':')
        .filter_map(|d| {
            if ours.contains(&d) {
                roots.take()
            } else {
                Some(d)
            }
        })
        .collect();
    std::ffi::OsString::from_vec(kept.join(&b':'))
}

/// A link in `l.names` to `l.entry` for each program the folders of `path`
/// (root's own) hold, by its name. The stage inside the layer makes them,
/// before the chat's domain: no name of theirs goes on a command line, and
/// none is left when the chat ends.
pub(crate) fn link_programs(l: &Links, path: &str) -> Result<(), String> {
    for dir in path.split(':') {
        let at = |e: std::io::Error| format!("{dir}: {e}");
        let held = match std::fs::read_dir(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            r => r.map_err(at)?,
        };
        for e in held {
            let name = e.map_err(at)?.file_name();
            if program_real(&name, path).is_none() {
                continue;
            }
            let link = std::path::Path::new(&l.names).join(&name);
            match std::os::unix::fs::symlink(&l.entry, &link) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                    return Err(format!("{}: {e}", link.display()))
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// F-2, condition C2-1: derm run as a tool entry's interpreter
/// ([`entry_script`]). `args` are what the kernel gave after derm's own
/// path: the shebang's one argument, the entry's path, then the caller's
/// arguments, as bytes (a caller's argument need not be UTF-8). The role
/// and the folder come from the shebang, never from the caller.
pub(crate) fn entry_main(args: &[std::ffi::OsString]) -> u8 {
    let parsed = args
        .first()
        .and_then(|a| a.to_str())
        .and_then(|a| a.strip_prefix(ENTRY_FLAG))
        .and_then(|a| a.split_once(':'))
        .and_then(|(r, d)| Role::from_word(r).map(|r| (r, d)));
    let Some((role, dir)) = parsed.filter(|(_, d)| plain(d)) else {
        eprintln!("derm: a tool entry's first line is not one derm wrote");
        return 2;
    };
    let entry = args
        .get(1)
        .map(|a| a.to_string_lossy().into_owned())
        .unwrap_or_default();
    let caller = args.get(2..).unwrap_or(&[]);
    let spec = std::path::Path::new(dir).join("tool.json");
    let own = std::path::Path::new(dir).join(REAL_BASH);
    let bash = |name: &str, args: &[std::ffi::OsString]| {
        into_tool_domain_and_exec(&spec, own.as_ref(), Some(name.as_ref()), args)
    };
    let name = args
        .get(1)
        .and_then(|a| std::path::Path::new(a).file_name());
    if is_the_agent() {
        let how = match role {
            Role::Program => "looks its own program up by name",
            _ => "starts as a shell script",
        };
        eprintln!("derm: this chat's agent {how}, by {entry}, and in an account chat that runs where the account's sign-in cannot be read; install the agent as its own program, not behind a script; not starting it");
        return 126;
    }
    match role {
        Role::Refuse => {
            let name = entry.rsplit('/').next().unwrap_or(&entry);
            eprintln!("{REFUSAL} ({name} is refused here)");
            126
        }
        Role::Prefix => {
            if caller.len() != 1 {
                eprintln!(
                    "derm's tool shell prefix: one command string expected, got {}",
                    caller.len()
                );
                return 2;
            }
            let rest = [std::ffi::OsString::from("-c"), caller[0].clone()];
            bash(BASH, &rest)
        }
        Role::Hook => {
            let flag = caller.first().and_then(|f| f.to_str());
            let (true, [_, line]) = (matches!(flag, Some("-c" | "-lc")), caller) else {
                eprintln!("derm's hook shell: -c or -lc and one line expected");
                return 2;
            };
            for (k, _) in std::env::vars_os() {
                if hook_shell_drops(&k.to_string_lossy()) {
                    // SAFETY: one thread here, before the exec.
                    unsafe { std::env::remove_var(&k) };
                }
            }
            let rest = ["--noprofile", "--norc", "-c"].map(std::ffi::OsString::from);
            let rest = [&rest[..], std::slice::from_ref(line)].concat();
            bash(BASH, &rest)
        }
        // Where `/bin/sh` is bash's own file, it runs as `sh` still.
        Role::Shell if entry.ends_with("/sh") => bash("sh", caller),
        Role::Shell => bash(BASH, caller),
        Role::Sh => bash("sh", caller),
        Role::Program => {
            let path = crate::run::user::project::PATH;
            let found = name.and_then(|n| Some((n, program_real(n, path)?)));
            let Some((name, real)) = found else {
                eprintln!("derm: {entry}: no such program in {path}");
                return 127;
            };
            into_tool_domain_and_exec(&spec, real.as_ref(), Some(name), caller)
        }
    }
}

/// The program `name` in the folders of `path` (root's own,
/// [`crate::run::user::project::PATH`]) as a shell finds it: the first
/// regular file there that can be run. `None` for a name that is a path.
pub(crate) fn program_real(name: &std::ffi::OsStr, path: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let plain = std::path::Path::new(name).file_name() == Some(name);
    path.split(':')
        .filter(|d| plain && d.starts_with('/'))
        .map(|d| std::path::Path::new(d).join(name))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// Whether this process is the chat's agent itself and not something the
/// agent started: bubblewrap's own child (`monitor_child`,
/// `bubblewrap.c:572` at v0.11.1; there is no PID namespace).
fn is_the_agent() -> bool {
    // SAFETY: getppid(2) takes nothing and always succeeds.
    let parent = unsafe { libc::getppid() };
    std::fs::read_to_string(format!("/proc/{parent}/comm")).is_ok_and(|c| c.trim_end() == "bwrap")
}

/// What derm's hook shell keeps from bash: the variables that make it run a
/// file or a function before the line (bash(1), INVOCATION and FUNCTIONS).
fn hook_shell_drops(name: &str) -> bool {
    matches!(name, "BASH_ENV" | "ENV" | "SHELLOPTS" | "BASHOPTS" | "PS4")
        || name.starts_with("BASH_FUNC_")
}

fn read_spec(f: std::fs::File, path: &std::path::Path) -> Result<Spec, String> {
    use std::io::Read;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.len() > 256 * 1024 {
        return Err(format!("{} is not a small regular file", path.display()));
    }
    let mut text = String::new();
    f.take(256 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    let spec: Spec = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if spec.version != 1 || !spec.resolved || spec.mount.is_some() || spec.setup.is_some() {
        return Err(format!("{} is not a tool spec", path.display()));
    }
    Ok(spec)
}

#[cfg(test)]
mod tests;
