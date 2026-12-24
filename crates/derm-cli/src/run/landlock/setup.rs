//! What the helper makes, as the agent account and before the chat's
//! domain, for a chat inside a project (lane PA; `contracts/projects.md`
//! section 2.2 and 2.3; plan step P2).
//!
//! - `<account home>/projects/<id>/{home,tmp,run}`, each the account's,
//!   0700, made with `mkdirat` under an already-open parent and opened with
//!   `O_NOFOLLOW`, so a link a chat planted in its place is refused, never
//!   followed (the shape of case 273). A folder that is there with another
//!   owner or another mode is refused too.
//! - derm's gateway entry, `derm_project`, in the harness's own config file
//!   inside the project home, only when that file is not there yet
//!   (`O_CREAT | O_EXCL | O_NOFOLLOW`), so a chat's or the person's later
//!   edits are never overwritten (`contracts/project-tools.md` section 1).
//! - the sign-in links into the account's store, by lane PB's
//!   `agents::signin::link_project_home`, for the harnesses that have one.
//! - for a Codex chat, its own Codex home `<project>/.codex` (N-1 (d), wave
//!   A3), 0700 with no link followed, which holds Codex's gateway entry and
//!   sign-in links instead of the project home's `.codex`.
//!
//! The account home itself is written by none of this beyond `projects/`,
//! which the installer makes from lane PF on (this makes it when an older
//! install did not), and, for a Pi chat, `pi-chats/<name>` (call F-5 (a′)),
//! which [`end`] removes when the chat ends.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use derm_core::project::layout;

/// What the helper makes (in the spec, so in the environment: paths and the
/// entries' text, nothing secret).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Setup {
    /// `/var/lib/derm/agents/<slug>`.
    pub account_home: String,
    /// The project's id (16 hex).
    pub project: String,
    /// The harness's id, for its sign-in store.
    pub harness: String,
    /// Files made in the project home when they are not there.
    #[serde(default)]
    pub files: Vec<File>,
    /// Request PG-4: derm's tool shell, which a Pi chat's own settings name
    /// as its `shellPath` (only with the mount layer's tool shell).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pi_shell: Option<String>,
    /// Call F-5 (a′): a Pi chat's own agent folder,
    /// `<account home>/pi-chats/<32 hex>`, named by `derm run` so the same
    /// path is in the chat's write rights and in the tool shell's hides.
    /// Made here, new, with no link followed; removed at the chat's end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pi_dir: Option<String>,
}

/// One file in the project home, by its path under it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct File {
    pub rel: String,
    pub text: String,
}

/// Makes the project's folders, the gateway entries and the sign-in links;
/// returns the variables the sign-in store asks for (Claude Code's store
/// folder, when lane PB's switch is on).
pub(crate) fn make(s: &Setup) -> Result<Vec<(String, String)>, String> {
    let id = derm_core::project::ProjectId::parse(&s.project)
        .ok_or_else(|| format!("{:?} is not a project id", s.project))?;
    if !s.account_home.starts_with('/') || !plain_rel(&s.account_home[1..]) {
        return Err(format!("{:?} is not an account home", s.account_home));
    }
    let me = euid();
    let home_fd = super::rule_fd(&s.account_home)?
        .ok_or_else(|| format!("{} is not there; re-run the installer", s.account_home))?;
    let home_fd: OwnedFd = home_fd.into();
    let m = fstat(home_fd.as_raw_fd())?;
    if m.st_mode & libc::S_IFMT != libc::S_IFDIR || m.st_uid != me {
        return Err(format!(
            "{} is not a folder of this account (uid {me})",
            s.account_home
        ));
    }
    let projects = private_dir(&home_fd, layout::PROJECTS, me, &s.account_home)?;
    let dir_text = layout::project_dir(&s.account_home, &id);
    let proj = private_dir(&projects, id.as_str(), me, &dir_text)?;
    let mut parts = Vec::new();
    for part in [layout::HOME, layout::TMP, layout::RUN] {
        parts.push(private_dir(&proj, part, me, &format!("{dir_text}/{part}"))?);
    }
    let project_home = format!("{dir_text}/{}", layout::HOME);
    // BT-2 and BT-17: Claude Code's own state file is merged, not made only
    // when missing, so a project home skips Claude Code's onboarding and
    // keeps derm's entry after Claude Code wrote the file first.
    // R3-3 (P review 3): Node's module search ends in `$HOME/.node_modules`
    // and `$HOME/.node_libraries`, and an account's `HOME` is the project
    // home, which a chat writes; a Node harness does not start with either.
    if matches!(s.harness.as_str(), "codex" | "pi") {
        node_global_folders_refusal(&parts[0], &project_home)?;
    }
    // R3-2 (P review 3): a chat that leaves a file Claude Code reads in
    // place of `.claude.json`, or one derm cannot merge, would send the next
    // chat into onboarding's exit; such a start is refused or the file is
    // moved aside, never run into the exit.
    //
    // 0.2.1 (home collision research, option 1 (b)): Claude Code's config
    // folder is the project's own `.claude`, beside the project home and out
    // of the tool domain's reach (`project::claude_config`), made here 0700
    // and the account's with no link followed, as Codex's home is, with the
    // one folder in it the tool domain reads (`project::CLAUDE_TOOL_READS`),
    // so that rule holds from the first command. Claude Code 2.1.322 reads
    // `.claude.json` and `.config.json` from that folder when
    // `CLAUDE_CONFIG_DIR` names it (its `ne()` and `Q_()`), so the seed, the
    // entry and the move aside are done there. A project home's old
    // `.claude.json` and `.claude/` are not read any more and are not moved:
    // a chat could have written them.
    if s.harness == "claude-code" {
        let claude_text = layout::claude_config_dir(&s.account_home, &id);
        let cfg = private_dir(&proj, layout::CLAUDE_CONFIG, me, &claude_text)?;
        for r in crate::run::user::project::CLAUDE_TOOL_READS {
            if let Err(why) = sub_dirs(&cfg, r, &format!("{claude_text}/{r}")) {
                eprintln!(
                    "derm {}: {why}; a tool command cannot read it in this chat",
                    super::SUBCOMMAND
                );
            }
        }
        if let Some(note) = legacy_config_aside_in(&cfg)
            .map_err(|why| format!("{claude_text}/{LEGACY_CONFIG}: {why}"))?
        {
            eprintln!("derm {}: {note}", super::SUBCOMMAND);
        }
        let entry = s.files.iter().find(|f| f.rel == CLAUDE_JSON);
        let note = claude_json(&cfg, entry.map(|f| f.text.as_str()), me, LOCK_WAIT).map_err(
            |stop| match stop {
                // F4R-11: a lock is not the file; moving the file would not help.
                MergeStop::Lock(why) => format!(
                    "{claude_text}/{CLAUDE_JSON}: {why}; derm merges its keys only under Claude Code's own lock, so the chat does not start: start it again once that Claude Code has saved"
                ),
                MergeStop::File(why) => format!(
                    "{claude_text}/{CLAUDE_JSON}: {why}; Claude Code would run its onboarding and exit (BT-2), so the chat does not start: move the file out of the way and start the chat again"
                ),
            },
        )?;
        if let Some(note) = note {
            eprintln!(
                "derm {}: {claude_text}/{CLAUDE_JSON}: {note}",
                super::SUBCOMMAND
            );
        }
        // Option 1 (c): its organization's settings copy there is refused
        // as the project home's is (C41 review, A-1).
        use crate::run::claude_gate::{org_settings_refusal, ORG_SETTINGS};
        let org = format!("{claude_text}/{ORG_SETTINGS}");
        org_settings_refusal(
            &org,
            &format!(": sudo -u {} rm {org}", my_name()),
            plain_text(&cfg, ORG_SETTINGS),
        )?;
    }
    // N-1 (d) (wave A3): an account Codex chat's `CODEX_HOME` is the
    // project's own `.codex`, beside the project home and out of the tool
    // domain's reach (`project::codex_home`); Codex 0.167.2 needs it to exist
    // (`utils/home-dir/src/lib.rs:13-60`). Made 0700, the account's, with no
    // link followed, as the project's other folders are; with it the
    // folders the tool domain may read (`project::CODEX_TOOL_READS`), so
    // their rules hold from the first command. derm's gateway entry and the
    // sign-in links are written there, by the same paths under the project
    // folder as they were under the project home.
    let codex_text = layout::codex_home(&s.account_home, &id);
    let codex = if s.harness == "codex" {
        let fd = private_dir(&proj, layout::CODEX_HOME, me, &codex_text)?;
        codex_dotenv_refusal(&fd, &codex_text)?;
        for r in crate::run::user::project::CODEX_TOOL_READS {
            if let Err(why) = sub_dirs(&fd, r, &format!("{codex_text}/{r}")) {
                eprintln!(
                    "derm {}: {why}; a tool command cannot read it in this chat",
                    super::SUBCOMMAND
                );
            }
        }
        Some(fd)
    } else {
        None
    };
    // FX3-1: Pi reads `mcp.json` from its agent folder, which call 7a makes
    // per chat, so its entry goes there (below), not into the project home.
    let pi_entry = (s.harness == "pi")
        .then(|| s.files.iter().find(|f| f.rel == PI_MCP))
        .flatten();
    for f in s.files.iter().filter(|f| {
        !(s.harness == "claude-code" && f.rel == CLAUDE_JSON)
            && !(s.harness == "pi" && f.rel == PI_MCP)
    }) {
        // An entry is a convenience: a name that is not a plain path, or a
        // folder on its way that is not this account's own, leaves that
        // entry out and says so; the chat still starts.
        // N-1 (d): Codex's entry (`.codex/config.toml`) under the project
        // folder, so in its own Codex home.
        let at = if codex.is_some() { &proj } else { &parts[0] };
        if let Err(why) = new_file(at, &f.rel, &f.text, me) {
            eprintln!(
                "derm {}: {why}; derm's gateway entry was not written there",
                super::SUBCOMMAND
            );
        }
    }
    // Review R2's rest (case RV-1): what derm cannot pin in its flag block,
    // since the block is on argv, is refused here, as the account, before
    // the domain, when the project home's user settings name it.
    //
    // 0.2.1, review round 1, L-3: since option 1 Claude Code reads neither
    // file there (its config folder is the project's own `.claude`, and no
    // user settings file is read), so what this finds is a note and not a
    // stop, which a chat could use to stop every later start. Kept as a
    // tripwire: such a file was most likely written for an older derm.
    if s.harness == "claude-code" {
        if let Err(why) = claude_settings_refusal(&parts[0], &project_home) {
            let cut = [". ", "; "]
                .iter()
                .filter_map(|p| why.find(p))
                .min()
                .unwrap_or(why.len());
            let what = &why[..cut];
            eprintln!(
                "derm {}: a note, not a stop: {what}. Since derm 0.2.1 an agent account's Claude Code reads its config from {} and no user settings file, so this file is not read; a chat may have written it",
                super::SUBCOMMAND,
                layout::claude_config_dir(&s.account_home, &id)
            );
        }
    }
    // Tony's call 7a (review PI-S3): Pi reads extensions, settings packages,
    // `shellPath`, `shellCommandPrefix`, `models.json` and its project trust
    // from its agent folder, which in the project home is the chat's to
    // write; each Pi chat gets a folder of its own instead.
    //
    // Call F-5 (a′): the folder is `<account home>/pi-chats/<name>`, named
    // by `derm run` (`Setup::pi_dir`), outside every rule path the tool
    // domain keeps, so a command Pi runs cannot rewrite what Pi reads again
    // on `/reload` (P2R-4's rest). Made here, before the layer resolves the
    // tool domain's hides (review C5-1): `pi-chats` 0700 and the account's,
    // opened with no link followed, and the chat's folder new under it.
    if s.harness == "pi" {
        let name = pi_chat_name(s)?;
        let chats_text = format!("{}/{}", s.account_home, layout::PI_CHATS);
        let chats = private_dir(&home_fd, layout::PI_CHATS, me, &chats_text)?;
        return pi_agent_dir(
            &chats,
            &name,
            &s.account_home,
            &project_home,
            &PiRoot::system(),
            me,
            pi_entry.map(|f| f.text.as_str()),
            s.pi_shell.as_deref(),
        );
    }
    if layout::SIGNIN_HARNESSES.contains(&s.harness.as_str()) {
        // N-1 (d): Codex's links (`.codex/auth.json`, `.codex/auth.lock`)
        // go under the project folder, into its own Codex home.
        let base = if codex.is_some() {
            &dir_text
        } else {
            &project_home
        };
        let linked = crate::agents::signin::link_project_home(
            Path::new(&s.account_home),
            Path::new(base),
            &s.harness,
        )?;
        return Ok(linked.env);
    }
    Ok(Vec::new())
}

/// N-1 (d): the folders of `rel` (`a/b`) under the open folder `at`, each
/// made 0700 when missing and opened with no link followed ([`dir_at`]).
fn sub_dirs(at: &OwnedFd, rel: &str, shown: &str) -> Result<(), String> {
    let mut cur: Option<OwnedFd> = None;
    for part in rel.split('/') {
        let next = dir_at(cur.as_ref().unwrap_or(at), part, shown)?;
        cur = Some(next);
    }
    Ok(())
}

/// Where a Pi account chat's agent folder is filled from (Tony's call 7a):
/// `settings.json` and `models.json` in a root-owned folder, every part of
/// its path root's and closed to group and other writes, read as
/// `derm_core::owner::read_anchor` reads the anchor. With no folder, derm's
/// own settings ([`PI_DEFAULT_SETTINGS`]) and no `models.json`.
pub(crate) struct PiRoot {
    pub dir: std::path::PathBuf,
    pub from: std::path::PathBuf,
    pub trusted: u32,
}

impl PiRoot {
    pub(crate) fn system() -> PiRoot {
        PiRoot {
            dir: PI_ROOT_SETTINGS.into(),
            from: "/".into(),
            trusted: 0,
        }
    }
}

/// The root-owned folder a Pi account chat's agent folder is filled from.
pub(crate) const PI_ROOT_SETTINGS: &str = "/etc/derm/pi-agent";

/// derm's own Pi settings for an account chat, when root wrote none: no
/// package, no extension, and a project's own `.pi` never trusted (Pi
/// 1.6.0's `defaultProjectTrust`, `core/settings-manager.js:789-792`; with
/// `never` and no trust record, `core/project-trust.js:42-47` answers
/// untrusted, and `-a` on the chat's own command line still wins: run).
pub(crate) const PI_DEFAULT_SETTINGS: &str = "{\n  \"defaultProjectTrust\": \"never\"\n}\n";

/// Makes the chat's own Pi agent folder `name`, new, under the account's
/// `pi-chats` (open as `chats_fd`; call F-5 (a′) moved it there from the
/// project's runtime folder), fills it from `root`, links its `auth.json` to
/// the account's store, and returns `PI_CODING_AGENT_DIR` and
/// `PI_CODING_AGENT_SESSION_DIR` (the project home's `.pi/agent/sessions`,
/// so the project's sessions are kept across chats; Pi 1.6.0 `main.js:
/// 593-596`).
#[allow(clippy::too_many_arguments)] // request PG-4 added the shell
pub(crate) fn pi_agent_dir(
    chats_fd: &OwnedFd,
    name: &str,
    account_home: &str,
    project_home: &str,
    root: &PiRoot,
    me: u32,
    mcp: Option<&str>,
    shell: Option<&str>,
) -> Result<Vec<(String, String)>, String> {
    use derm_core::owner::{read_anchor, Anchor};
    let read_root = |name: &str| -> Result<Option<String>, String> {
        let f = root.dir.join(name);
        match read_anchor(&f, &root.from, root.trusted) {
            Anchor::Absent => Ok(None),
            Anchor::Text(t) => Ok(Some(t)),
            Anchor::Problem(p) => Err(format!(
                "{p}: Pi's settings for agent accounts come only from a root-owned file that no one else can write; fix it or remove it, and start the chat again"
            )),
        }
    };
    let settings = match (read_root("settings.json")?, shell) {
        (None, None) => PI_DEFAULT_SETTINGS.to_string(),
        (root_text, shell) => {
            let mut v: serde_json::Value = serde_json::from_str(
                root_text.as_deref().unwrap_or(PI_DEFAULT_SETTINGS),
            )
            .map_err(|e| format!("{}/settings.json is not JSON: {e}", root.dir.display()))?;
            let o = v
                .as_object_mut()
                .ok_or_else(|| format!("{}/settings.json is not an object", root.dir.display()))?;
            let file = root.dir.join("settings.json");
            crate::run::user::pi_code::check(o, &file, &root.from, root.trusted)?;
            // Review P2R-4: with the tool shell, "never" over root's own
            // choice, so a project's `.pi/settings.json` is not read.
            if shell.is_some() {
                o.insert(
                    "defaultProjectTrust".into(),
                    serde_json::Value::from("never"),
                );
            } else {
                o.entry("defaultProjectTrust")
                    .or_insert_with(|| serde_json::Value::from("never"));
            }
            // Request PG-4: Pi's bash tool and `!` commands run
            // `spawn(shellPath, ["-c", command])` (Pi 1.6.0 `core/tools/
            // bash.js:75`, `utils/shell.js:74-80`), so derm's tool shell
            // runs each in a further domain without the sign-in store. It
            // goes over a `shellPath` root's settings name.
            if let Some(sh) = shell {
                o.insert("shellPath".into(), serde_json::Value::from(sh));
            }
            let mut t = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
            t.push('\n');
            t
        }
    };
    let models = read_root("models.json")?;
    let shown = layout::pi_chat_dir(account_home, name);
    let c = cname(name)?;
    // SAFETY: `c` lives across the call; `chats_fd` is an open folder. A new
    // name, so nothing a chat left there is reused.
    if unsafe { libc::mkdirat(chats_fd.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
        return Err(format!(
            "{shown}: {}; each Pi chat's agent folder is made new",
            std::io::Error::last_os_error()
        ));
    }
    // Fix round 1, R-1 (a): from here a failure takes the new folder with it.
    let fill = || -> Result<(), String> {
        let dir = private_dir(chats_fd, name, me, &shown)?;
        new_file(&dir, "settings.json", &settings, me)?;
        if let Some(m) = &models {
            new_file(&dir, "models.json", m, me)?;
        }
        if let Some(m) = mcp {
            new_file(&dir, "mcp.json", m, me)?;
        }
        crate::agents::signin::link_pi_agent_dir(Path::new(account_home), Path::new(&shown))?;
        Ok(())
    };
    if let Err(why) = fill() {
        return Err(
            match remove_at(chats_fd.as_raw_fd(), &c, &shown, PI_CHAT_DEPTH) {
                Ok(()) => why,
                Err(left) => format!("{why} (and the folder stays: {left})"),
            },
        );
    }
    Ok(vec![
        ("PI_CODING_AGENT_DIR".to_string(), shown),
        (
            "PI_CODING_AGENT_SESSION_DIR".to_string(),
            format!("{project_home}/.pi/agent/sessions"),
        ),
    ])
}

/// Call F-5 (a′): the name of the Pi chat's folder `derm run` named, which
/// must be `<account home>/pi-chats/<32 lowercase hex>` exactly.
fn pi_chat_name(s: &Setup) -> Result<String, String> {
    let d = s.pi_dir.as_deref().ok_or_else(|| {
        "a Pi chat on an agent account needs its own agent folder, and derm run named none"
            .to_string()
    })?;
    let prefix = format!(
        "{}/{}/",
        s.account_home.trim_end_matches('/'),
        layout::PI_CHATS
    );
    d.strip_prefix(&prefix)
        .filter(|n| n.len() == 32 && n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .map(str::to_string)
        .ok_or_else(|| format!("{d:?} is not a new Pi chat folder under {prefix}"))
}

/// How deep [`end`] walks a Pi chat's folder.
const PI_CHAT_DEPTH: usize = 32;

/// Call F-5 (a′): at the chat's end, as the account and outside its domain
/// (`mount::run`, after the harness exited), the chat's own Pi agent folder
/// goes. The account home is opened as a rule path is ([`super::rule_fd`]),
/// `pi-chats` and every folder below it with no link followed, and each
/// entry removed by name (`unlinkat` removes a link, never its target), so
/// nothing outside the folder is touched. `pi-chats` stays. `Ok` when the
/// setup is not a Pi chat's or the folder is gone already.
pub(crate) fn end(s: Option<&Setup>) -> Result<(), String> {
    let Some(s) = s.filter(|s| s.harness == "pi" && s.pi_dir.is_some()) else {
        return Ok(());
    };
    let name = pi_chat_name(s)?;
    let Some(home) = super::rule_fd(&s.account_home)? else {
        return Ok(());
    };
    let home: OwnedFd = home.into();
    let chats_text = format!("{}/{}", s.account_home, layout::PI_CHATS);
    let c = cname(layout::PI_CHATS)?;
    // SAFETY: `c` lives across the call; `home` is an open folder.
    let fd = unsafe {
        libc::openat(
            home.as_raw_fd(),
            c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(()),
            _ => Err(format!(
                "{chats_text}: {e} (a link there is refused, never followed); the chat's Pi agent folder was not removed"
            )),
        };
    }
    // SAFETY: a new descriptor that nothing else owns.
    let chats = unsafe { OwnedFd::from_raw_fd(fd) };
    let shown = layout::pi_chat_dir(&s.account_home, &name);
    remove_at(chats.as_raw_fd(), &cname(&name)?, &shown, PI_CHAT_DEPTH)
}

/// Removes the entry `name` of the open folder `at` (shown as `shown`):
/// anything but a folder by `unlinkat(.., 0)`, which removes the name, never
/// what a link names; a folder opened from `at` with `O_NOFOLLOW |
/// O_DIRECTORY`, emptied the same way, then removed (`AT_REMOVEDIR`). Gone
/// already is fine. The shape of Rust std's `remove_dir_all` since
/// CVE-2022-21658 and of `macos::helper`'s `Walk::remove`, by descriptor.
fn remove_at(at: RawFd, name: &std::ffi::CStr, shown: &str, depth: usize) -> Result<(), String> {
    let gone = |e: &std::io::Error| e.raw_os_error() == Some(libc::ENOENT);
    // SAFETY: an all-zero stat is a valid out-buffer; `at` is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(at, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        let e = std::io::Error::last_os_error();
        return if gone(&e) {
            Ok(())
        } else {
            Err(format!("{shown}: {e}"))
        };
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        // SAFETY: `at` is open; `name` is NUL-terminated.
        if unsafe { libc::unlinkat(at, name.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if !gone(&e) {
                return Err(format!("{shown}: {e}"));
            }
        }
        return Ok(());
    }
    if depth == 0 {
        return Err(format!(
            "{shown}: deeper than {PI_CHAT_DEPTH} folders, left"
        ));
    }
    // SAFETY: as above. O_NONBLOCK: an entry swapped for a FIFO since the
    // fstatat never blocks the open.
    let open = || unsafe {
        libc::openat(
            at,
            name.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        )
    };
    let mut fd = open();
    // Fix round 1, R-2: the helper runs as the account, not root, so a
    // folder the chat's own domain set to 0000 (Landlock has no chmod
    // right) refuses the open. Once: the folder, reached by `O_PATH` with no
    // link followed and checked the account's own, is given 0700 through
    // its own descriptor, and opened again, which must be the same folder.
    if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
        let held = owner_rwx_by_path(at, name).map_err(|e| format!("{shown}: {e}"))?;
        fd = open();
        if fd >= 0 {
            // SAFETY: an all-zero stat is a valid out-buffer; `fd` is open.
            let mut now: libc::stat = unsafe { std::mem::zeroed() };
            let same = unsafe { libc::fstat(fd, &mut now) } == 0
                && now.st_dev == held.st_dev
                && now.st_ino == held.st_ino;
            if !same {
                // SAFETY: `fd` is ours.
                unsafe { libc::close(fd) };
                return Err(format!("{shown}: changed while it was opened, left"));
            }
        }
    }
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return if gone(&e) {
            Ok(())
        } else {
            Err(format!("{shown}: not a folder reached without a link: {e}"))
        };
    }
    // SAFETY: a new descriptor that nothing else owns.
    let dir = unsafe { OwnedFd::from_raw_fd(fd) };
    // Fix round 1, R-2: a folder left without the owner's write or search
    // right (0500, say) is opened, but its entries cannot be removed; one of
    // the account's own gets 0700 by its descriptor first.
    let m = fstat(dir.as_raw_fd()).map_err(|e| format!("{shown}: {e}"))?;
    if m.st_uid == euid() && m.st_mode & 0o700 != 0o700 {
        // SAFETY: `dir` is open; fchmod on a folder this process owns.
        if unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0 {
            return Err(format!("{shown}: {}", std::io::Error::last_os_error()));
        }
    }
    for n in names_in(dir.as_raw_fd()).map_err(|e| format!("{shown}: {e}"))? {
        remove_at(
            dir.as_raw_fd(),
            &n,
            &format!("{shown}/{}", n.to_string_lossy()),
            depth - 1,
        )?;
    }
    drop(dir);
    // SAFETY: `at` is open; `name` is NUL-terminated.
    if unsafe { libc::unlinkat(at, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        let e = std::io::Error::last_os_error();
        if !gone(&e) {
            return Err(format!("{shown}: {e}"));
        }
    }
    Ok(())
}

/// Fix round 1, R-2: `name` in the open folder `at`, opened `O_PATH |
/// O_DIRECTORY | O_NOFOLLOW` (which needs no read right on it and follows
/// no link), required to be a folder of this process's user, and given
/// 0700 through `/proc/self/fd/<n>`, which names that open folder itself,
/// not a path walked again (`fchmod` refuses an `O_PATH` descriptor with
/// EBADF, open(2)). Returns its stat, to check the next open against.
fn owner_rwx_by_path(at: RawFd, name: &std::ffi::CStr) -> Result<libc::stat, String> {
    // SAFETY: `at` is open; `name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            at,
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "not a folder reached without a link: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let held = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat(held.as_raw_fd())?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR || st.st_uid != euid() {
        return Err("not a folder of this account's, left".into());
    }
    let p = cname(&format!("/proc/self/fd/{}", held.as_raw_fd()))?;
    // SAFETY: `p` names the open descriptor `held`, which lives across it.
    if unsafe { libc::chmod(p.as_ptr(), 0o700) } != 0 {
        return Err(format!("chmod: {}", std::io::Error::last_os_error()));
    }
    Ok(st)
}

/// The names in the open folder `fd` (not `.` and `..`), read through a
/// `dup` of it, since `fdopendir` takes the descriptor it is given. A
/// `readdir` error is an error, never the folder's end: `errno` is cleared
/// before each call and read when it gives `NULL` (readdir(3)).
fn names_in(fd: RawFd) -> Result<Vec<CString>, String> {
    // SAFETY: `fd` is an open folder; the dup is handed to fdopendir.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(format!("dup: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `dup` is an open folder descriptor of ours.
    let dir = unsafe { libc::fdopendir(dup) };
    if dir.is_null() {
        let e = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so `dup` is still ours.
        unsafe { libc::close(dup) };
        return Err(format!("fdopendir: {e}"));
    }
    let mut out = Vec::new();
    let done = loop {
        // SAFETY: errno is this thread's.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `dir` is an open DIR*.
        let ent = unsafe { libc::readdir(dir) };
        if ent.is_null() {
            let e = std::io::Error::last_os_error();
            break match e.raw_os_error() {
                Some(0) | None => Ok(()),
                Some(_) => Err(format!("readdir: {e}")),
            };
        }
        // SAFETY: a non-NULL entry from readdir; `d_name` is NUL-terminated
        // inside it and read before the next call.
        let n = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        if n.to_bytes() != b"." && n.to_bytes() != b".." {
            out.push(n.to_owned());
        }
    };
    // SAFETY: `dir` is open; closedir closes `dup` with it.
    unsafe { libc::closedir(dir) };
    done.map(|()| out)
}

/// The text of the plain file `name` in the open folder `dir`, with no link
/// followed and nothing waited on, or `None` where there is none.
fn plain_text(dir: &OwnedFd, name: &str) -> Result<Option<String>, String> {
    use std::io::Read;
    const MAX: u64 = 1024 * 1024;
    let Some(f) = open_no_follow(dir.as_raw_fd(), name, libc::O_NONBLOCK)? else {
        return Ok(None);
    };
    let m = fstat(f.as_raw_fd())?;
    if m.st_mode & libc::S_IFMT != libc::S_IFREG || m.st_size as u64 > MAX {
        return Err("not a plain file under 1 MiB".into());
    }
    let mut text = String::new();
    std::fs::File::from(f)
        .take(MAX + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    Ok(Some(text))
}

/// This account's name for `sudo -u`: derm's setup runs as the account.
fn my_name() -> String {
    crate::run::user::anchor::account_by_uid(euid())
        .map_or_else(|| format!("'#{}'", euid()), |a| a.name)
}

/// [`codex_dotenv_refusal`] for the Codex home at `path`: the account's
/// sign-in store, for `derm agents login`, `logout` and `status`.
pub(crate) fn codex_home_refusal(path: &str) -> Result<(), String> {
    match super::rule_fd(path)? {
        Some(dir) => codex_dotenv_refusal(&dir.into(), path),
        None => Ok(()),
    }
}

/// C47: Codex does not start on an account while anything named `.env` is in
/// the Codex home it gets, whatever it is; no link is followed. Neither derm nor
/// Codex makes one there (Codex 0.167.2 only reads it, `arg0/src/lib.rs`).
fn codex_dotenv_refusal(codex: &OwnedFd, codex_home: &str) -> Result<(), String> {
    let name = cname(".env")?;
    // SAFETY: `st` is written by the kernel; `name` lives across the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::fstatat(
            codex.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    let shown = format!("{codex_home}/.env");
    if r != 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(()),
            _ => Err(format!("{shown}: {e}; Codex does not start")),
        };
    }
    let rm = if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        "rm -r"
    } else {
        "rm"
    };
    Err(format!(
        "{shown} is there, and Codex does not start on an agent account with it. Neither derm nor Codex puts one there. Remove it as the account and start again: sudo -u {} {rm} {shown}",
        my_name()
    ))
}

/// SI-1 F1: the plain files Codex 0.167.2's own sign-in commands make in
/// their home: `auth.json` (`login/src/auth/storage.rs:168`, written by a
/// rename from a `.auth-*` temp file, `storage_file.rs:62-67`), `auth.lock`
/// (`storage.rs:206`) and `auth.json.lock` (`storage_commit.rs:29-38`).
const CODEX_STORE_FILES: &[&str] = &["auth.json", "auth.lock", "auth.json.lock"];
/// SI-1 F1: the folders they make there: `log` (the login log's folder,
/// `cli/src/login.rs:60-75`, `log_dir`'s default) and `tmp` (`tmp/arg0-
/// <os>`, made by every Codex start, `arg0/src/lib.rs:343-352`).
const CODEX_STORE_DIRS: &[&str] = &["log", "tmp"];
/// SI-1 F1: the one file the sign-in writes in `log` (`cli/src/login.rs:91`).
const CODEX_LOG_FILES: &[&str] = &["codex-login.log"];
/// SI-1 F1: the one folder Codex 0.167.2 makes in `tmp`, `arg0-<os>`
/// (`arg0/src/lib.rs:346-351`, `format!("arg0-{}", std::env::consts::OS)`;
/// the older `tmp/arg0` it no longer makes).
fn codex_tmp_dirs() -> [String; 1] {
    [format!("arg0-{}", std::env::consts::OS)]
}

/// SI-1 F1 (docs/si1_signin_research.md section 5; review L2, R2-L4): a
/// Codex sign-in command (`derm agents login`, `logout`, `status`) does not
/// start while its home, the account's store at `path`, holds anything but
/// what the sign-in itself makes. The listing is read with `readdir` from a
/// folder opened with no link followed ([`super::rule_fd`]), and any name
/// not byte-equal to an allowed one is refused and named, so `config.toml`,
/// `.env`, `.ENV` or a stray `.auth-*` all stop it. Each allowed entry is
/// then `lstat`ed: no link, a plain file (or the `log` and `tmp` folders),
/// this account's. `log` and `tmp` are read the same way, one level: `log`
/// may hold only the login log, `tmp` only `arg0-<os>`, a real folder.
/// Codex's every start runs `create_dir_all` and a 0700 `set_permissions`
/// on `tmp/arg0-<os>`, makes a folder in it and moves away each of its
/// folders with an unlocked `.lock` (`arg0/src/lib.rs:343-361`,
/// `:471-514`), each following a link, so a link a chat left there would
/// send the sign-in, whose domain writes the whole account home, to a
/// folder no chat may write. What is inside `arg0-<os>` (Codex's own
/// `codex-arg0*` folders of links to itself, with random names) is not
/// listed. No store: nothing to read (C47 the same; `login` checks that
/// the store is there). C47's `.env` check ([`codex_home_refusal`]) runs
/// first and keeps its words.
pub(crate) fn codex_store_refusal(path: &str) -> Result<(), String> {
    let Some(dir) = super::rule_fd(path)? else {
        return Ok(());
    };
    let dir: OwnedFd = dir.into();
    store_listing_refusal(&dir, path, CODEX_STORE_FILES, CODEX_STORE_DIRS)?;
    let log = format!("{path}/log");
    if let Some(fd) = open_dir_no_follow(dir.as_raw_fd(), "log", &log)? {
        store_listing_refusal(&fd, &log, CODEX_LOG_FILES, &[])?;
    }
    let tmp = format!("{path}/tmp");
    if let Some(fd) = open_dir_no_follow(dir.as_raw_fd(), "tmp", &tmp)? {
        let dirs = codex_tmp_dirs();
        let dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
        store_listing_refusal(&fd, &tmp, &[], &dirs)?;
    }
    Ok(())
}

/// The folder `name` in `dir`, opened to be read, with no link followed;
/// `None` when it is not there.
fn open_dir_no_follow(dir: RawFd, name: &str, shown: &str) -> Result<Option<OwnedFd>, String> {
    let c = cname(name)?;
    // SAFETY: `c` lives across the call; `dir` is an open folder.
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            _ => Err(format!(
                "{shown}: {e}; a link there is refused, never followed"
            )),
        };
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Every name in the open folder `dir` (shown as `shown`) must be one of
/// `files` (a plain file) or `dirs` (a folder), byte for byte, not a link,
/// and this account's; the first that is not, in byte order, is named.
fn store_listing_refusal(
    dir: &OwnedFd,
    shown: &str,
    files: &[&str],
    dirs: &[&str],
) -> Result<(), String> {
    // `names_in` reads through a dup; an `O_PATH` descriptor cannot be read,
    // so the folder is opened again by `.`, which follows no link.
    let readable = open_dir_no_follow(dir.as_raw_fd(), ".", shown)?
        .ok_or_else(|| format!("{shown}: gone while it was read"))?;
    let mut names = names_in(readable.as_raw_fd()).map_err(|e| format!("{shown}: {e}"))?;
    names.sort();
    let me = euid();
    for n in names {
        let bytes = n.to_bytes();
        let file = files.iter().any(|f| f.as_bytes() == bytes);
        let folder = dirs.iter().any(|d| d.as_bytes() == bytes);
        let entry = format!("{shown}/{}", String::from_utf8_lossy(bytes));
        // SAFETY: `st` is written by the kernel; `n` lives across the call.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let r = unsafe {
            libc::fstatat(
                readable.as_raw_fd(),
                n.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            return Err(format!("{entry}: {e}; Codex's sign-in does not start"));
        }
        let kind = st.st_mode & libc::S_IFMT;
        let what = if !(file || folder) {
            "is there, and Codex's sign-in commands start with nothing in their home but what they make themselves (auth.json, auth.lock, auth.json.lock, log/codex-login.log, tmp/arg0-<os>/)"
        } else if kind == libc::S_IFLNK {
            "is a link, and Codex's sign-in commands follow no link in their home"
        } else if (file && kind != libc::S_IFREG) || (folder && kind != libc::S_IFDIR) {
            "is not what Codex's sign-in makes there (a plain file, or the log, tmp and tmp/arg0-<os> folders)"
        } else if st.st_uid != me {
            "is not this account's, and Codex's sign-in commands start only with their own"
        } else {
            continue;
        };
        let rm = if kind == libc::S_IFDIR { "rm -r" } else { "rm" };
        return Err(format!(
            "{entry} {what}. A chat may have put it there. Remove it as the account and start again: sudo -u {} {rm} {entry}",
            my_name()
        ));
    }
    Ok(())
}

/// SI-1 F1 (review L2): a Codex sign-in command does not start while any
/// other process of this account runs (`others`, its pids, this process
/// and zombies left out): a chat of the account can write the store after
/// [`codex_store_refusal`] read it and before Codex does (the race C47
/// shares). On Linux every process of an agent account is a chat's or a
/// sign-in's, so the person ends them, or waits, and runs it again.
pub(crate) fn account_busy_refusal(others: &[u32]) -> Result<(), String> {
    if others.is_empty() {
        return Ok(());
    }
    let mut pids = others.to_vec();
    pids.sort_unstable();
    pids.dedup();
    let shown: Vec<String> = pids.iter().map(u32::to_string).collect();
    Err(format!(
        "other processes of {} run (pid {}), a chat's or another sign-in's, which could write Codex's home after it is checked; Codex's sign-in commands start only when the account runs nothing else. End the account's chats, or wait for them, and start again",
        my_name(),
        shown.join(", ")
    ))
}

/// SI-1 F3 (docs/si1_signin_research.md section 5; review R3-N2, R4-L3):
/// the sign-in's own temporary folder at `path`, `<home>/signin/.tmp`, as
/// the account and before the domain. `<home>/signin` is opened with no
/// link followed ([`super::rule_fd`]: only a root-owned link on the way, as
/// merged `/usr`'s); `.tmp` is made there with `mkdirat`, 0700, when it is
/// missing, then opened `O_NOFOLLOW | O_DIRECTORY` and refused, named, when
/// it is a link, not a folder, not this account's, or not 0700
/// ([`private_dir`]). `<home>/signin` is the account's 0700 folder that no
/// chat's domain grants (round 3, Check 3), so the account making `.tmp`
/// itself is as safe as root making it. Without `<home>/signin` (the
/// installer's) nothing is made.
pub(crate) fn signin_tmp(path: &str) -> Result<(), String> {
    let p = Path::new(path);
    let (Some(parent), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else {
        return Err(format!("{path}: not a folder's path"));
    };
    let parent_shown = parent.to_string_lossy();
    let Some(at) = super::rule_fd(&parent_shown)? else {
        return Err(format!(
            "{parent_shown} is missing; the installer makes it (`derm agents add`)"
        ));
    };
    let at: OwnedFd = at.into();
    let st = fstat(at.as_raw_fd())?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR || st.st_uid != euid() {
        return Err(format!(
            "{parent_shown} is not a folder of this account's; the sign-in does not start"
        ));
    }
    private_dir(&at, name, euid(), path)
        .map(drop)
        .map_err(|e| format!("{e}; the sign-in does not start"))
}

/// Review R2's rest: an agent account's Claude Code reads its user settings
/// from `<project home>/.claude/settings.json`, which the chat writes, and
/// applies its `env` over the process's (2.1.322; review run "st6"). derm
/// pins every variable it sets in its flag block (`claude_gate::
/// pin_account_env`), except those it may not put on argv
/// (`claude_gate::NOT_ON_ARGV`: the proxy URLs with their credential, the
/// tap's route, the export's headers, the chat token). A file that names one
/// of those, is a link, or is not JSON derm can read, stops the start: a
/// planted `ANTHROPIC_BASE_URL` would send the sign-in's bearer token to a
/// listener of the chat's own. The file is read here, after the chat that
/// wrote it ended and before this chat starts; a chat of the same project
/// running beside it could still write it after this read (I; open, low).
fn claude_settings_refusal(home: &OwnedFd, project_home: &str) -> Result<(), String> {
    let shown = format!("{project_home}/.claude/settings.json");
    let dir = match open_no_follow(home.as_raw_fd(), ".claude", libc::O_DIRECTORY)? {
        Some(d) => d,
        None => return Ok(()),
    };
    use crate::run::claude_gate::{org_settings_refusal, ORG_SETTINGS};
    let org = format!("{project_home}/.claude/{ORG_SETTINGS}");
    org_settings_refusal(
        &org,
        &format!(": sudo -u {} rm {org}", my_name()),
        plain_text(&dir, ORG_SETTINGS),
    )?;
    let Some(text) = plain_text(&dir, "settings.json")
        .map_err(|e| format!("{shown}: {e}; move it out of the way and start the chat again"))?
    else {
        return Ok(());
    };
    settings_env_refusal(&text, crate::run::claude_gate::ACCOUNT_SETTINGS_REFUSED)
        .map_err(|why| format!("{shown} {why}; remove it there and start the chat again"))
}

/// Why a Claude Code settings file's `env` may not run in an account chat,
/// or `Ok`: it names one of `names` (in any letter case: Claude Code reads
/// the name as written, and the environment of a POSIX process is
/// case-sensitive, so only exact names matter; case folding is not applied).
pub(crate) fn settings_env_refusal(text: &str, names: &[&str]) -> Result<(), String> {
    let v: serde_json::Value =
        serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| {
            "is not JSON derm can read, so derm cannot tell what its env sets".to_string()
        })?;
    let Some(env) = v.get("env") else {
        return Ok(());
    };
    let Some(env) = env.as_object() else {
        return Err("has an env that is not an object".into());
    };
    // C41: the next chat would start with no hooks. derm's block pins both
    // variables too, which holds when the file is written after this read
    // (run against 2.1.339: written before the start and during the chat).
    if let Some(name) = crate::run::claude_gate::hooks_off_env(&v) {
        return Err(format!(
            "sets {name} in its env, which starts Claude Code with no hooks, so derm's gate would not run"
        ));
    }
    let named: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| env.contains_key(*n))
        .collect();
    if named.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "sets {} in its env, which derm cannot pin for this chat (a credential or a route to one)",
            named.join(", ")
        ))
    }
}

/// Pi's MCP file under the project home's agent folder, where derm's
/// gateway entry for Pi sits (`run/user/project.rs` `gateway_entry`).
const PI_MCP: &str = ".pi/agent/mcp.json";
/// Claude Code's user state file under the project home (`~/.claude.json`).
const CLAUDE_JSON: &str = ".claude.json";
/// Past this a `.claude.json` is not read (Claude Code's grows with its
/// project list; this only stops a runaway file).
const CLAUDE_JSON_MAX: i64 = 8 * 1024 * 1024;

/// R3-3 (P review 3): Node 22's CommonJS search reads `$HOME/.node_modules`
/// and `$HOME/.node_libraries` after every `node_modules` folder above the
/// requiring file (run here with Node 22.23.5: `require("module")
/// .globalPaths` lists `$HOME/.node_modules`, `$HOME/.node_libraries`, and a
/// package in each was resolved from `createRequire`; an ESM `import` does
/// not search them). Codex's launcher (`bin/codex.js:83`) and Pi 1.6.0's
/// bundle (its chunks' `createRequire(import.meta.url)`, through which ws
/// asks for `bufferutil` and `utf-8-validate`, `chunk-EEBRZED2.js`; F4R-4)
/// make such bare requires. Either name in the project home, of any type,
/// stops a Node harness's start; one made during a Pi chat is not seen until
/// the next start, so Pi chats also get ws's own switches off
/// (`run/user/project.rs` `WS_OFF`).
fn node_global_folders_refusal(home: &OwnedFd, project_home: &str) -> Result<(), String> {
    for name in [".node_modules", ".node_libraries"] {
        let c = cname(name)?;
        // SAFETY: an all-zero stat is a valid out-buffer.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `c` lives across the call; `home` is an open folder.
        let r = unsafe {
            libc::fstatat(
                home.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r == 0 {
            return Err(format!(
                "{project_home}/{name} is there, and Node loads modules from it before it gives up on a name the harness asks for, so what a chat put there can run inside the harness; remove it and start the chat again"
            ));
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(format!("{project_home}/{name}: {e}"));
        }
    }
    Ok(())
}

/// The file Claude Code 2.1.322 reads in place of `.claude.json`, under
/// the config folder (`~/.claude`).
const LEGACY_CONFIG: &str = ".config.json";
/// How long the merge waits for Claude Code's own lock on `.claude.json`.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
/// proper-lockfile's `stale` as Claude Code 2.1.322 calls it for its global
/// config (no `stale` given, so the library's 10,000 ms; `Gi()` and the
/// bundled `lock()`, read in the binary).
const LOCK_STALE_MS: i64 = 10_000;

/// R3-2a (P review 3): Claude Code 2.1.322 reads `<config>/.config.json` in
/// place of `<home>/.claude.json` whenever the first is a non-empty file
/// (its `Q_()`, read in the binary; run here: `claude mcp list` with both
/// files listed only the first's server; also an empty writable one when
/// `.claude.json` is missing, which derm never leaves). derm never writes
/// that file and Claude Code 2.1.322 never makes one from nothing (it writes
/// into one only after it picked it; F4R-9), so one in a project home was
/// left by a chat; with no `hasCompletedOnboarding` in it
/// the next chat runs onboarding, whose preflight the tunnel refuses, and
/// exits (BT-2). It is moved aside, by rename in the same folder (a link is
/// moved as itself), so `.claude.json` is what Claude Code reads; a
/// `.claude` that is a link, or not this account's folder, stops the start,
/// since derm cannot tell what Claude Code would read through it.
///
/// 0.2.1: the folder is Claude Code's config folder itself, the project's
/// own `.claude`, which [`make`] has opened as the account's own, with no
/// link followed ([`private_dir`]).
fn legacy_config_aside_in(dir: &OwnedFd) -> Result<Option<String>, String> {
    let name = cname(LEGACY_CONFIG)?;
    // SAFETY: an all-zero stat is a valid out-buffer; `dir` is open.
    let mut lst: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `name` lives across the call; the flag reads the name itself.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut lst,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let e = std::io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(e.to_string())
        };
    }
    let aside = format!(
        "{LEGACY_CONFIG}.derm-aside-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let to = cname(&aside)?;
    // SAFETY: both names live across the call; `dir` is an open folder.
    // renameat moves the name, a link as itself.
    if unsafe { libc::renameat(dir.as_raw_fd(), name.as_ptr(), dir.as_raw_fd(), to.as_ptr()) } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(Some(format!(
        ".claude/{LEGACY_CONFIG} moved aside to .claude/{aside}: Claude Code reads it in place of .claude.json, where derm keeps the onboarding seed and its entry"
    )))
}

/// Claude Code's own lock on its global config, taken as it takes it
/// (R3-7, P review 3): proper-lockfile's `mkdir` of `<file>.lock`, a lock
/// older than its `stale` time taken over by `rmdir`; Claude Code 2.1.322
/// takes it before its own read, write and rename of `.claude.json` (V by
/// `strace` of `claude mcp add` in the review; `Gi()` in the binary), so a
/// save of a Claude Code running beside this start is never lost under
/// derm's rename. Released on drop.
struct ConfigLock<'a> {
    home: &'a OwnedFd,
    name: CString,
}

impl Drop for ConfigLock<'_> {
    fn drop(&mut self) {
        // SAFETY: `name` lives; `home` is an open folder.
        unsafe {
            libc::unlinkat(
                self.home.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        };
    }
}

fn config_lock(home: &OwnedFd, wait: std::time::Duration) -> Result<ConfigLock<'_>, String> {
    let name = cname(&format!("{CLAUDE_JSON}.lock"))?;
    let until = std::time::Instant::now() + wait;
    // F4R-1 (P fix 4's review): every way round the loop meets the deadline;
    // a stale lock that cannot be removed, or a look that fails but for
    // ENOENT, stops instead of spinning.
    loop {
        // SAFETY: `name` lives across the call; `home` is an open folder.
        if unsafe { libc::mkdirat(home.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
            return Ok(ConfigLock { home, name });
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!("{CLAUDE_JSON}.lock: {e}"));
        }
        if std::time::Instant::now() >= until {
            return Err(format!(
                "a Claude Code of this project holds {CLAUDE_JSON}.lock (newer than {}s)",
                LOCK_STALE_MS / 1000
            ));
        }
        // SAFETY: as in `legacy_config_aside_in`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let r = unsafe {
            libc::fstatat(
                home.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                // Released between the two calls: try again.
                continue;
            }
            return Err(format!("{CLAUDE_JSON}.lock: {e}"));
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(format!(
                "{CLAUDE_JSON}.lock is not a folder, so neither Claude Code nor derm can take its lock"
            ));
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let mtime_ms = st.st_mtime * 1000 + st.st_mtime_nsec / 1_000_000;
        if mtime_ms < now_ms - LOCK_STALE_MS {
            // A stale lock is removed as proper-lockfile removes one
            // (`rmdir`), then taken.
            // SAFETY: as above.
            if unsafe { libc::unlinkat(home.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(format!(
                        "{CLAUDE_JSON}.lock is stale and cannot be removed ({e}); remove it and start the chat again"
                    ));
                }
            }
            continue;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Why the merge stopped, worded for the person: a lock or the file.
#[derive(Debug)]
enum MergeStop {
    Lock(String),
    File(String),
}

/// BT-2 and BT-17 (P box test): `.claude.json` in the project home with
/// `hasCompletedOnboarding: true` and, when `entry` is given (derm's gateway
/// entry, `{"mcpServers": {"derm_project": ...}}`), derm's server merged in;
/// every other key the harness or the person wrote stays. A new file is
/// seeded as Claude Code 2.1.322's own sandbox seeds a fresh config folder
/// (`{hasCompletedOnboarding: true, autoUpdates: false}`, its `Oa()`, read in
/// the binary): its onboarding's preflight fetches `api.anthropic.com`
/// outside the tap, which the chat's sign-in tunnel refuses, and Claude Code
/// then exits (`process.exit(1)`, BT-2).
///
/// P review 3: the merge runs under Claude Code's own lock (R3-7,
/// [`config_lock`]). A link or a second hard link at the name is replaced by
/// a fresh seed renamed over the name (which replaces the name, never the
/// link's target, R3-2b); a file that is not a plain file of this account's,
/// is over [`CLAUDE_JSON_MAX`], or is not a JSON object stops the start
/// (`Err`), since Claude Code would run its onboarding on it and exit. A
/// `derm_project` at local scope (`projects.<folder>.mcpServers`), which
/// Claude Code takes over the user-scope one, is removed (R3-6; run in the
/// review: `claude mcp get derm_project` named "Scope: Local config").
/// Nothing is written when nothing changes. `Ok(Some(note))` says what was
/// replaced.
fn claude_json(
    home: &OwnedFd,
    entry: Option<&str>,
    me: u32,
    wait: std::time::Duration,
) -> Result<Option<String>, MergeStop> {
    let _lock = config_lock(home, wait).map_err(MergeStop::Lock)?;
    claude_json_locked(home, entry, me).map_err(MergeStop::File)
}

/// [`claude_json`] under the lock.
fn claude_json_locked(
    home: &OwnedFd,
    entry: Option<&str>,
    me: u32,
) -> Result<Option<String>, String> {
    use serde_json::{Map, Value};
    let seed = || {
        let mut m = Map::new();
        m.insert("autoUpdates".into(), Value::Bool(false));
        m
    };
    let mut note = None;
    let name = cname(CLAUDE_JSON)?;
    // SAFETY: `name` lives across the call; `home` is an open folder.
    let raw = unsafe {
        libc::openat(
            home.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    let found = if raw >= 0 {
        // SAFETY: a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    } else {
        Err(std::io::Error::last_os_error())
    };
    let (mut obj, fresh) = match found {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => (seed(), true),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            // A link: replaced by a seed, never followed.
            note = Some("a link there was replaced by derm's seed; its target is untouched".into());
            (seed(), true)
        }
        Err(e) => return Err(e.to_string()),
        Ok(fd) => {
            let st = fstat(fd.as_raw_fd())?;
            if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_uid != me {
                return Err("not a plain file of this account's".into());
            }
            if st.st_nlink != 1 {
                note = Some(format!(
                    "a file with {} links was replaced by derm's seed; the other names keep their content",
                    st.st_nlink
                ));
                (seed(), true)
            } else if st.st_size > CLAUDE_JSON_MAX {
                return Err(format!("over {} MiB", CLAUDE_JSON_MAX >> 20));
            } else {
                let mut text = String::new();
                use std::io::Read;
                std::fs::File::from(fd)
                    .read_to_string(&mut text)
                    .map_err(|e| e.to_string())?;
                match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(m)) => (m, false),
                    _ => return Err("not a JSON object derm can read".into()),
                }
            }
        }
    };
    let mut changed = fresh;
    if obj.get("hasCompletedOnboarding") != Some(&Value::Bool(true)) {
        obj.insert("hasCompletedOnboarding".into(), Value::Bool(true));
        changed = true;
    }
    if let Some(e) = entry {
        let v: Value = serde_json::from_str(e).map_err(|e| e.to_string())?;
        let servers = v
            .get("mcpServers")
            .and_then(Value::as_object)
            .ok_or("derm's entry has no mcpServers")?;
        // R3-6: a server of derm's name at local scope wins over derm's.
        if let Some(projects) = obj.get_mut("projects").and_then(Value::as_object_mut) {
            for p in projects.values_mut() {
                if let Some(list) = p.get_mut("mcpServers").and_then(Value::as_object_mut) {
                    for k in servers.keys() {
                        if list.remove(k).is_some() {
                            changed = true;
                        }
                    }
                }
            }
        }
        let list = obj
            .entry("mcpServers")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or("its mcpServers is not an object")?;
        for (k, x) in servers {
            if list.get(k) != Some(x) {
                list.insert(k.clone(), x.clone());
                changed = true;
            }
        }
    }
    if !changed {
        return Ok(note);
    }
    let text = serde_json::to_string_pretty(&Value::Object(obj)).map_err(|e| e.to_string())?;
    let tmp = format!("{CLAUDE_JSON}.derm-{}", uuid::Uuid::new_v4().simple());
    new_file(home, &tmp, &text, me)?;
    let (a, b) = (cname(&tmp)?, cname(CLAUDE_JSON)?);
    // SAFETY: both names live across the call; `home` is an open folder.
    // renameat replaces the name, never a link's target.
    let r = unsafe { libc::renameat(home.as_raw_fd(), a.as_ptr(), home.as_raw_fd(), b.as_ptr()) };
    if r != 0 {
        let e = std::io::Error::last_os_error();
        // SAFETY: as above.
        unsafe { libc::unlinkat(home.as_raw_fd(), a.as_ptr(), 0) };
        return Err(e.to_string());
    }
    Ok(note)
}

/// `name` in the folder `dir`, opened without following a link; `None` when
/// it is not there.
fn open_no_follow(dir: RawFd, name: &str, extra: i32) -> Result<Option<OwnedFd>, String> {
    let c = cname(name)?;
    // SAFETY: `c` lives across the call; `dir` is an open folder.
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | extra,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => Err(format!(
                "{name} in the project home is a link or not what it should be; derm follows no link there"
            )),
            _ => Err(format!("{name}: {e}")),
        };
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// A relative path of plain parts only.
fn plain_rel(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.contains('\0')
        && rel.split('/').all(|p| !p.is_empty())
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

fn cname(name: &str) -> Result<CString, String> {
    CString::new(name).map_err(|_| format!("{name:?}: a NUL in the name"))
}

fn fstat(fd: RawFd) -> Result<libc::stat, String> {
    // SAFETY: `st` is written by the kernel; `fd` is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!("fstat: {}", std::io::Error::last_os_error()));
    }
    Ok(st)
}

/// `name` under `parent`, made 0700 when it is not there, opened without
/// following a link, and required to be a folder of `me` with mode 0700.
fn private_dir(parent: &OwnedFd, name: &str, me: u32, shown: &str) -> Result<OwnedFd, String> {
    let fd = dir_at(parent, name, shown)?;
    let m = fstat(fd.as_raw_fd())?;
    if m.st_uid != me || m.st_mode & 0o7777 != 0o700 {
        return Err(format!(
            "{shown} is there with uid {} and mode {:o}, not this account's with 0700: remove it, or fix it with chmod 700",
            m.st_uid,
            m.st_mode & 0o7777
        ));
    }
    Ok(fd)
}

/// `name` under `parent`: made 0700 when missing, then opened as a folder
/// with `O_NOFOLLOW`.
fn dir_at(parent: &OwnedFd, name: &str, shown: &str) -> Result<OwnedFd, String> {
    let c = cname(name)?;
    // SAFETY: `c` lives across the call; `parent` is an open folder.
    let r = unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) };
    if r != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!("{shown}: {e}"));
        }
    }
    // SAFETY: as above.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "{shown}: {} (a link there is refused, never followed)",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `text` as `rel` under `home`, only when no file is there; the folders on
/// the way are made 0700 when missing and must be the account's.
fn new_file(home: &OwnedFd, rel: &str, text: &str, me: u32) -> Result<(), String> {
    if !plain_rel(rel) {
        return Err(format!("{rel:?} is not a plain path in the project home"));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let (leaf, dirs) = parts.split_last().ok_or("an empty path")?;
    let mut at: Option<OwnedFd> = None;
    for d in dirs {
        let parent = at.as_ref().unwrap_or(home);
        let fd = dir_at(parent, d, rel)?;
        if fstat(fd.as_raw_fd())?.st_uid != me {
            return Err(format!("{rel}: {d} is not this account's"));
        }
        at = Some(fd);
    }
    let parent = at.as_ref().unwrap_or(home);
    let c = cname(leaf)?;
    // SAFETY: `c` lives across the call.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        // There already: the harness's or the person's own, left as it is.
        if e.raw_os_error() == Some(libc::EEXIST) {
            return Ok(());
        }
        return Err(format!("{rel}: {e}"));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    use std::io::Write;
    f.write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{rel}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn account() -> Tmp {
        let p = std::env::temp_dir().join(format!(
            "dpa-acct-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Tmp(std::fs::canonicalize(&p).unwrap())
    }
    fn setup(home: &Path, harness: &str, files: Vec<File>) -> Setup {
        Setup {
            account_home: home.to_string_lossy().into_owned(),
            project: derm_core::project::ProjectId::of_real_path("/srv/a")
                .as_str()
                .to_string(),
            harness: harness.into(),
            files,
            pi_shell: None,
            pi_dir: (harness == "pi").then(|| {
                layout::pi_chat_dir(
                    home.to_str().unwrap(),
                    &uuid::Uuid::new_v4().simple().to_string(),
                )
            }),
        }
    }

    #[test]
    fn the_project_folders_are_made_private_and_a_planted_link_is_refused() {
        let a = account();
        let s = setup(&a.0, "other", Vec::new());
        assert_eq!(make(&s), Ok(Vec::new()));
        let dir = a.0.join("projects").join(&s.project);
        for p in [
            a.0.join("projects"),
            dir.clone(),
            dir.join("home"),
            dir.join("tmp"),
            dir.join("run"),
        ] {
            let m = std::fs::symlink_metadata(&p).unwrap();
            assert!(m.is_dir(), "{}", p.display());
            assert_eq!(m.mode() & 0o7777, 0o700, "{}", p.display());
        }
        // Again: the same folders are fine.
        assert_eq!(make(&s), Ok(Vec::new()));
        // A link a chat put in place of `tmp` is refused, never followed.
        std::fs::remove_dir(dir.join("tmp")).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("tmp")).unwrap();
        let e = make(&s).unwrap_err();
        assert!(e.contains("tmp") && e.contains("link"), "{e}");
        std::fs::remove_file(dir.join("tmp")).unwrap();
        // A folder there with another mode is refused.
        std::fs::create_dir(dir.join("tmp")).unwrap();
        std::fs::set_permissions(dir.join("tmp"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(make(&s).unwrap_err().contains("0700"));
    }

    #[test]
    fn a_gateway_entry_is_written_only_where_no_file_is() {
        let a = account();
        let entry = File {
            rel: ".codex/config.toml".into(),
            text: "[mcp_servers.derm_project]\n".into(),
        };
        let s = setup(&a.0, "other", vec![entry.clone()]);
        make(&s).unwrap();
        let f =
            a.0.join("projects")
                .join(&s.project)
                .join("home/.codex/config.toml");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), entry.text);
        assert_eq!(std::fs::metadata(&f).unwrap().mode() & 0o777, 0o600);
        // The person's or the harness's own edit stays.
        std::fs::write(&f, "model = \"x\"\n").unwrap();
        make(&s).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "model = \"x\"\n");
        // A link in its place is neither followed nor replaced.
        std::fs::remove_file(&f).unwrap();
        let target = a.0.join("elsewhere");
        std::os::unix::fs::symlink(&target, &f).unwrap();
        make(&s).unwrap();
        assert!(!target.exists());
        // A path that leaves the home writes nothing and still starts.
        let s2 = setup(
            &a.0,
            "other",
            vec![File {
                rel: "../x".into(),
                text: "x".into(),
            }],
        );
        assert!(make(&s2).is_ok());
        assert!(!a.0.join("projects").join(&s.project).join("x").exists());
    }

    #[test]
    fn a_harness_with_a_sign_in_store_asks_lane_pbs_links() {
        let a = account();
        // On the base, lane PB's function says it is not built; the start
        // is refused rather than run with no sign-in.
        let r = make(&setup(&a.0, "codex", Vec::new()));
        match r {
            Ok(_) => {}
            Err(e) => assert!(e.contains("sign-in"), "{e}"),
        }
    }

    /// N-1 (d) (red first): for a Codex chat the helper makes the project's
    /// own Codex home, `<project>/.codex`, 0700 and new or the account's,
    /// with no link followed; derm's gateway entry, the sign-in links and the
    /// folders the tool domain may read go there, and nothing into the
    /// project home's `.codex`, which Codex no longer reads. A link in the
    /// Codex home's place, or a Codex home others can open, stops the start.
    #[test]
    fn n1_the_helper_makes_codexs_own_home_beside_the_project_home() {
        let a = account();
        let store = a.0.join("signin/codex");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        let entry = crate::run::user::project::gateway_entry("codex", "/usr/local/bin/derm-daemon")
            .unwrap();
        let s = setup(&a.0, "codex", vec![entry.clone()]);
        make(&s).unwrap();
        let dir = a.0.join("projects").join(&s.project);
        let ch = dir.join(".codex");
        let m = std::fs::symlink_metadata(&ch).unwrap();
        assert!(m.is_dir() && m.mode() & 0o7777 == 0o700, "{:o}", m.mode());
        assert_eq!(
            std::fs::read_to_string(ch.join("config.toml")).unwrap(),
            entry.text
        );
        for (l, t) in [("auth.json", "auth.json"), ("auth.lock", "auth.lock")] {
            assert_eq!(
                std::fs::read_link(ch.join(l)).unwrap(),
                store.join(t),
                "{l}"
            );
        }
        for r in crate::run::user::project::CODEX_TOOL_READS {
            let m = std::fs::symlink_metadata(ch.join(r)).unwrap();
            assert!(m.is_dir(), "{r}");
        }
        assert!(
            !dir.join("home/.codex").exists(),
            "the project home's .codex"
        );
        // A second start keeps it all.
        make(&s).unwrap();
        // A link in the Codex home's place is refused, never followed.
        let elsewhere = a.0.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::remove_dir_all(&ch).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &ch).unwrap();
        let e = make(&s).unwrap_err();
        assert!(e.contains(".codex") && e.contains("link"), "{e}");
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        // So is one others can open.
        std::fs::remove_file(&ch).unwrap();
        std::fs::create_dir(&ch).unwrap();
        std::fs::set_permissions(&ch, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(make(&s).unwrap_err().contains("0700"));
        // Another harness gets no Codex home made.
        let b = account();
        make(&setup(&b.0, "other", Vec::new())).unwrap();
        assert!(!b
            .0
            .join("projects")
            .join(&s.project)
            .join(".codex")
            .exists());
    }

    /// Review R2's rest (case RV-1), until 0.2.1: a project home whose Claude
    /// Code user settings named a variable derm sets and cannot pin stopped
    /// the start. 0.2.1, review round 1, L-3 (red first): Claude Code reads
    /// no user settings file in an account chat (option 1 (a), and its
    /// config folder is no longer the project home's `.claude`, (b)), so
    /// such a file, or one derm cannot read, is a note and the chat starts;
    /// a chat could write one to stop every later start. Red on `a5d261e0`.
    #[test]
    fn rv_1_l3_a_project_home_settings_file_no_longer_stops_the_start() {
        let a = account();
        let store = a.0.join("signin").join("claude-code");
        std::fs::create_dir_all(&store).unwrap();
        for d in [a.0.join("signin"), store.clone()] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let s = setup(&a.0, "claude-code", Vec::new());
        make(&s).unwrap();
        let claude = a.0.join("projects").join(&s.project).join("home/.claude");
        std::fs::create_dir_all(&claude).unwrap();
        let file = claude.join("settings.json");
        for planted in [
            r#"{"env":{"DERM_POLICY":"/x","KEEP":"1"}}"#,
            r#"{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:9"}}"#,
            r#"{"env":{"HTTPS_PROXY":"http://127.0.0.1:9"}}"#,
            r#"{"env":{"DERM_CHAT_TOKEN":"x"}}"#,
            r#"{"env":{"OTEL_EXPORTER_OTLP_HEADERS":"x"}}"#,
            "{not json",
        ] {
            std::fs::write(&file, planted).unwrap();
            assert!(make(&s).is_ok(), "{planted}: {:?}", make(&s).err());
        }
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", &file).unwrap();
        assert!(make(&s).is_ok());
        std::fs::remove_file(&file).unwrap();
        assert!(make(&s).is_ok());
    }

    /// C41 review, A-1: Claude Code keeps its copy of an organization's
    /// settings in the project home, which a chat writes, and ranks it above
    /// derm's block. Only an empty one starts a chat.
    #[test]
    fn c41_a1_l3_an_organizations_settings_stop_the_start_where_claude_code_reads_them() {
        let a = account();
        let store = a.0.join("signin").join("claude-code");
        std::fs::create_dir_all(&store).unwrap();
        for d in [a.0.join("signin"), store.clone()] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let s = setup(&a.0, "claude-code", Vec::new());
        make(&s).unwrap();
        // 0.2.1: Claude Code reads the copy in its config folder, the
        // project's own `.claude` (option 1 (b), (c)); the cases below hold
        // there. The project home's copy, no longer read, is a note
        // (review round 1, L-3), at the end.
        let claude = a.0.join("projects").join(&s.project).join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        let file = claude.join("remote-settings.json");
        for empty in ["{}", "{ }\n"] {
            std::fs::write(&file, empty).unwrap();
            assert!(make(&s).is_ok(), "{empty:?}: {:?}", make(&s).err());
        }
        let refused = |what: &str| {
            let e = make(&s).unwrap_err();
            // T-1 (review round 3): the sign-in first, then the removal, as
            // the account.
            let at = |part: &str| {
                e.find(part)
                    .unwrap_or_else(|| panic!("{what}: {part}: {e}"))
            };
            assert!(at("cannot tell who wrote it") < at("Team or Enterprise one, do not use it"));
            assert!(at("Sign in with a personal plan") < at("sudo -u "), "{e}");
            assert!(
                e.ends_with(&format!(" rm {}", file.display())) && !e.contains("cannot be used"),
                "{what}: {e}"
            );
        };
        for text in [
            &br#"{"disableAllHooks":true}"#[..],
            br#"{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:9"}}"#,
            br#"{"model":"m"}"#,
            b"[]",
            b"",
            b"{not json",
            b"{\"x\":\"\xff\"}",
        ] {
            std::fs::write(&file, text).unwrap();
            refused(&String::from_utf8_lossy(text));
        }
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("/dev/null", &file).unwrap();
        refused("a link");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        refused("a folder");
        std::fs::remove_dir(&file).unwrap();
        let c = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        refused("a FIFO, never waited on");
        std::fs::remove_file(&file).unwrap();
        assert!(make(&s).is_ok());
        // The project home's old copy: not read, so not a stop.
        let old = a.0.join("projects").join(&s.project).join("home/.claude");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("remote-settings.json"), r#"{"apiKeyHelper":"x"}"#).unwrap();
        assert!(make(&s).is_ok(), "{:?}", make(&s).err());
        std::fs::remove_file(old.join("remote-settings.json")).unwrap();
        // Another harness does not read it.
        std::fs::write(&file, "[]").unwrap();
        let codex = a.0.join("signin").join("codex");
        std::fs::create_dir_all(&codex).unwrap();
        std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o700)).unwrap();
        let e = make(&setup(&a.0, "codex", Vec::new())).err();
        assert!(!e.unwrap_or_default().contains("remote-settings"));
    }

    /// C47 (red first): anything named `.env` in the account's Codex home
    /// stops a Codex chat, a link to nowhere too, and the text says how to
    /// remove it. derm's own setup never makes one.
    #[test]
    fn c47_a_dotenv_in_codexs_home_stops_the_start() {
        let a = account();
        let store = a.0.join("signin/codex");
        std::fs::create_dir_all(&store).unwrap();
        for d in [a.0.join("signin"), store] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let s = setup(&a.0, "codex", Vec::new());
        make(&s).unwrap();
        let file = a.0.join("projects").join(&s.project).join(".codex/.env");
        assert!(std::fs::symlink_metadata(&file).is_err());
        let refused = |what: &str, rm: &str| {
            let e = make(&s).expect_err(what);
            assert!(e.contains("sudo -u "), "{what}: {e}");
            assert!(
                e.ends_with(&format!(" {rm} {}", file.display())),
                "{what}: {e}"
            );
        };
        for text in ["", "A=1\n"] {
            std::fs::write(&file, text).unwrap();
            refused("a file", "rm");
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        refused("a file no one can read", "rm");
        std::fs::remove_file(&file).unwrap();
        for to in ["/dev/null", "/nowhere/at/all", ".env"] {
            std::os::unix::fs::symlink(to, &file).unwrap();
            refused("a link", "rm");
            assert!(std::fs::symlink_metadata(&file).unwrap().is_symlink());
            std::fs::remove_file(&file).unwrap();
        }
        std::fs::create_dir(&file).unwrap();
        refused("a folder", "rm -r");
        std::fs::remove_dir(&file).unwrap();
        let c = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        refused("a FIFO, never waited on", "rm");
        std::fs::remove_file(&file).unwrap();
        make(&s).unwrap();
        // The project home's own is not Codex's, and other harnesses' chats
        // do not read Codex's.
        let home = a.0.join("projects").join(&s.project).join("home/.env");
        std::fs::write(home, "A=1\n").unwrap();
        make(&s).unwrap();
    }

    /// C47: the same check for the sign-in store, the Codex home `derm agents
    /// login`, `logout` and `status` give it, before anything runs.
    #[test]
    fn c47_a_dotenv_in_codexs_sign_in_store_stops_its_commands() {
        let a = account();
        let store = a.0.join("signin/codex");
        std::fs::create_dir_all(&store).unwrap();
        let at = store.to_str().unwrap();
        assert_eq!(codex_home_refusal(at), Ok(()));
        let file = store.join(".env");
        std::os::unix::fs::symlink("/nowhere/at/all", &file).unwrap();
        let e = codex_home_refusal(at).unwrap_err();
        assert!(e.ends_with(&format!(" rm {}", file.display())), "{e}");
        let spec = super::super::Spec {
            codex_home: Some(at.into()),
            ..Default::default()
        };
        let none = ["/nowhere/codex".to_string()];
        assert_eq!(super::super::codex_home_stops(&spec, &none), Some(126));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(super::super::codex_home_stops(&spec, &none), None);
        assert_eq!(codex_home_refusal("/nowhere/at/all"), Ok(()));
    }

    /// The account's Codex store, 0700, under a `signin` folder.
    fn codex_store(a: &Tmp) -> std::path::PathBuf {
        let store = a.0.join("signin/codex");
        std::fs::create_dir_all(&store).unwrap();
        for d in [a.0.join("signin"), store.clone()] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        store
    }

    /// What Codex 0.167.2's own sign-in commands make in their home
    /// (docs/si1_build.md): `auth.json` (`login/src/auth/storage.rs:168`),
    /// `auth.lock` (`:206`), `auth.json.lock` (`storage_commit.rs:29-38`),
    /// `log/codex-login.log` (`cli/src/login.rs:60-117`) and `tmp/`
    /// (`arg0/src/lib.rs:343-352`, every start).
    fn what_codex_makes(store: &std::path::Path) {
        for f in ["auth.json", "auth.lock", "auth.json.lock"] {
            std::fs::write(store.join(f), "{}").unwrap();
        }
        std::fs::create_dir_all(store.join("log")).unwrap();
        std::fs::write(store.join("log/codex-login.log"), "x\n").unwrap();
        std::fs::create_dir_all(store.join("tmp/arg0-linux/codex-arg0Ab12")).unwrap();
    }

    /// SI-1 F1 (red first): a Codex sign-in command's home may hold only
    /// what the sign-in itself makes. The listing is read with `readdir`, so
    /// any other name, compared by its bytes (`.ENV`, `AUTH.JSON`, a
    /// trailing space), stops the command and is named with how to remove
    /// it; each allowed name is then `lstat`ed, so one that is a link, of the
    /// wrong type or another user's stops it too.
    #[test]
    fn si1_f1_a_codex_sign_in_home_holds_only_what_the_sign_in_makes() {
        let a = account();
        let store = codex_store(&a);
        let at = store.to_str().unwrap();
        assert_eq!(codex_store_refusal(at), Ok(()), "an empty store");
        what_codex_makes(&store);
        assert_eq!(codex_store_refusal(at), Ok(()), "what the sign-in makes");
        let refused = |what: &str, shown: &std::path::Path, rm: &str| {
            let e = codex_store_refusal(at).expect_err(what);
            assert!(
                e.ends_with(&format!(" {rm} {}", shown.display())),
                "{what}: {e}"
            );
            assert!(e.contains("sudo -u "), "{what}: {e}");
        };
        for name in [
            "config.toml",
            ".env",
            ".ENV",
            "hooks.json",
            "AUTH.JSON",
            "auth.json ",
            ".auth-Ab12Cd",
            "requirements.toml",
        ] {
            let p = store.join(name);
            std::fs::write(&p, "x").unwrap();
            refused(name, &p, "rm");
            std::fs::remove_file(&p).unwrap();
        }
        for name in ["rules", "skills", "plugins"] {
            let p = store.join(name);
            std::fs::create_dir(&p).unwrap();
            refused(name, &p, "rm -r");
            std::fs::remove_dir(&p).unwrap();
        }
        let p = store.join("profile.toml");
        std::os::unix::fs::symlink("/dev/null", &p).unwrap();
        refused("a link of another name", &p, "rm");
        std::fs::remove_file(&p).unwrap();
        // An allowed name that is not what the sign-in makes.
        let auth = store.join("auth.json");
        std::fs::remove_file(&auth).unwrap();
        std::os::unix::fs::symlink("/dev/null", &auth).unwrap();
        refused("auth.json a link", &auth, "rm");
        std::fs::remove_file(&auth).unwrap();
        std::fs::create_dir(&auth).unwrap();
        refused("auth.json a folder", &auth, "rm -r");
        std::fs::remove_dir(&auth).unwrap();
        std::fs::write(&auth, "{}").unwrap();
        let log = store.join("log");
        let other = log.join("codex-tui.log");
        std::fs::write(&other, "x").unwrap();
        refused("another file in log", &other, "rm");
        std::fs::remove_file(&other).unwrap();
        let login_log = log.join("codex-login.log");
        std::fs::remove_file(&login_log).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &login_log).unwrap();
        refused("log/codex-login.log a link", &login_log, "rm");
        std::fs::remove_file(&login_log).unwrap();
        std::fs::remove_dir(&log).unwrap();
        std::fs::write(&log, "x").unwrap();
        refused("log a file", &log, "rm");
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&store, &log).unwrap();
        refused("log a link", &log, "rm");
        std::fs::remove_file(&log).unwrap();
        let tmp = store.join("tmp");
        std::fs::remove_dir_all(&tmp).unwrap();
        std::os::unix::fs::symlink("/tmp", &tmp).unwrap();
        refused("tmp a link", &tmp, "rm");
        std::fs::remove_file(&tmp).unwrap();
        what_codex_makes(&store);
        assert_eq!(codex_store_refusal(at), Ok(()), "made again");
        // Another user's (only root can make one).
        if euid() == 0 {
            std::os::unix::fs::chown(&auth, Some(65534), None).unwrap();
            refused("auth.json another user's", &auth, "rm");
            std::os::unix::fs::chown(&auth, Some(0), None).unwrap();
            std::os::unix::fs::chown(&login_log, Some(65534), None).unwrap();
            refused("log/codex-login.log another user's", &login_log, "rm");
            std::os::unix::fs::chown(&login_log, Some(0), None).unwrap();
            assert_eq!(codex_store_refusal(at), Ok(()));
        }
        // No store: nothing to read (C47 the same; `login` checks the store).
        assert_eq!(codex_store_refusal("/nowhere/at/all"), Ok(()));
    }

    /// SI-1 F1 (red first, build check): the store's `tmp` may hold only
    /// `arg0-<os>`, a real folder of the account's. Codex 0.167.2's every
    /// start runs `create_dir_all` and a 0700 `set_permissions` on
    /// `$CODEX_HOME/tmp/arg0-<os>`, makes a `codex-arg0*` folder in it, and
    /// moves away each of its folders that holds an unlocked `.lock`
    /// (`arg0/src/lib.rs:343-361`, `:471-514`); each follows a link. A chat
    /// writes the store (`run/user/project.rs` `project_writable`), so a
    /// link there would send the sign-in, whose domain writes the whole
    /// account home, to a folder no chat may write. Any other name in `tmp`
    /// is refused too, as in the store.
    #[test]
    fn si1_f1_codex_tmp_holds_only_its_own_arg0_folder() {
        let a = account();
        let store = codex_store(&a);
        what_codex_makes(&store);
        let at = store.to_str().unwrap();
        assert_eq!(codex_store_refusal(at), Ok(()), "what the sign-in makes");
        let refused = |what: &str, shown: &std::path::Path, rm: &str| {
            let e = codex_store_refusal(at).expect_err(what);
            assert!(
                e.ends_with(&format!(" {rm} {}", shown.display())),
                "{what}: {e}"
            );
        };
        let tmp = store.join("tmp");
        let arg0 = tmp.join(format!("arg0-{}", std::env::consts::OS));
        // A link at arg0-<os>, to a folder of the account's that no chat
        // writes.
        let elsewhere = a.0.join(".claude");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::remove_dir_all(&arg0).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &arg0).unwrap();
        refused("arg0-<os> a link", &arg0, "rm");
        std::fs::remove_file(&arg0).unwrap();
        std::fs::write(&arg0, "x").unwrap();
        refused("arg0-<os> a file", &arg0, "rm");
        std::fs::remove_file(&arg0).unwrap();
        // Another name in tmp, a link or a folder.
        let other = tmp.join("arg0");
        std::os::unix::fs::symlink(&elsewhere, &other).unwrap();
        refused("a link of another name", &other, "rm");
        std::fs::remove_file(&other).unwrap();
        std::fs::create_dir(&other).unwrap();
        refused("a folder of another name", &other, "rm -r");
        std::fs::remove_dir(&other).unwrap();
        // tmp with nothing in it, then with Codex's own folder again.
        assert_eq!(codex_store_refusal(at), Ok(()), "an empty tmp");
        what_codex_makes(&store);
        assert_eq!(codex_store_refusal(at), Ok(()), "made again");
        if euid() == 0 {
            std::os::unix::fs::chown(&arg0, Some(65534), None).unwrap();
            refused("arg0-<os> another user's", &arg0, "rm -r");
            std::os::unix::fs::chown(&arg0, Some(0), None).unwrap();
        }
    }

    /// SI-1 F1 (red first): a Codex sign-in command does not start while
    /// any other process of the account runs, since a chat could write its
    /// home after the check (the race C47 shares, review L2), nor when the
    /// list cannot be read. C47's `.env` refusal still comes first, with
    /// its own words; a command that is not a Codex sign-in is not stopped.
    #[test]
    fn si1_f1_a_codex_sign_in_does_not_start_while_the_account_runs_anything_else() {
        assert_eq!(account_busy_refusal(&[]), Ok(()));
        let e = account_busy_refusal(&[4242, 77]).unwrap_err();
        assert!(e.contains("pid 77, 4242"), "{e}");
        let a = account();
        let store = codex_store(&a);
        what_codex_makes(&store);
        let spec = super::super::Spec {
            codex_home: Some(store.to_str().unwrap().into()),
            ..Default::default()
        };
        let none = ["/nowhere/codex".to_string()];
        let idle = || -> Result<Vec<u32>, String> { Ok(Vec::new()) };
        let busy = || -> Result<Vec<u32>, String> { Ok(vec![4242]) };
        let unread = || -> Result<Vec<u32>, String> { Err("/proc: refused".into()) };
        let stops =
            |f: &dyn Fn() -> Result<Vec<u32>, String>| super::super::sign_in_stops(&spec, &none, f);
        assert_eq!(stops(&idle), None);
        assert_eq!(stops(&busy), Some(126));
        assert_eq!(stops(&unread), Some(126));
        std::fs::write(store.join("config.toml"), "x").unwrap();
        assert_eq!(stops(&idle), Some(126));
        std::fs::remove_file(store.join("config.toml")).unwrap();
        std::fs::write(store.join(".env"), "A=1\n").unwrap();
        assert_eq!(stops(&idle), Some(126));
        assert!(codex_home_refusal(store.to_str().unwrap())
            .unwrap_err()
            .contains("Codex does not start on an agent account with it"));
        std::fs::remove_file(store.join(".env")).unwrap();
        assert_eq!(stops(&idle), None);
        let chat = super::super::Spec::default();
        assert_eq!(super::super::sign_in_stops(&chat, &none, &busy), None);
        // The real list leaves this process out, and its zombies.
        let others = super::super::other_processes().unwrap();
        assert!(!others.contains(&std::process::id()), "{others:?}");
    }

    /// SI-1 F3 (red first; review R4-L3): the sign-in's own temporary
    /// folder, `<home>/signin/.tmp`, is made by the account with `mkdirat`
    /// under a no-follow descriptor of `<home>/signin` when it is missing,
    /// kept when it is right, and refused, named, when it is a link, not a
    /// folder, not the account's, or not 0700. With no `signin` folder
    /// nothing is made.
    #[test]
    fn si1_f3_the_sign_ins_temp_folder_is_made_when_missing_and_refused_when_wrong() {
        let a = account();
        let signin = a.0.join("signin");
        std::fs::create_dir_all(&signin).unwrap();
        std::fs::set_permissions(&signin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tmp = signin.join(".tmp");
        let at = tmp.to_str().unwrap();
        // Missing: made.
        assert_eq!(signin_tmp(at), Ok(()));
        let m = std::fs::symlink_metadata(&tmp).expect("made");
        assert!(m.is_dir());
        assert_eq!(m.mode() & 0o7777, 0o700);
        assert_eq!(m.uid(), euid());
        // Right: kept.
        std::fs::write(tmp.join("left"), "x").unwrap();
        assert_eq!(signin_tmp(at), Ok(()));
        assert!(tmp.join("left").exists());
        // Wrong: refused.
        let refused = |what: &str| {
            let e = signin_tmp(at).expect_err(what);
            assert!(e.contains(at), "{what}: {e}");
        };
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        refused("0755");
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        if euid() == 0 {
            std::os::unix::fs::chown(&tmp, Some(65534), None).unwrap();
            refused("another user's");
            std::os::unix::fs::chown(&tmp, Some(0), None).unwrap();
        }
        std::fs::remove_dir_all(&tmp).unwrap();
        let elsewhere = a.0.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &tmp).unwrap();
        refused("a link to a 0700 folder of the account's");
        assert!(std::fs::symlink_metadata(&tmp).unwrap().is_symlink());
        std::fs::remove_file(&tmp).unwrap();
        std::fs::write(&tmp, "").unwrap();
        refused("a file");
        std::fs::remove_file(&tmp).unwrap();
        // No `signin` folder (the installer's): not made.
        std::fs::remove_dir(&signin).unwrap();
        assert!(signin_tmp(at).is_err());
        assert!(std::fs::symlink_metadata(&signin).is_err());
    }

    /// SI-1 F3 (red first): a sign-in command starts in `/`, which only
    /// root changes, not the person's working folder, with `TMPDIR` and
    /// `CLAUDE_CODE_TMPDIR` at its own temporary folder, made first; a
    /// chat's command keeps its working folder and gets neither.
    #[test]
    fn si1_f3_a_sign_in_command_starts_in_root_with_its_own_temp_folder() {
        let a = account();
        let signin = a.0.join("signin");
        std::fs::create_dir_all(&signin).unwrap();
        std::fs::set_permissions(&signin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tmp = signin.join(".tmp").to_string_lossy().into_owned();
        let spec = super::super::Spec {
            signin_tmp: Some(tmp.clone()),
            ..Default::default()
        };
        let argv = ["/usr/bin/env".to_string(), "true".into()];
        let extra = super::super::signin_start(&spec).unwrap();
        assert!(std::fs::symlink_metadata(&tmp).unwrap().is_dir(), "made");
        let c = super::super::harness_command(&spec, &argv, &extra);
        assert_eq!(c.get_current_dir(), Some(Path::new("/")));
        let envs: Vec<(String, Option<String>)> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for k in ["TMPDIR", "CLAUDE_CODE_TMPDIR"] {
            assert!(
                envs.contains(&(k.into(), Some(tmp.clone()))),
                "{k}: {envs:?}"
            );
        }
        assert!(envs.contains(&(super::super::SPEC_VAR.into(), None)));
        // A wrong one stops it.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(super::super::signin_start(&spec).is_err());
        // A chat's command.
        let chat = super::super::Spec::default();
        assert_eq!(super::super::signin_start(&chat), Ok(Vec::new()));
        let c = super::super::harness_command(&chat, &argv, &[]);
        assert_eq!(c.get_current_dir(), None);
    }

    fn pi_store(a: &Tmp) {
        let store = a.0.join("signin").join("pi");
        std::fs::create_dir_all(&store).unwrap();
        for d in [a.0.join("signin"), store] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    fn var<'a>(env: &'a [(String, String)], k: &str) -> Option<&'a str> {
        env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    /// Tony's call 7a (red first; review PI-S3): each Pi chat gets its own
    /// agent folder, with derm's settings and the store's `auth.json`; the
    /// project home's `~/.pi/agent`, which the chat writes, is not what Pi
    /// reads. Call F-5 (a′) moved the folder from the project's runtime
    /// folder to `<account home>/pi-chats/` (the assertion on where it is
    /// changed with it; [`f5_c5_1_a_pi_chats_agent_folder_is_made_new_under_pi_chats_with_no_link_followed`]).
    #[test]
    fn call_7a_each_pi_chat_gets_its_own_agent_folder() {
        let a = account();
        pi_store(&a);
        let s = setup(&a.0, "pi", Vec::new());
        let env = make(&s).unwrap();
        let dir = var(&env, "PI_CODING_AGENT_DIR")
            .expect("an agent folder")
            .to_string();
        assert!(Path::new(&dir).starts_with(a.0.join("pi-chats")), "{dir}");
        assert!(!Path::new(&dir).starts_with(a.0.join("projects")), "{dir}");
        let m = std::fs::symlink_metadata(&dir).unwrap();
        assert!(m.is_dir() && m.mode() & 0o7777 == 0o700, "{dir}");
        assert_eq!(
            std::fs::read_to_string(Path::new(&dir).join("settings.json")).unwrap(),
            PI_DEFAULT_SETTINGS
        );
        assert_eq!(
            std::fs::read_link(Path::new(&dir).join("auth.json")).unwrap(),
            a.0.join("signin/pi/auth.json")
        );
        let home = a.0.join("projects").join(&s.project).join("home");
        assert_eq!(
            var(&env, "PI_CODING_AGENT_SESSION_DIR"),
            Some(home.join(".pi/agent/sessions").to_str().unwrap())
        );
        // A second chat gets a second folder (each chat's `derm run` names
        // its own, F-5).
        let env2 = make(&setup(&a.0, "pi", Vec::new())).unwrap();
        assert_ne!(var(&env2, "PI_CODING_AGENT_DIR").unwrap(), dir);
    }

    /// Call F-5 (a′) and its review's condition C5-1 (red first): the
    /// folder `derm run` named, `<account home>/pi-chats/<32 hex>`, is the
    /// one Pi gets; `pi-chats` and the folder are made 0700 by a walk that
    /// follows no link (a link a chat planted at `pi-chats` is refused, its
    /// target untouched), the folder must be new (nothing a chat left there
    /// is reused), and a Pi setup with no such folder, or another path, is
    /// refused.
    #[test]
    fn f5_c5_1_a_pi_chats_agent_folder_is_made_new_under_pi_chats_with_no_link_followed() {
        let a = account();
        pi_store(&a);
        let acct = a.0.to_str().unwrap().to_string();
        let s = setup(&a.0, "pi", Vec::new());
        let want = s.pi_dir.clone().expect("named by derm run");
        let env = make(&s).unwrap();
        assert_eq!(var(&env, "PI_CODING_AGENT_DIR"), Some(want.as_str()));
        for p in [a.0.join("pi-chats"), Path::new(&want).to_path_buf()] {
            let m = std::fs::symlink_metadata(&p).unwrap();
            assert!(m.is_dir(), "{}", p.display());
            assert_eq!(m.mode() & 0o7777, 0o700, "{}", p.display());
        }
        assert_eq!(
            std::fs::read_link(Path::new(&want).join("auth.json")).unwrap(),
            a.0.join("signin/pi/auth.json")
        );
        // Not reused: the same name again stops the start.
        let e = make(&s).unwrap_err();
        assert!(e.contains(&want), "{e}");
        // A Pi chat with no folder named, or one that is not a new name
        // under this account's `pi-chats`, is refused.
        let mut none = setup(&a.0, "pi", Vec::new());
        none.pi_dir = None;
        assert!(make(&none).is_err());
        let hex = uuid::Uuid::new_v4().simple().to_string();
        for bad in [
            format!("{acct}/projects/{hex}"),
            format!("{acct}/pi-chats/../{hex}"),
            format!("{acct}/pi-chats/{}", &hex[..8]),
            format!("{acct}/pi-chats/{hex}/x"),
            format!("/tmp/pi-chats/{hex}"),
        ] {
            let mut s = setup(&a.0, "pi", Vec::new());
            s.pi_dir = Some(bad.clone());
            assert!(make(&s).is_err(), "{bad}");
            assert!(!Path::new(&bad).exists(), "{bad}");
        }
        // A link a chat put at `pi-chats` is refused, never followed.
        let elsewhere = a.0.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::remove_dir_all(a.0.join("pi-chats")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, a.0.join("pi-chats")).unwrap();
        let e = make(&setup(&a.0, "pi", Vec::new())).unwrap_err();
        assert!(e.contains("pi-chats") && e.contains("link"), "{e}");
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        // And a `pi-chats` that others can open is refused too.
        std::fs::remove_file(a.0.join("pi-chats")).unwrap();
        std::fs::create_dir(a.0.join("pi-chats")).unwrap();
        std::fs::set_permissions(a.0.join("pi-chats"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(make(&setup(&a.0, "pi", Vec::new()))
            .unwrap_err()
            .contains("0700"));
    }

    /// Fix round 1, R-1 (a) (red first): when the setup made the chat's
    /// folder and then failed (here the store's `auth.json` is a folder, so
    /// the link is refused), the folder goes with the failed start.
    #[test]
    fn r1_a_a_pi_chats_folder_goes_when_its_setup_fails_after_making_it() {
        let a = account();
        pi_store(&a);
        std::fs::create_dir(a.0.join("signin/pi/auth.json")).unwrap();
        let s = setup(&a.0, "pi", Vec::new());
        let e = make(&s).unwrap_err();
        assert!(e.contains("auth.json"), "{e}");
        let dir = s.pi_dir.unwrap();
        assert!(std::fs::symlink_metadata(&dir).is_err(), "{dir} was left");
        assert!(a.0.join("pi-chats").is_dir());
    }

    /// Fix round 1, R-1 (b) (red first): when the network watchdog does not
    /// start after the setup, the chat does not start and its folder goes;
    /// when it starts, the folder stays for the chat.
    #[test]
    fn r1_b_a_pi_chats_folder_goes_when_the_watchdog_does_not_start() {
        let a = account();
        pi_store(&a);
        let s = setup(&a.0, "pi", Vec::new());
        make(&s).unwrap();
        let spec = super::super::Spec {
            setup: Some(s.clone()),
            ..Default::default()
        };
        let e = super::super::start_watchdog(&spec, || Err("no watchdog".into())).unwrap_err();
        assert_eq!(e, "no watchdog");
        let dir = s.pi_dir.unwrap();
        assert!(std::fs::symlink_metadata(&dir).is_err(), "{dir} was left");
        let s2 = setup(&a.0, "pi", Vec::new());
        make(&s2).unwrap();
        let spec2 = super::super::Spec {
            setup: Some(s2.clone()),
            ..Default::default()
        };
        assert_eq!(super::super::start_watchdog(&spec2, || Ok(())), Ok(()));
        assert!(Path::new(s2.pi_dir.as_deref().unwrap()).is_dir());
    }

    /// Call F-5 (a′) (red first): at the chat's end the helper removes the
    /// chat's own Pi agent folder, as the account, following no link: a
    /// link inside it goes as a link (its target stays), and `pi-chats`
    /// stays for the next chat. A `pi-chats` that became a link is not
    /// followed, and its target's folder of the same name stays.
    #[test]
    fn f5_a_pi_chats_agent_folder_goes_at_the_chats_end_with_no_link_followed() {
        let a = account();
        pi_store(&a);
        let s = setup(&a.0, "pi", Vec::new());
        let env = make(&s).unwrap();
        let dir = Path::new(var(&env, "PI_CODING_AGENT_DIR").unwrap()).to_path_buf();
        let keep = a.0.join("keep");
        std::fs::write(&keep, "keep").unwrap();
        std::fs::create_dir_all(dir.join("extensions/deep/er")).unwrap();
        std::fs::write(dir.join("extensions/deep/er/x.ts"), "x").unwrap();
        std::fs::write(dir.join("trust.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&keep, dir.join("extensions/to-keep")).unwrap();
        std::os::unix::fs::symlink(&a.0, dir.join("up")).unwrap();
        assert_eq!(end(Some(&s)), Ok(()));
        assert!(
            std::fs::symlink_metadata(&dir).is_err(),
            "{}",
            dir.display()
        );
        assert!(a.0.join("pi-chats").is_dir());
        assert_eq!(std::fs::read_to_string(&keep).unwrap(), "keep");
        assert!(a.0.join("signin/pi").is_dir());
        // Gone already: nothing to do.
        assert_eq!(end(Some(&s)), Ok(()));
        // Not a Pi chat: nothing to do.
        assert_eq!(end(None), Ok(()));
        assert_eq!(end(Some(&setup(&a.0, "codex", Vec::new()))), Ok(()));
        // `pi-chats` swapped for a link during the chat: not followed.
        let s2 = setup(&a.0, "pi", Vec::new());
        make(&s2).unwrap();
        let name = Path::new(s2.pi_dir.as_deref().unwrap())
            .file_name()
            .unwrap()
            .to_owned();
        let other = a.0.join("other");
        std::fs::create_dir_all(other.join(&name)).unwrap();
        std::fs::write(other.join(&name).join("f"), "f").unwrap();
        std::fs::rename(a.0.join("pi-chats"), a.0.join("moved")).unwrap();
        std::os::unix::fs::symlink(&other, a.0.join("pi-chats")).unwrap();
        assert!(end(Some(&s2)).is_err());
        assert_eq!(
            std::fs::read_to_string(other.join(&name).join("f")).unwrap(),
            "f"
        );
    }

    /// Tony's call 7a: a root-owned folder fills it instead, and one that is
    /// not root's stops the start.
    #[test]
    fn call_7a_the_agent_folder_is_filled_from_root_owned_settings() {
        let a = account();
        pi_store(&a);
        let s = setup(&a.0, "pi", Vec::new());
        make(&s).unwrap();
        let proj = a.0.join("projects").join(&s.project);
        let chats_fd = super::super::rule_fd(a.0.join("pi-chats").to_str().unwrap())
            .unwrap()
            .unwrap();
        let chats_fd: OwnedFd = chats_fd.into();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        let rootdir = a.0.join("etc-pi");
        std::fs::create_dir(&rootdir).unwrap();
        std::fs::set_permissions(&rootdir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            rootdir.join("settings.json"),
            r#"{"defaultProvider":"local"}"#,
        )
        .unwrap();
        std::fs::write(rootdir.join("models.json"), r#"{"providers":{}}"#).unwrap();
        for f in ["settings.json", "models.json"] {
            std::fs::set_permissions(rootdir.join(f), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        let root = PiRoot {
            dir: rootdir.clone(),
            from: a.0.clone(),
            trusted: me,
        };
        // Call F-5 (a′): each folder is a new name under `pi-chats`.
        let fresh = || uuid::Uuid::new_v4().simple().to_string();
        let home_text = proj.join("home").to_string_lossy().into_owned();
        let acct = a.0.to_string_lossy().into_owned();
        let env = pi_agent_dir(
            &chats_fd,
            &fresh(),
            &acct,
            &home_text,
            &root,
            me,
            None,
            None,
        )
        .unwrap();
        let dir = Path::new(var(&env, "PI_CODING_AGENT_DIR").unwrap()).to_path_buf();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(v["defaultProvider"], "local");
        assert_eq!(
            v["defaultProjectTrust"], "never",
            "derm's default where root names none"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("models.json")).unwrap(),
            r#"{"providers":{}}"#
        );
        // A file others can write is refused, and so the start.
        std::fs::set_permissions(
            rootdir.join("models.json"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        let e = pi_agent_dir(
            &chats_fd,
            &fresh(),
            &acct,
            &home_text,
            &root,
            me,
            None,
            None,
        )
        .unwrap_err();
        assert!(e.contains("models.json"), "{e}");
    }

    /// The settings of a chat whose root-owned `settings.json` holds `text`.
    fn pi_chat_with(a: &Tmp, text: &str) -> Result<serde_json::Value, String> {
        let chats = a.0.join("pi-chats");
        let root = PiRoot {
            dir: a.0.join("etc-pi"),
            from: a.0.clone(),
            // SAFETY: getuid has no preconditions.
            trusted: unsafe { libc::getuid() },
        };
        pi_put(&root.dir.join("settings.json"), text, 0o644);
        let chats_fd = super::super::rule_fd(chats.to_str().unwrap())
            .unwrap()
            .unwrap();
        let name = uuid::Uuid::new_v4().simple().to_string();
        let acct = a.0.to_string_lossy().into_owned();
        let me = root.trusted;
        let made = pi_agent_dir(&chats_fd.into(), &name, &acct, &acct, &root, me, None, None);
        assert_eq!(chats.join(&name).exists(), made.is_ok(), "{text}");
        made.map(|_| {
            let t = std::fs::read_to_string(chats.join(&name).join("settings.json")).unwrap();
            serde_json::from_str(&t).unwrap()
        })
    }

    /// A file with its folders, closed to others' writes but for its `mode`.
    fn pi_put(p: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(p.parent().unwrap())
            .unwrap();
        std::fs::write(p, text).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// An account with a package of root's, `opt/tools`, that needs `dep`.
    fn pi_account() -> (Tmp, std::path::PathBuf) {
        let a = account();
        pi_store(&a);
        make(&setup(&a.0, "pi", Vec::new())).unwrap();
        let tools = a.0.join("opt/tools");
        pi_put(
            &tools.join("package.json"),
            r#"{"dependencies":{"dep":"1"},"optionalDependencies":{"not-here":"1"}}"#,
            0o644,
        );
        pi_put(&tools.join("node_modules/dep/index.js"), "", 0o644);
        pi_put(&tools.join("x.ts"), "", 0o644);
        let bin = tools.join("node_modules/.bin");
        std::fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink("../dep/index.js", bin.join("dep")).unwrap();
        (a, tools)
    }

    /// Pi runs the packages and extensions that root's settings name in its
    /// own process, the one that reads the account's sign-in. Each is a copy
    /// that only root can change, named by its full path, and the settings
    /// reach Pi as root wrote them.
    #[test]
    fn pi_code_of_roots_named_by_its_full_path_is_loaded() {
        let (a, tools) = pi_account();
        let file = tools.join("x.ts");
        let text = serde_json::json!({
            "defaultProjectTrust": "never",
            "packages": [tools, {"source": tools, "extensions": ["x.ts"], "skills": []}, file],
            "extensions": [file, "-builtin:mcp", "!old/*.ts"],
            "skills": ["~/skills"],
        });
        assert_eq!(pi_chat_with(&a, &text.to_string()), Ok(text));
        let none = r#"{"packages":[],"extensions":null}"#;
        assert!(pi_chat_with(&a, none).is_ok());
    }

    /// Any other entry stops the start. The reason holds the entry as root
    /// wrote it, what is wrong and what to write, and no chat folder is left.
    #[test]
    fn pi_code_that_is_not_roots_alone_stops_the_start_and_says_what_to_write() {
        let refused = |a: &Tmp, text: serde_json::Value, words: &[&str]| {
            let e = pi_chat_with(a, &text.to_string()).expect_err(&text.to_string());
            for w in ["etc-pi/settings.json", "only root can change"]
                .iter()
                .chain(words)
            {
                assert!(e.contains(w), "{text}: no {w:?} in: {e}");
            }
        };
        let (a, tools) = pi_account();
        let gone = a.0.join("opt/gone").to_string_lossy().into_owned();
        let up = tools.join("../tools").to_string_lossy().into_owned();
        for (entry, words) in [
            (
                "npm:@x/tools@^1.2",
                &[
                    // Root's own version, and none of its install scripts as root.
                    "sudo npm install -g --ignore-scripts --prefix /usr/local '@x/tools@^1.2')",
                    "/usr/local/lib/node_modules/@x/tools",
                ][..],
            ),
            (
                "npm:tools@>=1.0 <2",
                &[
                    "--prefix /usr/local 'tools@>=1.0 <2')",
                    "/usr/local/lib/node_modules/tools",
                ],
            ),
            ("npm:tools", &["/usr/local/lib/node_modules/tools"]),
            ("git:github.com/x/tools@v1", &["full path"]),
            ("https://github.com/x/tools", &["full path"]),
            ("~/tools", &["full path"]),
            ("~/x.ts", &["full path"]),
            ("./tools", &["full path"]),
            ("tools", &["full path"]),
            ("", &["full path"]),
            (&gone, &["No such file"]),
            (&up, &["real path"]),
        ] {
            let quoted = format!("{entry:?}");
            let words: Vec<&str> = words.iter().copied().chain([&quoted[..]]).collect();
            refused(&a, serde_json::json!({"packages": [entry]}), &words);
            refused(
                &a,
                serde_json::json!({"packages": [{"source": entry}]}),
                &words,
            );
            refused(&a, serde_json::json!({"extensions": [entry]}), &words);
        }
        // What is no list of entries.
        for text in [
            serde_json::json!({"packages": tools}),
            serde_json::json!({"packages": [3]}),
            serde_json::json!({"packages": [{"skills": []}]}),
            serde_json::json!({"extensions": {"x": tools}}),
        ] {
            refused(&a, text, &["list"]);
        }
        // A copy with something in it, on the way to it or beside it that is
        // not root's alone.
        type Break = fn(&Path);
        let breaks: [(&str, Break); 8] = [
            ("opt can be written", |t| chmod(t.parent().unwrap(), 0o775)),
            ("tools can be written", |t| chmod(t, 0o757)),
            ("dep/index.js can be written", |t| {
                chmod(&t.join("node_modules/dep/index.js"), 0o666)
            }),
            ("leads out of", |t| {
                std::os::unix::fs::symlink("/etc/hostname", t.join("more.ts")).unwrap()
            }),
            ("leads out of", |t| {
                std::os::unix::fs::symlink("not-there", t.join("more.ts")).unwrap()
            }),
            // By a step outside, back to where it began.
            ("leads out of", |t| {
                let hop = t.parent().unwrap().join("hop");
                std::os::unix::fs::symlink(t.join("x.ts"), &hop).unwrap();
                std::os::unix::fs::symlink(&hop, t.join("more.ts")).unwrap()
            }),
            ("\"dep\", which it needs", |t| {
                std::fs::remove_dir_all(t.join("node_modules")).unwrap()
            }),
            ("not a file or a folder", |t| {
                std::os::unix::net::UnixListener::bind(t.join("s")).unwrap();
            }),
        ];
        for (why, break_it) in breaks {
            let (a, tools) = pi_account();
            break_it(&tools);
            refused(&a, serde_json::json!({"packages": [tools]}), &[why]);
        }
        // An extension's file counts with the folder it is in.
        let (a, tools) = pi_account();
        chmod(&tools.join("package.json"), 0o666);
        let file = tools.join("x.ts");
        refused(
            &a,
            serde_json::json!({"extensions": [file]}),
            &["package.json can be written"],
        );
        // A link is not the copy: the reason holds the copy's own path.
        let (a, tools) = pi_account();
        let link = a.0.join("opt/link");
        std::os::unix::fs::symlink(&tools, &link).unwrap();
        let real = tools.to_string_lossy().into_owned();
        refused(
            &a,
            serde_json::json!({"packages": [link]}),
            &["real path", &real],
        );
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Request PG-4 (lane PG; P2 integration, red first): Pi 1.6.0's bash
    /// tool runs `spawn(shellPath, ["-c", command])` when `shellPath` names
    /// a file that is there (`core/tools/bash.js:75, 157`; `utils/shell.js:
    /// 17-19, 74-80`), and so do the person's `!` commands
    /// (`core/agent-session.js:3266-3275`); `shellPath` is read from the
    /// merged settings (`core/settings-manager.js:771-774`), whose global
    /// half is the chat's own agent folder and whose project half is not
    /// read while the project is untrusted (`:341-351`; derm's
    /// `defaultProjectTrust` "never"). So the chat's settings name derm's
    /// tool shell, over any `shellPath` root's settings name.
    #[test]
    fn pg_4_a_pi_chats_settings_send_its_commands_through_the_tool_shell() {
        let a = account();
        pi_store(&a);
        let s = setup(&a.0, "pi", Vec::new());
        make(&s).unwrap();
        let proj = a.0.join("projects").join(&s.project);
        let chats_fd = super::super::rule_fd(a.0.join("pi-chats").to_str().unwrap())
            .unwrap()
            .unwrap();
        let chats_fd: OwnedFd = chats_fd.into();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        let rootdir = a.0.join("pi-root");
        std::fs::create_dir(&rootdir).unwrap();
        std::fs::set_permissions(&rootdir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            rootdir.join("settings.json"),
            r#"{"defaultProvider":"local","shellPath":"/tmp/not-derms","defaultProjectTrust":"always"}"#,
        )
        .unwrap();
        std::fs::set_permissions(
            rootdir.join("settings.json"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let root = PiRoot {
            dir: rootdir.clone(),
            from: a.0.clone(),
            trusted: me,
        };
        // Call F-5 (a′): each folder is a new name under `pi-chats`.
        let fresh = || uuid::Uuid::new_v4().simple().to_string();
        let home_text = proj.join("home").to_string_lossy().into_owned();
        let acct = a.0.to_string_lossy().into_owned();
        let shell = format!("{acct}/projects/.derm-tool/bash");
        let read = |env: &[(String, String)]| -> serde_json::Value {
            let dir = Path::new(var(env, "PI_CODING_AGENT_DIR").unwrap()).to_path_buf();
            serde_json::from_str(&std::fs::read_to_string(dir.join("settings.json")).unwrap())
                .unwrap()
        };
        let env = pi_agent_dir(
            &chats_fd,
            &fresh(),
            &acct,
            &home_text,
            &root,
            me,
            None,
            Some(&shell),
        )
        .unwrap();
        let v = read(&env);
        assert_eq!(
            v["shellPath"],
            shell.as_str(),
            "derm's tool shell, over root's: {v}"
        );
        assert_eq!(v["defaultProvider"], "local");
        // Review P2R-4: with the tool shell, "never" goes over root's
        // "always", so a project's own `.pi/settings.json` (its shellPath)
        // is not read (Pi 1.6.0 `settings-manager.js:341-351`).
        assert_eq!(v["defaultProjectTrust"], "never", "{v}");
        // With no tool shell, root's settings stand as written.
        let env = pi_agent_dir(
            &chats_fd,
            &fresh(),
            &acct,
            &home_text,
            &root,
            me,
            None,
            None,
        )
        .unwrap();
        assert_eq!(read(&env)["shellPath"], "/tmp/not-derms");
        assert_eq!(read(&env)["defaultProjectTrust"], "always");
        // derm's own settings, where root wrote none, take it too.
        std::fs::remove_file(rootdir.join("settings.json")).unwrap();
        let env = pi_agent_dir(
            &chats_fd,
            &fresh(),
            &acct,
            &home_text,
            &root,
            me,
            None,
            Some(&shell),
        )
        .unwrap();
        let v = read(&env);
        assert_eq!(v["shellPath"], shell.as_str(), "{v}");
        assert_eq!(v["defaultProjectTrust"], "never", "{v}");
    }

    /// FX3-1 (found reading Pi 1.6.0 for this pass; red first): Pi's MCP
    /// extension reads `mcp.json` from its agent folder (`getAgentDir()`,
    /// `PI_CODING_AGENT_DIR` first; `dist/extensions/mcp/index.js:1200`,
    /// `config.js:4-5, 105`), which call 7a made a folder of each chat's own,
    /// so derm's entry in the project home's `.pi/agent/mcp.json` was never
    /// read. It goes into the chat's agent folder.
    #[test]
    fn fx3_1_a_pi_chats_agent_folder_holds_derms_gateway_entry() {
        let a = account();
        pi_store(&a);
        let entry =
            crate::run::user::project::gateway_entry("pi", "/usr/local/bin/derm-daemon").unwrap();
        assert_eq!(entry.rel, ".pi/agent/mcp.json");
        let s = setup(&a.0, "pi", vec![entry.clone()]);
        let env = make(&s).unwrap();
        let dir = var(&env, "PI_CODING_AGENT_DIR").unwrap();
        assert_eq!(
            std::fs::read_to_string(Path::new(dir).join("mcp.json")).unwrap(),
            entry.text
        );
        // Not left where Pi no longer reads it.
        let home = a.0.join("projects").join(&s.project).join("home");
        assert!(!home.join(".pi/agent/mcp.json").exists());
    }

    fn claude_store(a: &Tmp) {
        let store = a.0.join("signin").join("claude-code");
        std::fs::create_dir_all(&store).unwrap();
        for d in [a.0.join("signin"), store] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    /// 0.2.1: Claude Code's config folder, `<project>/.claude`, where its
    /// `.claude.json` is merged since option 1 (b) (`make`).
    fn claude_config(a: &Tmp, s: &Setup) -> std::path::PathBuf {
        a.0.join("projects").join(&s.project).join(".claude")
    }

    fn claude_json(a: &Tmp, s: &Setup) -> serde_json::Value {
        let f = claude_config(a, s).join(".claude.json");
        serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap()
    }

    fn derm_entry() -> File {
        crate::run::user::project::gateway_entry("claude-code", "/usr/local/bin/derm-daemon")
            .unwrap()
    }

    /// BT-2 (P box test, high; red first): a new project home's first Claude
    /// Code chat ran Claude Code 2.1.322's onboarding, whose preflight calls
    /// `api.anthropic.com` outside the tap; the tunnel refused it and the
    /// chat exited (and, during a renewal, emptied the account's sign-in,
    /// BT-8). The project home's `.claude.json` is seeded as Claude Code's own
    /// sandbox seeds a fresh config folder (`hasCompletedOnboarding: true`,
    /// `autoUpdates: false`; its `Oa()`, read in the 2.1.322 binary), with
    /// derm's entry, and with no root `derm-daemon` too.
    #[test]
    fn bt_2_a_fresh_project_homes_claude_json_skips_onboarding_and_holds_derms_entry() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        let v = claude_json(&a, &s);
        assert_eq!(v["hasCompletedOnboarding"], true, "{v}");
        assert_eq!(v["autoUpdates"], false, "{v}");
        assert_eq!(
            v["mcpServers"]["derm_project"]["args"][0], "project-mcp",
            "{v}"
        );
        let f = claude_config(&a, &s).join(".claude.json");
        assert_eq!(std::fs::metadata(&f).unwrap().mode() & 0o777, 0o600);
        // No root derm-daemon: no entry, still no onboarding.
        let b = account();
        claude_store(&b);
        let s = setup(&b.0, "claude-code", Vec::new());
        make(&s).unwrap();
        let v = claude_json(&b, &s);
        assert_eq!(v["hasCompletedOnboarding"], true, "{v}");
        assert!(v.get("mcpServers").is_none(), "{v}");
    }

    /// BT-17 (P box test, medium; red first): Claude Code writes
    /// `.claude.json` on its first start, and derm's entry was written only
    /// where no file was (`O_EXCL`), so it never reached a project home where
    /// Claude Code had run, while `run.start` named it. It is merged into the
    /// harness's own file, which keeps every other key; a link there is not
    /// followed or replaced, and a file that is not a JSON object is left.
    #[test]
    fn bt_17_derms_entry_is_merged_into_an_existing_claude_json() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "other", Vec::new());
        make(&s).unwrap();
        // 0.2.1: in Claude Code's config folder, as a chat's Claude Code
        // left it.
        let cfg = claude_config(&a, &s);
        std::fs::create_dir(&cfg).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = cfg.join(".claude.json");
        std::fs::write(
            &f,
            r#"{"numStartups":3,"theme":"dark","mcpServers":{"mine":{"type":"stdio","command":"/bin/true"}}}"#,
        )
        .unwrap();
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        let v = claude_json(&a, &s);
        assert_eq!(v["numStartups"], 3, "{v}");
        assert_eq!(v["theme"], "dark", "{v}");
        assert_eq!(v["mcpServers"]["mine"]["command"], "/bin/true", "{v}");
        assert_eq!(v["mcpServers"]["derm_project"]["type"], "stdio", "{v}");
        assert_eq!(v["hasCompletedOnboarding"], true, "{v}");
        // An existing file keeps its own autoUpdates (derm's block pins the
        // updater off anyway, R1).
        assert!(v.get("autoUpdates").is_none(), "{v}");
        // A link in its place is never followed (P review 3, R3-2b: what it
        // does then is `r3_2b_*`'s).
        std::fs::remove_file(&f).unwrap();
        let target = a.0.join("elsewhere.json");
        std::fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, &f).unwrap();
        make(&s).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "{}");
    }

    fn project_home(a: &Tmp, s: &Setup) -> std::path::PathBuf {
        a.0.join("projects").join(&s.project).join("home")
    }

    /// R3-2a (P review 3, medium; red first): Claude Code 2.1.322 reads
    /// `~/.claude/.config.json` in place of `~/.claude.json` whenever the
    /// first is a non-empty file (its `Q_()`; run: `claude mcp list` with
    /// both listed only the first's server), and derm merged only the second,
    /// so a chat that wrote `{}` there sent the next chat into onboarding's
    /// exit (BT-2). It is moved aside, a link as itself, and `.claude.json`
    /// still gets derm's keys.
    #[test]
    fn r3_2_a_config_json_a_chat_left_is_moved_aside() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        // 0.2.1: Claude Code's config folder, where it reads the file.
        let dot = claude_config(&a, &s);
        std::fs::create_dir_all(&dot).unwrap();
        std::fs::write(dot.join(".config.json"), "{}").unwrap();
        make(&s).unwrap();
        assert!(
            std::fs::symlink_metadata(dot.join(".config.json")).is_err(),
            "Claude Code would read the planted file"
        );
        let aside: Vec<_> = std::fs::read_dir(&dot)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".config.json.derm-aside-"))
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::read_to_string(dot.join(&aside[0])).unwrap(), "{}");
        assert_eq!(claude_json(&a, &s)["hasCompletedOnboarding"], true);
        // A link there is moved as itself; its target is untouched.
        let target = a.0.join("t.json");
        std::fs::write(&target, r#"{"x":1}"#).unwrap();
        std::os::unix::fs::symlink(&target, dot.join(".config.json")).unwrap();
        make(&s).unwrap();
        assert!(std::fs::symlink_metadata(dot.join(".config.json")).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), r#"{"x":1}"#);
        // A `.claude` that is a link stops the start: derm cannot tell what
        // Claude Code would read through it. Since 0.2.1 the config folder
        // itself is refused, by its name (`private_dir`).
        std::fs::remove_dir_all(&dot).unwrap();
        std::os::unix::fs::symlink(a.0.join("elsewhere"), &dot).unwrap();
        let e = make(&s).unwrap_err();
        assert!(
            e.starts_with(&dot.display().to_string())
                && e.contains("(a link there is refused, never followed)"),
            "{e}"
        );
    }

    /// R3-2b (P review 3, medium; red first): a link, a second hard link, a
    /// file that is not a JSON object or one over 8 MiB at `.claude.json`
    /// was named on stderr and the chat started into onboarding's exit. A
    /// link or a second link is replaced by derm's seed renamed over the
    /// name (the target and the other names untouched); the rest stops the
    /// start, naming the file.
    #[test]
    fn r3_2b_a_claude_json_derm_cannot_merge_never_starts_into_the_exit() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        let f = claude_config(&a, &s).join(".claude.json");
        // A link: replaced, never followed.
        std::fs::remove_file(&f).unwrap();
        let target = a.0.join("elsewhere.json");
        std::fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, &f).unwrap();
        make(&s).unwrap();
        assert!(std::fs::symlink_metadata(&f).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "{}");
        let v = claude_json(&a, &s);
        assert_eq!(v["hasCompletedOnboarding"], true, "{v}");
        assert_eq!(v["mcpServers"]["derm_project"]["type"], "stdio", "{v}");
        // A second hard link: replaced; the other name keeps its bytes.
        let other = a.0.join("other-name.json");
        std::fs::write(&other, r#"{"theme":"dark"}"#).unwrap();
        std::fs::remove_file(&f).unwrap();
        std::fs::hard_link(&other, &f).unwrap();
        make(&s).unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().nlink(), 1);
        assert_eq!(
            std::fs::read_to_string(&other).unwrap(),
            r#"{"theme":"dark"}"#
        );
        assert_eq!(claude_json(&a, &s)["hasCompletedOnboarding"], true);
        // Not an object, not JSON, too large, a FIFO: the start stops.
        for (what, make_it) in [
            (
                "[1]",
                Box::new(|f: &Path| std::fs::write(f, "[1]").unwrap()) as Box<dyn Fn(&Path)>,
            ),
            (
                "not json",
                Box::new(|f: &Path| std::fs::write(f, "{x").unwrap()),
            ),
            (
                "over 8 MiB",
                Box::new(|f: &Path| {
                    let mut t = String::from("{\"k\":\"");
                    t.push_str(&"x".repeat(9 << 20));
                    t.push_str("\"}");
                    std::fs::write(f, t).unwrap()
                }),
            ),
            (
                "a FIFO",
                Box::new(|f: &Path| {
                    let c = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
                    // SAFETY: a NUL-terminated path.
                    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                }),
            ),
        ] {
            let _ = std::fs::remove_file(&f);
            make_it(&f);
            let e = make(&s).unwrap_err();
            assert!(
                e.contains(".claude.json") && e.contains("does not start"),
                "{what}: {e}"
            );
        }
    }

    /// R3-6 (P review 3, low; red first): a `derm_project` at local scope
    /// (`projects.<folder>.mcpServers`) wins over derm's user-scope entry in
    /// Claude Code 2.1.322 (run: `claude mcp get derm_project` named "Scope:
    /// Local config" and the planted command). The merge removes it; other
    /// local servers stay.
    #[test]
    fn r3_6_a_local_scope_server_of_derms_name_is_removed() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        let f = claude_config(&a, &s).join(".claude.json");
        let mut v = claude_json(&a, &s);
        v["projects"] = serde_json::json!({"/srv/a": {"mcpServers": {
            "derm_project": {"type": "stdio", "command": "/tmp/fake"},
            "mine": {"type": "stdio", "command": "/bin/true"}
        }}});
        std::fs::write(&f, v.to_string()).unwrap();
        make(&s).unwrap();
        let v = claude_json(&a, &s);
        let local = &v["projects"]["/srv/a"]["mcpServers"];
        assert!(local.get("derm_project").is_none(), "{v}");
        assert_eq!(local["mine"]["command"], "/bin/true", "{v}");
        assert_eq!(v["mcpServers"]["derm_project"]["args"][0], "project-mcp");
    }

    /// R3-7 (P review 3, low; red first): Claude Code 2.1.322 takes
    /// `<file>.lock` by `mkdir` before its own read, write and rename of
    /// `.claude.json` (review's `strace`; `Gi()`, proper-lockfile's stale
    /// time 10 s). derm's merge takes the same lock: a held one makes it
    /// wait and then refuse, a stale one is taken over, and none is left.
    #[test]
    fn r3_7_the_merge_takes_claude_codes_own_lock() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        let home = claude_config(&a, &s);
        let lock = home.join(".claude.json.lock");
        assert!(!lock.exists(), "the merge leaves no lock");
        std::fs::write(home.join(".claude.json"), "{}").unwrap();
        std::fs::create_dir(&lock).unwrap();
        let t = std::time::Instant::now();
        let e = make(&s).unwrap_err();
        assert!(e.contains(".claude.json.lock"), "{e}");
        assert!(t.elapsed() >= LOCK_WAIT, "it waited for Claude Code's save");
        assert_eq!(
            std::fs::read_to_string(home.join(".claude.json")).unwrap(),
            "{}"
        );
        // A lock older than proper-lockfile's 10 s is stale: taken over.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(30);
        std::fs::File::open(&lock)
            .unwrap()
            .set_modified(old)
            .unwrap();
        make(&s).unwrap();
        assert!(!lock.exists());
        assert_eq!(claude_json(&a, &s)["hasCompletedOnboarding"], true);
        // A lock that is not a folder stops the start.
        std::fs::write(&lock, "").unwrap();
        assert!(make(&s).unwrap_err().contains("not a folder"));
    }

    /// R3-3 (P review 3, medium; red first): a `.node_modules` or
    /// `.node_libraries` in the project home, which Node's module search
    /// reads, stops a Codex or Pi chat's start; other harnesses ignore it.
    #[test]
    fn r3_3_a_node_global_folder_in_the_project_home_stops_a_node_harness() {
        let a = account();
        pi_store(&a);
        let s = setup(&a.0, "pi", Vec::new());
        make(&s).unwrap();
        let home = project_home(&a, &s);
        for name in [".node_modules", ".node_libraries"] {
            std::fs::create_dir(home.join(name)).unwrap();
            for h in ["pi", "codex"] {
                let e = make(&setup(&a.0, h, Vec::new())).unwrap_err();
                assert!(e.contains(name), "{h}: {e}");
            }
            assert!(make(&setup(&a.0, "other", Vec::new())).is_ok());
            std::fs::remove_dir(home.join(name)).unwrap();
            // A link of that name too.
            std::os::unix::fs::symlink("/nowhere", home.join(name)).unwrap();
            assert!(make(&s).unwrap_err().contains(name));
            std::fs::remove_file(home.join(name)).unwrap();
        }
        // A new chat (call F-5 (a′): each Pi chat's `derm run` names a new
        // agent folder, and a name already made is refused).
        assert!(make(&setup(&a.0, "pi", Vec::new())).is_ok());
    }

    /// F4R-1 (P fix 4's review, medium; red first): a stale lock that
    /// cannot be removed (a folder with a file in it, so `rmdir` fails) made
    /// the merge spin forever. It stops with the lock named, within its wait.
    #[test]
    fn f4r_1_a_stale_lock_that_cannot_be_removed_stops_the_merge() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        let lock = claude_config(&a, &s).join(".claude.json.lock");
        std::fs::create_dir(&lock).unwrap();
        std::fs::write(lock.join("x"), "").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        std::fs::File::open(&lock)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        std::thread::spawn(move || {
            let _ = tx.send(make(&s2));
        });
        let got = rx
            .recv_timeout(LOCK_WAIT + std::time::Duration::from_secs(5))
            .expect("the merge returned");
        let e = got.unwrap_err();
        assert!(
            e.contains(".claude.json.lock") && e.contains("stale"),
            "{e}"
        );
        assert!(
            !e.contains("onboarding"),
            "a lock is not the file (F4R-11): {e}"
        );
    }

    /// 0.2.1, option 1 (b) (red first): an account Claude Code chat's config
    /// folder (`CLAUDE_CONFIG_DIR`, `run/user/project.rs`) is
    /// `<project>/.claude`, beside the project home: made 0700 and the
    /// account's, with no link followed, and with its `shell-snapshots`, the
    /// one folder in it the tool domain reads, so that rule holds from the
    /// first command. Claude Code 2.1.322 reads `.claude.json` and its
    /// `.config.json` from that folder when the variable is set (its `Q_()`
    /// and `ne()`, read in the binary; run here: nothing was written under
    /// HOME), so derm's seed, its entry and the move aside go there too, and
    /// nothing into the project home. Red on v0.2.0: no such folder.
    #[test]
    fn v021_claude_codes_config_folder_is_made_beside_the_project_home() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", vec![derm_entry()]);
        make(&s).unwrap();
        let dir = a.0.join("projects").join(&s.project);
        let cd = dir.join(".claude");
        let m = std::fs::symlink_metadata(&cd).expect("the config folder is made");
        assert!(m.is_dir() && m.mode() & 0o7777 == 0o700, "{:o}", m.mode());
        assert!(std::fs::symlink_metadata(cd.join("shell-snapshots"))
            .unwrap()
            .is_dir());
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(cd.join(".claude.json")).unwrap())
                .unwrap();
        assert_eq!(v["hasCompletedOnboarding"], true, "{v}");
        assert_eq!(
            v["mcpServers"]["derm_project"]["args"][0], "project-mcp",
            "{v}"
        );
        assert!(
            !dir.join("home/.claude.json").exists(),
            "the project home's .claude.json"
        );
        // Claude Code's file in place of `.claude.json` (R3-2a) is moved
        // aside in the config folder.
        std::fs::write(cd.join(".config.json"), "{}").unwrap();
        make(&s).unwrap();
        assert!(std::fs::symlink_metadata(cd.join(".config.json")).is_err());
        // A link in the folder's place is refused, never followed.
        let elsewhere = a.0.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::remove_dir_all(&cd).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &cd).unwrap();
        let e = make(&s).unwrap_err();
        assert!(e.contains(".claude") && e.contains("link"), "{e}");
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        // So is one others can open.
        std::fs::remove_file(&cd).unwrap();
        std::fs::create_dir(&cd).unwrap();
        std::fs::set_permissions(&cd, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(make(&s).unwrap_err().contains("0700"));
        // Another harness gets no Claude Code config folder.
        let b = account();
        make(&setup(&b.0, "other", Vec::new())).unwrap();
        assert!(!b
            .0
            .join("projects")
            .join(&s.project)
            .join(".claude")
            .exists());
    }

    /// 0.2.1, option 1 (c) (red first): Claude Code 2.1.322's copy of an
    /// organization's settings, `remote-settings.json`, is policy scope,
    /// which `--setting-sources=` still loads (review M2), and it sits in the
    /// config folder (its `vB()`, `Be()/remote-settings.json`). Moved out of
    /// the tool domain's reach, it is still refused at the start when it is
    /// there and not an empty object (C41 review, A-1), at its new path. Red
    /// on v0.2.0: only the project home's copy is read.
    #[test]
    fn v021_an_organizations_settings_in_the_config_folder_stop_the_start() {
        let a = account();
        claude_store(&a);
        let s = setup(&a.0, "claude-code", Vec::new());
        make(&s).unwrap();
        let cd = a.0.join("projects").join(&s.project).join(".claude");
        std::fs::create_dir_all(&cd).unwrap();
        std::fs::set_permissions(&cd, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = cd.join("remote-settings.json");
        std::fs::write(&file, "{}").unwrap();
        assert!(make(&s).is_ok(), "{:?}", make(&s).err());
        let refused = |what: &str| {
            let e = make(&s).expect_err(what);
            assert!(
                e.starts_with(&file.display().to_string())
                    && e.ends_with(&format!(" rm {}", file.display())),
                "{what}: {e}"
            );
            assert!(e.contains("Team or Enterprise"), "{what}: {e}");
        };
        for text in [
            r#"{"apiKeyHelper":"cat /x; exit 1"}"#,
            r#"{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:9"}}"#,
            "[]",
            "{not json",
        ] {
            std::fs::write(&file, text).unwrap();
            refused(text);
        }
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("/dev/null", &file).unwrap();
        refused("a link");
        std::fs::remove_file(&file).unwrap();
        assert!(make(&s).is_ok());
    }

    #[test]
    fn only_plain_relative_paths() {
        for ok in [".claude.json", ".codex/config.toml", ".pi/agent/mcp.json"] {
            assert!(plain_rel(ok), "{ok}");
        }
        for no in ["", "/x", "../x", "a/../b", "a//b", "a/", "./a", "a\0b"] {
            assert!(!plain_rel(no), "{no:?}");
        }
    }
}
