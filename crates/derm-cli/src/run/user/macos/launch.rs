//! The launch line and the chat's environment (contract C5; call B-C4),
//! and how the plan's values reach the root helper (lane B1's open design,
//! settled here, part 2). The doc of each step is on its public wrapper in
//! `super` ([`super::launch_argv`], [`super::chat_env`]).
//!
//! **The plan's values reach the helper by a file named by path** (I,
//! design; fail safe). Not on argv: every chat of the account reads argv (B0
//! step 6). Not in sudo's environment: the rule has no `SETENV`, and sudo
//! 1.9.17p2 refuses `--preserve-env` outside `env_keep` (contract C5). Not
//! by an inherited descriptor: sudo closes every descriptor from 3 up before
//! it runs the command (`closefrom` defaults to `STDERR_FILENO + 1`,
//! `plugins/sudoers/defaults.c:549`, `def_data.in:190-192`; passed to the
//! front end as `closefrom=`, `src/sudo.c:724-730`, applied by
//! `closefrom_except`, `src/exec.c:66-81`; V by read at tag `v1.9.17p2`),
//! and stdin is the chat's terminal. So `derm run` writes the plan's values
//! to a 0600 file of the person's (its state folder) and names it with
//! `--plan <path>` ([`super::launch_argv_with_plan`]); a path is not a
//! secret. The helper, as root, opens it without following a link, and
//! takes it only when [`plan_file_verdict`] passes: a regular 0600 file,
//! at most [`PLAN_MAX`] bytes, owned by **the person as the kernel names
//! them** (the caller's uid the helper reads from the kernel, never from
//! an argument or the environment it ignores; on macOS the audit session's
//! user, `getaudit_addr`'s `ai_auid`, read before `SessionCreate`: I, M1
//! step to confirm), never root's and never the account's. So the person
//! cannot make root read another user's file into a chat (a confused
//! deputy), and a chat (the account) cannot plant one. [`decode_plan`]
//! reads it; [`super::chat_env`] keeps only B-C4's 60 names.

use std::fmt::Write as _;

/// The root-owned folders on a chat's `PATH` (contract C6).
pub(crate) const CHAT_PATH: &str = "/usr/local/lib/derm/bin:/usr/bin:/bin:/usr/sbin:/sbin";
pub(crate) const SHELL: &str = "/bin/zsh";
/// G2b PA-4 (design section 3.1; Look out for 2): the chat's `ZDOTDIR`, a
/// folder of root's, 0755, that `install.sh` makes and the last undo
/// removes with `/usr/local/lib/derm`. Since G2b decision 43 it holds one
/// file, root's `.zprofile` (0644), which sets `PATH` to [`CHAT_PATH`]
/// after `/etc/zprofile`'s `path_helper` in every login zsh (design 2.4). zsh 5.9 reads `$ZDOTDIR/.zshenv`
/// (else `$HOME/.zshenv`) for every shell, `-c` included, and `.zprofile`,
/// `.zshrc` and `.zlogin` there for login and interactive ones (zsh
/// manual, Startup/Shutdown Files; PR-2 on CI's Apple zsh, run
/// 49186745282). Codex runs its hooks through zsh on a macOS account
/// (PR-12), and the chat's `HOME` is the project home, which the chat
/// writes. If the folder is missing (an older install), zsh finds no file
/// there either. A constant: the plan cannot set it (`PLAN_NAMES`).
pub(crate) const ZDOTDIR: &str = "/usr/local/lib/derm/zdotdir";
const LANG: &str = "en_US.UTF-8";
const TERM: &str = "xterm-256color";
/// The chat token's file in the chat's own folder (B-C4 (ii)).
pub(super) const TOKEN_FILE: &str = "token";
/// Claude Code's `otelHeadersHelper` script in the chat's own folder
/// (contract C5), written by the helper as the account; `derm run` names it
/// in the export's `--settings`.
pub(crate) const OTEL_HELPER_FILE: &str = "otel-headers.sh";
/// The largest plan file the helper reads.
pub(super) const PLAN_MAX: u64 = 64 * 1024;

/// The names `derm run`'s plan may hand the chat (Revise 4's table less
/// the constants, which the helper sets and which win).
const PLAN_NAMES: [&str; 28] = [
    "DERM_DAEMON_SOCKET",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "NODE_USE_ENV_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "CODEX_CA_CERTIFICATE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "ANTHROPIC_BASE_URL",
    "DERM_TAP_ROUTE",
    "DERM_HARNESS",
    "DERM_BOUNDARY",
    "DERM_FULL_ACCESS",
    "DERM_ASKS",
    "DERM_OTLP_ENDPOINT",
    "CLAUDE_CODE_ENABLE_TELEMETRY",
    "OTEL_LOGS_EXPORTER",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_LOGS_EXPORT_INTERVAL",
    "OTEL_LOG_TOOL_DETAILS",
    "OTEL_LOG_USER_PROMPTS",
];

/// Names whose presence in the plan refuses the chat (case 286).
pub(super) const REFUSED_NAMES: [&str; 1] = ["CLAUDE_CODE_OAUTH_TOKEN"];

/// G2b decision 40 (b) (design `g2b_settings_port_design.md` 3.2; L-F fix
/// round 3, reviews A F-1 and B M-2): with HOME write-denied, the caches
/// and tool homes a chat's commands write, each a subfolder of its
/// project's cache folder `<home>/projects/<id>/cache` ([`cache_of`]), one
/// per name so no two tools share a folder (`go clean -cache` empties
/// `GOCACHE` whole; `GOMODCACHE` is Go's own default under `GOPATH`, named
/// as design 3.2 asks). `XDG_CONFIG_HOME` is not among them: it stays
/// unset, so every XDG config reader reads the read-only HOME. Constants:
/// the plan cannot set one (`PLAN_NAMES`).
pub(crate) const CACHE_REDIRECTS: [(&str, &str); 12] = [
    ("XDG_CACHE_HOME", "xdg-cache"),
    ("XDG_STATE_HOME", "xdg-state"),
    ("XDG_DATA_HOME", "xdg-data"),
    ("npm_config_cache", "npm"),
    ("PIP_CACHE_DIR", "pip"),
    ("CARGO_HOME", "cargo"),
    ("RUSTUP_HOME", "rustup"),
    ("GOPATH", "go"),
    ("GOCACHE", "go-build"),
    ("GOMODCACHE", "go/pkg/mod"),
    ("GEM_HOME", "gem"),
    ("PYTHONUSERBASE", "python"),
];

/// G2b decision 40 (b) (design 3.2, git): the domain of the account's git
/// address, `<account>@derm.invalid`. `.invalid` is reserved (RFC 2606
/// section 2, RFC 6761 section 6.4), so the address is never a real
/// mailbox.
pub(crate) const GIT_EMAIL_DOMAIN: &str = "derm.invalid";

/// `derm-` and a slug of lower-case letters, digits and `-`.
pub(super) fn account_name_ok(account: &str) -> bool {
    account.strip_prefix("derm-").is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub(super) fn chat_id_ok(chat: &str) -> bool {
    !chat.is_empty()
        && chat.len() <= 128
        && chat
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An absolute path with no `.` or `..` part, no empty part, no NUL and
/// no newline: what the helper checks again by real path.
pub(super) fn plain_abs(p: &str) -> bool {
    p.starts_with('/')
        && p.len() > 1
        && !p.ends_with('/')
        && !p.contains('\0')
        && !p.contains('\n')
        && p[1..]
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

pub(super) fn inside(child: &str, parent: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Contract C10: the store is `<home>/signin/<harness>`, one plain part.
pub(super) fn store_ok(store: &str, home: &str) -> bool {
    plain_abs(store)
        && store
            .strip_prefix(home)
            .and_then(|r| r.strip_prefix("/signin/"))
            .is_some_and(|name| {
                !name.is_empty()
                    && !name.contains('/')
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
}

/// What a chat's Seatbelt profile (contract C7) is built from, besides
/// the checked account, home, chat, chat folder, store and harness: the
/// helper builds the text itself ([`helper_profile`]) and never takes one
/// from its caller (finding F1).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProfileArgs<'a> {
    /// Folders the chat may write besides its own folder (always one):
    /// each inside the account's home, by its real path.
    pub write_roots: &'a [String],
    /// Folders no process of the chat may read (only ever a tightening).
    pub deny_read: &'a [String],
    /// Loopback ports the chat may reach (C7, B-C4 (c)).
    pub ports: &'a [u16],
    /// G2a line 6: the chat's daemon bridge folder, which `derm run` made
    /// for this chat (`run::user::bridge`); the profile admits its socket
    /// alone ([`crate::run::seatbelt::ProfileSpec::bridge`]).
    pub bridge: Option<&'a str>,
}

/// The C6 harness programs a chat or a sign-in may run as the account,
/// each with its sign-in store's harness id (C10) and the program the
/// store gate lets read the store (C7's READER). Never `node`, derm itself
/// or the helper (finding F1; review condition C2).
pub(crate) const HARNESSES: [(&str, &str, &str); 3] = [
    (
        "/usr/local/lib/derm/bin/claude",
        "claude-code",
        "/usr/local/lib/derm/bin/claude",
    ),
    (
        "/usr/local/lib/derm/bin/codex",
        "codex",
        "/usr/local/lib/derm/bin/codex",
    ),
    (
        "/usr/local/lib/derm/bin/pi",
        "pi",
        "/usr/local/lib/derm/bin/node",
    ),
];

/// `harness`'s store id and store reader from [`HARNESSES`], or a refusal.
/// Only the exact path matches: no other program under
/// `/usr/local/lib/derm/` is ever run as the account by the helper.
pub(crate) fn harness_entry(harness: &str) -> Result<(&'static str, &'static str), String> {
    HARNESSES
        .iter()
        .find(|(p, _, _)| *p == harness)
        .map(|(_, id, reader)| (*id, *reader))
        .ok_or_else(|| {
            format!(
                "derm-macos-account: refused: the harness {harness:?} is not one of derm's \
                 harness programs ({})",
                HARNESSES.map(|h| h.0).join(", ")
            )
        })
}

/// At most this many of each repeated profile part.
const MAX_PARTS: usize = 64;

/// The chat's folder and write roots (p3d review 1, R2; review 2,
/// finding 3), shared by the helper's [`helper_profile`] and the person's
/// launch line (re-review N3), so `prepare` refuses before the lock and the
/// plan file: the folder is `<home>/chats/<chat>`, and the write roots are
/// only it, one project's working folder `<home>/projects/<id>/work` (G2b
/// decision 40 (b): the chat's start folder; its `HOME`,
/// `<home>/projects/<id>/home`, is write-denied and never a write root), and
/// beside that working folder its harness's own folder: Codex's home
/// `<id>/codex` (G2b PA-6) or Claude Code's config folder `<id>/.claude`
/// (design `g2b_settings_port_design.md` 2.2), and the project's cache
/// folder `<id>/cache` (decision 40 (b), design 3.2), each at most once.
/// `Err` names why, without the caller's prefix.
pub(crate) fn chat_folder_and_write_roots(
    chat: &str,
    chat_dir: &str,
    home: &str,
    write_roots: &[String],
) -> Result<(), String> {
    if !plain_abs(chat_dir) || !inside(chat_dir, home) {
        return Err(format!("the chat folder {chat_dir:?} is not inside {home}"));
    }
    // p3d review 1, R2: the chat's folder is `<home>/chats/<chat>`, the
    // chat id checked, never another chat's, the chats' parent or any
    // other folder of the home.
    let chats = format!("{home}/chats");
    if !chat_id_ok(chat) || chat_dir != format!("{chats}/{chat}") {
        return Err(format!(
            "the chat folder {chat_dir:?} is not {chats}/{chat}, this chat's own"
        ));
    }
    if write_roots.len() > MAX_PARTS {
        return Err(format!("more than {MAX_PARTS} profile parts of one kind"));
    }
    let projects = format!("{home}/projects");
    let mut work: Option<&str> = None;
    let mut codex_home: Option<&str> = None;
    let mut claude_config: Option<&str> = None;
    let mut cache: Option<&str> = None;
    for w in write_roots {
        if !plain_abs(w) || !inside(w, home) {
            return Err(format!("the write root {w:?} is not inside {home}"));
        }
        // p3d review 1, R2 (review 2, finding 3): besides the chat's own
        // folder, one project's folders named below and nothing else:
        // never under `chats` (another chat's), `signin` (other stores),
        // the home's dotfiles, a project's other folders, or a second
        // project.
        if w == chat_dir {
            continue;
        }
        // G2b decision 40 (b): the chat's HOME is write-denied.
        if is_project_home(home, w) {
            return Err(format!(
                "the write root {w:?} is a project's HOME, which a macOS account chat does not \
                 write (G2b decision 40 (b)); its working folder is {projects}/<id>/work"
            ));
        }
        // G2b PA-6: a Codex chat's own Codex home, `<home>/projects/<id>/
        // codex`, beside its project's working folder, at most one.
        // Design 2.2: Claude Code's config folder, `<home>/projects/<id>/
        // .claude`, the same way.
        for (is, slot, what) in [
            (is_codex_home(home, w), &mut codex_home, "Codex home"),
            (
                is_claude_config(home, w),
                &mut claude_config,
                "Claude Code config folder",
            ),
            // G2b decision 40 (b) (design 3.2): the project's cache folder,
            // `<home>/projects/<id>/cache`, where its redirects point.
            (is_cache(home, w), &mut cache, "cache folder"),
        ] {
            if !is {
                continue;
            }
            match slot {
                Some(c) if *c != w.as_str() => {
                    return Err(format!(
                        "the write root {w:?} is a second {what} besides {c}"
                    ))
                }
                _ => *slot = Some(w),
            }
        }
        if is_codex_home(home, w) || is_claude_config(home, w) || is_cache(home, w) {
            continue;
        }
        if !is_work(home, w) {
            return Err(format!(
                "the write root {w:?} is not this chat's folder or a project's working folder \
                 ({projects}/<id>/work), its Codex home ({projects}/<id>/codex), its Claude \
                 Code config folder ({projects}/<id>/.claude) or its cache folder \
                 ({projects}/<id>/cache)"
            ));
        }
        match work {
            Some(h) if h != w => {
                return Err(format!(
                    "the write root {w:?} is a second project's working folder besides {h}; a \
                     chat writes one project's"
                ))
            }
            _ => work = Some(w),
        }
    }
    // G2b PA-6 and design 2.2: a harness's own folder only beside its own
    // project's working folder.
    for (c, what) in [
        (codex_home, "a Codex home"),
        (claude_config, "a Claude Code config folder"),
        (cache, "a cache folder"),
    ] {
        let Some(c) = c else { continue };
        if work.map(project_dir_of) != Some(project_dir_of(c)) {
            return Err(format!(
                "the write root {c:?} is {what} with no write root of its own project's working \
                 folder beside it"
            ));
        }
    }
    Ok(())
}

/// `<home>/projects/<id>/<last>`, the id one [`derm_core::project::ProjectId`]
/// parses.
fn is_project_part(home: &str, w: &str, last: &str) -> bool {
    w.strip_prefix(&format!("{home}/projects/"))
        .and_then(|r| r.strip_suffix(&format!("/{last}")))
        .is_some_and(|id| derm_core::project::ProjectId::parse(id).is_some())
}

/// `w` is one project's home in the account home `home`:
/// `<home>/projects/<id>/home`, the id one [`derm_core::project::ProjectId`]
/// parses: the chat's `HOME` (G2a line 5; HOME review N2), write-denied
/// since G2b decision 40 (b).
pub(crate) fn is_project_home(home: &str, w: &str) -> bool {
    is_project_part(home, w, "home")
}

/// G2b decision 40 (b): `w` is one project's working folder,
/// `<home>/projects/<id>/work`, a chat's start folder and write root.
pub(crate) fn is_work(home: &str, w: &str) -> bool {
    is_project_part(home, w, "work")
}

/// G2b PA-6: `w` is one project's Codex home in the account home `home`,
/// `<home>/projects/<id>/codex` (Linux's `<project>/.codex` without the
/// dot), the id one [`derm_core::project::ProjectId`] parses.
pub(crate) fn is_codex_home(home: &str, w: &str) -> bool {
    is_project_part(home, w, "codex")
}

/// G2b L-F (design 2.2; 0.2.1 (b)): `w` is one project's Claude Code
/// config folder, `<home>/projects/<id>/.claude`, Linux's
/// `layout::claude_config_dir` and name.
pub(crate) fn is_claude_config(home: &str, w: &str) -> bool {
    is_project_part(home, w, ".claude")
}

/// G2b decision 40 (b) (design 3.2): `w` is one project's cache folder,
/// `<home>/projects/<id>/cache`, the write root its redirects point into
/// ([`CACHE_REDIRECTS`]).
pub(crate) fn is_cache(home: &str, w: &str) -> bool {
    is_project_part(home, w, "cache")
}

/// G2b decision 40 (b): the cache folder of the project whose home is
/// `project_home`.
pub(crate) fn cache_of(project_home: &str) -> Option<String> {
    project_home
        .strip_suffix("/home")
        .map(|p| format!("{p}/cache"))
}

/// The project folder `<home>/projects/<id>` a project's folder is in.
pub(crate) fn project_dir_of(p: &str) -> &str {
    p.rsplit_once('/').map_or(p, |(a, _)| a)
}

/// G2b L-F (design 2.2): the Claude Code config folder of the project whose
/// home is `project_home`, the chat's `CLAUDE_CONFIG_DIR`.
pub(crate) fn claude_config_of(project_home: &str) -> Option<String> {
    project_home
        .strip_suffix("/home")
        .map(|p| format!("{p}/.claude"))
}

/// G2a line 6: `b` is this chat's bridge folder in form: the bridge base,
/// a uid of digits, then `<chat part>-<16 lowercase hex>`
/// (`run::user::bridge::open`). The helper checks the uid is the caller's
/// and the folders on disk (`helper::check_bridge`).
pub(crate) fn bridge_folder_ok(chat: &str, b: &str) -> bool {
    let Some(rest) = b.strip_prefix(&format!("{}/", crate::run::seatbelt::MAC_BRIDGES)) else {
        return false;
    };
    let Some((uid, name)) = rest.split_once('/') else {
        return false;
    };
    let Some(hex) = name.strip_prefix(&format!("{}-", crate::run::user::bridge::chat_part(chat)))
    else {
        return false;
    };
    !uid.is_empty()
        && uid.len() <= 10
        && uid.bytes().all(|c| c.is_ascii_digit())
        && hex.len() == 16
        && hex
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The chat's profile text (contract C7), built by the helper itself from
/// its checked arguments (finding F1): [`crate::run::seatbelt::chat_profile`]
/// with the chat's own folder `<home>/chats/<chat>` always the first write
/// root, the others one project's working folder `<home>/projects/<id>/work`
/// and its harness's own folder ([`chat_folder_and_write_roots`]; p3d review
/// 1, R2; G2b decision 40 (b)), the store `<home>/signin/<id>` of the harness's own
/// id, and the store reader from [`HARNESSES`]; then the read denies of the
/// account's other chats and projects, the read and write deny of its other
/// sign-in stores (R3) and those three parents' own metadata (review 2,
/// finding 1). The caller chooses only which project home, folders to deny
/// and loopback ports (the ports are the caller's: C7, p3d review 1, R4);
/// never the rules. Refuses, naming it.
pub(crate) fn helper_profile(
    chat: &str,
    chat_dir: &str,
    home: &str,
    store: &str,
    harness: &str,
    p: &ProfileArgs<'_>,
) -> Result<String, String> {
    let refuse = |why: String| Err(format!("derm-macos-account: refused: {why}"));
    let (id, reader) = harness_entry(harness)?;
    if store != format!("{home}/signin/{id}") {
        return refuse(format!("the store {store:?} is not {id}'s store in {home}"));
    }
    if let Err(why) = chat_folder_and_write_roots(chat, chat_dir, home, p.write_roots) {
        return refuse(why);
    }
    if let Some(b) = p.bridge {
        if !bridge_folder_ok(chat, b) {
            return refuse(format!(
                "the bridge folder {b:?} is not {}/<uid>/{}-<16 hex>, this chat's",
                crate::run::seatbelt::MAC_BRIDGES,
                crate::run::user::bridge::chat_part(chat)
            ));
        }
    }
    let chats = format!("{home}/chats");
    let projects = format!("{home}/projects");
    if p.write_roots.len() > MAX_PARTS || p.deny_read.len() > MAX_PARTS || p.ports.len() > MAX_PARTS
    {
        return refuse(format!("more than {MAX_PARTS} profile parts of one kind"));
    }
    for d in p.deny_read {
        if !plain_abs(d) {
            return refuse(format!(
                "the read denial {d:?} is not a plain absolute path"
            ));
        }
    }
    if p.ports.contains(&0) {
        return refuse("port 0".into());
    }
    let mut roots = vec![chat_dir.to_string()];
    roots.extend(p.write_roots.iter().filter(|w| *w != chat_dir).cloned());
    let mut text = crate::run::seatbelt::chat_profile(&crate::run::seatbelt::ProfileSpec {
        chat,
        write_roots: &roots,
        deny_read: p.deny_read,
        loopback_ports: p.ports,
        store,
        store_reader: reader,
        account_home: home,
        bridge: p.bridge,
    })?;
    // P3B-R3 (`plans/parallel/auto_A2B_p3b.md`): the account's other chats
    // and other projects are closed to reads by the helper itself, without
    // listing the home and whatever the caller's `--deny-read` names:
    // every folder under `<home>/chats` but this chat's, every folder under
    // `<home>/projects` but those of this chat's project write roots. After
    // every allow (the last match wins); srt 0.0.81's carve-out shape, as
    // the home's write deny (`require-all` with `require-not`). That
    // Seatbelt applies it to reads as written is I until the macOS profile
    // test runs it (M1).
    let mut own: Vec<String> = Vec::new();
    for w in &roots {
        if let Some(rest) = w.strip_prefix(&format!("{projects}/")) {
            let p = format!("{projects}/{}", rest.split('/').next().unwrap_or(rest));
            if !own.contains(&p) {
                own.push(p);
            }
        }
    }
    let rule = |under: &str, keep: &[String]| {
        if keep.is_empty() {
            format!("(deny file-read* (subpath \"{under}\"))\n")
        } else {
            let carve: String = keep
                .iter()
                .map(|k| format!(" (require-not (subpath \"{k}\"))"))
                .collect();
            format!("(deny file-read* (require-all (subpath \"{under}\"){carve}))\n")
        }
    };
    let own_chat: Vec<String> = vec![chat_dir.to_string()];
    // G2b design 2.7: these rules go before `chat_profile`'s tail (the
    // home's write deny, the store gate, PA-16, the task-port denies), so
    // the metadata allow below is not after them and every gate of that
    // tail stays after every allow. They are reads, and only write allows
    // come before the tail, so their order against every rule they bear on
    // is unchanged.
    let mut mid = String::new();
    mid.push_str("; Reads of the account's other chats and projects (P3B-R3)\n");
    mid.push_str(&rule(&chats, &own_chat));
    mid.push_str(&rule(&projects, &own));
    // p3d review 1, R3: every other harness's sign-in store is closed to
    // the chat's reads and writes (`chat_profile` gates only this
    // harness's, and allows every read); its own keeps that gate.
    let signin = format!("{home}/signin");
    mid.push_str("; Reads and writes of the account's other sign-in stores (p3d review 1, R3)\n");
    mid.push_str(&format!(
        "(deny file-read* file-write* (require-all (subpath \"{signin}\") (require-not (subpath \"{store}\"))))\n"
    ));
    // p3d review 2, finding 1: `subpath` holds the folder itself, so the
    // denies above take the metadata of `chats`, `projects` and `signin`,
    // the parents of the chat's own folder, its project home and its
    // store, and realpath() lstats every part of a path. srt 0.0.81 allows
    // directory metadata after its read denies for this reason
    // (`dist/sandbox/macos-sandbox-utils.js:660-667`, V by read); here only
    // those three folders' own metadata, no listing (readdir is
    // `file-read-data`). Seatbelt's reading of it: I until the macOS test.
    mid.push_str(
        "; The metadata of those three folders alone, so realpath() passes them (srt 0.0.81)\n",
    );
    mid.push_str(&format!(
        "(allow file-read-metadata (literal \"{chats}\") (literal \"{projects}\") (literal \"{signin}\"))\n"
    ));
    let tail = text
        .find(crate::run::seatbelt::AFTER_EVERY_ALLOW)
        .ok_or("derm-macos-account: refused: internal: the profile has no tail")?;
    text.insert_str(tail, &mid);
    // The chat's project: the folder of its working folder (G2b decision
    // 40 (b)); its `HOME` is `<project>/home`.
    let project = roots
        .iter()
        .find(|w| is_work(home, w))
        .map(|w| project_dir_of(w).to_string());
    let phome = project.as_ref().map(|p| format!("{p}/home"));
    // G2a line 5 (note section 7 (a) 2): the project home is the chat's
    // `HOME`, and its keychain view is the helper's: `Library/Preferences`
    // and `Library/Keychains` closed to writes, and the two names `Library`
    // and `Library/Preferences` themselves (create, unlink, rename, chmod,
    // xattr), so neither can be replaced; after every allow (the last
    // match wins). Since G2b decision 40 (b) the whole HOME is
    // write-denied below as well.
    for ph in phome.iter() {
        text.push_str("; The project home's keychain view, pinned by the helper (G2a line 5)\n");
        text.push_str(&format!(
            "(deny file-write* (subpath \"{ph}/Library/Preferences\"))\n\
             (deny file-write* (subpath \"{ph}/Library/Keychains\"))\n\
             (deny file-write* (literal \"{ph}/Library\") (literal \"{ph}/Library/Preferences\"))\n"
        ));
    }
    // Item 3's review Q3: the write roots' own names (the chat folder and
    // the project home) are closed to writes, so a chat cannot rename,
    // unlink, replace or chmod either folder itself; `subpath` allowed the
    // name too. What is inside them stays writable: a new name inside is a
    // write on its own path. After every allow.
    let lits: String = roots
        .iter()
        .map(|r| format!(" (literal \"{r}\")"))
        .collect();
    text.push_str(
        "; The write roots' own names: no rename, unlink, link or mode change (G2a line 5, review Q3)\n",
    );
    text.push_str(&format!("(deny file-write*{lits})\n"));
    // G2b PA-6 (design section 3.2): the project's Codex home. In a Codex
    // chat, where it is a write root, only Codex itself reads, writes or
    // moves it, except that other programs may read `shell_snapshots`
    // (Codex's tool shell sources its snapshot from there before each
    // command, `core/src/tools/runtimes/mod.rs:286-319` at `rust-v0.167.2`)
    // and `skills`; in a chat of any other harness it is closed whole.
    // After every allow (the last match wins), as the store's gate.
    if let Some(ch) = project.as_ref().map(|p| format!("{p}/codex")) {
        if id == "codex" && roots.contains(&ch) {
            text.push_str("; Codex's own home: only Codex reads, writes or moves it (G2b PA-6)\n");
            text.push_str(&codex_home_gate(&ch, reader));
        } else {
            text.push_str(
                "; This project's Codex home: closed to a chat of another harness (G2b PA-6)\n",
            );
            text.push_str(&format!(
                "(deny file-read* file-write* (subpath \"{ch}\"))\n"
            ));
        }
    }
    // G2b L-F (design 2.2; 0.2.1 (b)): the project's Claude Code config
    // folder, its `CLAUDE_CONFIG_DIR`. In a Claude Code chat, where it is a
    // write root, only Claude Code reads or writes it, except that other
    // programs may read `shell-snapshots` (each tool command sources its
    // snapshot from there; 0.2.1's research item 5); no other program
    // writes `shell-snapshots` (decision 42: the snapshot folder is
    // read-only to the tool shell); the folder and its project folder are
    // never renamed or unlinked. In a chat of any other harness it is
    // closed whole, as L-B closes the Codex home to a Claude Code chat.
    // After every allow, L-B's `codex_home_gate` shape.
    if let Some(cfg) = project.as_ref().map(|p| format!("{p}/.claude")) {
        if id == "claude-code" && roots.contains(&cfg) {
            text.push_str(
                "; Claude Code's config folder: only Claude Code reads or writes it (G2b design 2.2)\n",
            );
            text.push_str(&claude_config_gate(&cfg, reader));
        } else {
            text.push_str(
                "; This project's Claude Code config folder: closed to a chat of another harness (G2b design 2.2)\n",
            );
            text.push_str(&format!(
                "(deny file-read* file-write* (subpath \"{cfg}\"))\n"
            ));
        }
    }
    // G2b decision 40 (b) (design 3.2) and design 2.4: the chat's HOME is
    // write-denied whole, and its `.zshrc` by name besides (form B and
    // form L of probe round 2, run 49633667356: every planting route
    // refused on case-insensitive APFS, xcode-27). After every allow.
    if let Some(ph) = &phome {
        text.push_str("; The chat's HOME: write-denied (G2b decision 40 (b)), .zshrc by name\n");
        text.push_str(&format!(
            "(deny file-write* (subpath \"{ph}\"))\n(deny file-write* (literal \"{ph}/.zshrc\"))\n"
        ));
    }
    // G2b decisions 39 and 49: no task port, again after the helper's own
    // allows above.
    text.push_str("; No task port of any flavour (G2b decisions 39 and 49)\n");
    for rule in crate::run::seatbelt::TASK_PORT_DENIES {
        text.push_str(rule);
        text.push('\n');
    }
    Ok(text)
}

/// G2b L-F (design 2.2): the rules that keep Claude Code's config folder
/// `cfg` to the program `claude`, as [`codex_home_gate`] keeps Codex's home
/// to Codex: reads and writes by any other program refused, but for reads
/// of `shell-snapshots`; writes to `shell-snapshots` by any other program
/// refused; no rename or unlink of the folder itself or of its project
/// folder.
pub(crate) fn claude_config_gate(cfg: &str, claude: &str) -> String {
    let parent = cfg.rsplit_once('/').map_or("/", |(a, _)| a);
    format!(
        "(deny file-read* file-write* (require-all (subpath \"{cfg}\") (require-not (process-path \"{claude}\")) (require-not (subpath \"{cfg}/shell-snapshots\"))))\n\
         (deny file-write* (require-all (subpath \"{cfg}/shell-snapshots\") (require-not (process-path \"{claude}\"))))\n\
         (deny file-write-unlink (literal \"{cfg}\") (literal \"{parent}\"))\n"
    )
}

/// G2b PA-6: the rules that keep Codex's home `ch` to the program `codex`,
/// as the store's gate keeps the store to its reader (`seatbelt::profile`):
/// reads and writes by any other program refused, but for reads of
/// `shell_snapshots` and `skills`; no rename or unlink of the home itself
/// or of its project folder (the store's move block).
pub(crate) fn codex_home_gate(ch: &str, codex: &str) -> String {
    let parent = ch.rsplit_once('/').map_or("/", |(a, _)| a);
    format!(
        "(deny file-read* file-write* (require-all (subpath \"{ch}\") (require-not (process-path \"{codex}\")) (require-not (subpath \"{ch}/shell_snapshots\")) (require-not (subpath \"{ch}/skills\"))))\n\
         (deny file-write* (require-all (subpath \"{ch}/shell_snapshots\") (require-not (process-path \"{codex}\"))))\n\
         (deny file-write* (require-all (subpath \"{ch}/skills\") (require-not (process-path \"{codex}\"))))\n\
         (deny file-write-unlink (literal \"{ch}\") (literal \"{parent}\"))\n"
    )
}

/// The names a sign-in's plan may hand it (lane B3's `signin::login_env`,
/// B3 Look out 0b), besides the constants the helper sets.
const LOGIN_NAMES: [&str; 6] = [
    "TERM",
    "LANG",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// A sign-in's environment as the helper's `--login` builds it (B3-R3,
/// B3 Look out 0b): the constants (`HOME`, `USER`, `LOGNAME` the
/// account's, `PATH` [`CHAT_PATH`], `SHELL=/bin/sh`, the store's variable:
/// `CLAUDE_SECURESTORAGE_CONFIG_DIR` for Claude Code, `CODEX_HOME` for
/// Codex) win; of the plan only [`LOGIN_NAMES`] and, for Claude Code, its
/// updater keys (`agents::CLAUDE_NO_UPDATES`) are kept, every other name
/// dropped (a loader variable such as `DYLD_INSERT_LIBRARIES` or
/// `NODE_OPTIONS` never reaches the account's process). Refuses
/// `CLAUDE_CODE_OAUTH_TOKEN` (case 286), a chat token's line, a value with
/// a NUL or a newline, a name set twice to two values.
pub(crate) fn login_env(
    account: &str,
    home: &str,
    store: &str,
    store_id: &str,
    plan_env: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let refuse = |why: String| Err(format!("derm-macos-account: the sign-in is refused: {why}"));
    let mut env: Vec<(String, String)> = vec![
        ("HOME".into(), home.into()),
        ("USER".into(), account.into()),
        ("LOGNAME".into(), account.into()),
        ("PATH".into(), CHAT_PATH.into()),
        ("SHELL".into(), "/bin/sh".into()),
    ];
    match store_id {
        "claude-code" => env.push((crate::agents::signin::CLAUDE_STORE_VAR.into(), store.into())),
        "codex" => env.push(("CODEX_HOME".into(), store.into())),
        _ => {}
    }
    let claude_keys: Vec<&str> = if store_id == "claude-code" {
        crate::agents::CLAUDE_NO_UPDATES
            .iter()
            .map(|(k, _)| *k)
            .collect()
    } else {
        Vec::new()
    };
    let mut kept: Vec<(String, String)> = Vec::new();
    for (n, v) in plan_env {
        if REFUSED_NAMES.contains(&n.as_str()) {
            return refuse(format!(
                "its plan carries {n}, a subscription token (rules case 286)"
            ));
        }
        if n == PLAN_TOKEN {
            return refuse(format!("its plan carries a {PLAN_TOKEN} line"));
        }
        if !LOGIN_NAMES.contains(&n.as_str()) && !claude_keys.contains(&n.as_str()) {
            continue;
        }
        if v.contains('\0') || v.contains('\n') {
            return refuse(format!("{n}'s value holds a NUL or a newline"));
        }
        if let Some((_, was)) = kept.iter().find(|(k, _)| k == n) {
            if was != v {
                return refuse(format!("its plan sets {n} twice, to two values"));
            }
            continue;
        }
        kept.push((n.clone(), v.clone()));
    }
    env.extend(kept);
    Ok(env)
}

pub(super) fn launch_argv(
    spec: &super::LaunchSpec<'_>,
    plan: Option<&str>,
) -> Result<Vec<String>, String> {
    launch_argv_inner(spec, plan, None, false)
}

/// The line the helper ([`super::helper`]) takes: `--plan`, `--store`
/// and, when the daemon's list shows the account idle, `--idle` (part 3).
pub(super) fn helper_argv(
    spec: &super::LaunchSpec<'_>,
    plan: &str,
    store: &str,
    idle: bool,
) -> Result<Vec<String>, String> {
    launch_argv_inner(spec, Some(plan), Some(store), idle)
}

fn launch_argv_inner(
    spec: &super::LaunchSpec<'_>,
    plan: Option<&str>,
    store: Option<&str>,
    idle: bool,
) -> Result<Vec<String>, String> {
    let bad = |what: &str, v: &str| Err(format!("derm run: the launch's {what} {v:?} is refused"));
    if !account_name_ok(spec.account) {
        return bad("account", spec.account);
    }
    if !chat_id_ok(spec.chat) {
        return bad("chat id", spec.chat);
    }
    for (what, p) in [
        ("home", spec.home),
        ("chat folder", spec.chat_dir),
        ("helper", spec.helper),
        ("harness", spec.harness),
    ] {
        if !plain_abs(p) {
            return bad(what, p);
        }
    }
    if !inside(spec.chat_dir, spec.home) {
        return bad("chat folder (not inside the account's home)", spec.chat_dir);
    }
    // Re-review N3: the helper's own rule, before the lock and the plan.
    if let Err(why) = chat_folder_and_write_roots(
        spec.chat,
        spec.chat_dir,
        spec.home,
        spec.profile.write_roots,
    ) {
        return Err(format!("derm run: the launch is refused: {why}"));
    }
    // Contract C6: the root-owned copies only.
    for (what, p) in [("helper", spec.helper), ("harness", spec.harness)] {
        if !p.starts_with("/usr/local/lib/derm/") {
            return bad(&format!("{what} (not under /usr/local/lib/derm/)"), p);
        }
    }
    let mut v: Vec<String> = ["/usr/bin/sudo", "-n", "--", spec.helper]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut flag = |k: &str, val: &str| {
        v.push(k.to_string());
        v.push(val.to_string());
    };
    flag("--account", spec.account);
    flag("--home", spec.home);
    flag("--chat", spec.chat);
    flag("--chat-dir", spec.chat_dir);
    for w in spec.profile.write_roots {
        if !plain_abs(w) {
            return bad("write root", w);
        }
        flag("--write-root", w);
    }
    for d in spec.profile.deny_read {
        if !plain_abs(d) {
            return bad("read denial", d);
        }
        flag("--deny-read", d);
    }
    for p in spec.profile.ports {
        if *p == 0 {
            return bad("loopback port", "0");
        }
        flag("--port", &p.to_string());
    }
    if let Some(b) = spec.profile.bridge {
        if !bridge_folder_ok(spec.chat, b) {
            return bad("bridge folder", b);
        }
        flag("--bridge", b);
    }
    if let Some(p) = plan {
        if !plain_abs(p) {
            return bad("plan file", p);
        }
        flag("--plan", p);
    }
    if let Some(st) = store {
        if !store_ok(st, spec.home) {
            return bad("sign-in store (not <home>/signin/<harness>)", st);
        }
        flag("--store", st);
    }
    if idle {
        v.push("--idle".into());
    }
    v.push("--".into());
    v.push(spec.harness.to_string());
    v.extend(spec.harness_args.iter().cloned());
    Ok(v)
}

pub(super) fn chat_env(spec: &super::ChatEnvSpec<'_>) -> Result<Vec<(String, String)>, String> {
    let refuse = |why: String| Err(format!("derm run: the chat is refused: {why}"));
    if !account_name_ok(spec.account) {
        return refuse(format!("{:?} is not an agent account", spec.account));
    }
    if !chat_id_ok(spec.chat) {
        return refuse(format!("{:?} is not a chat id", spec.chat));
    }
    for (what, p) in [
        ("home", spec.home),
        ("chat folder", spec.chat_dir),
        ("sign-in store", spec.store),
    ] {
        if !plain_abs(p) {
            return refuse(format!("its {what} {p:?} is not a plain absolute path"));
        }
    }
    for (what, p) in [
        ("chat folder", spec.chat_dir),
        ("sign-in store", spec.store),
    ] {
        if !inside(p, spec.home) {
            return refuse(format!("its {what} {p:?} is not inside {}", spec.home));
        }
    }
    // G2a line 5: `HOME` is the project's home, held to the one form the
    // write roots are (N2).
    let home = match spec.project_home {
        Some(p) if plain_abs(p) && is_project_home(spec.home, p) => p,
        Some(p) => {
            return refuse(format!(
                "its project home {p:?} is not {}/projects/<id>/home",
                spec.home
            ))
        }
        None => spec.home,
    };
    // The token is what is never let through; an empty one would match
    // every value, a short one too much: refuse both (fail safe).
    if spec.token.len() < 16 {
        return refuse("its chat token is missing or too short to check for".into());
    }
    let mut env: Vec<(String, String)> = vec![
        ("HOME".into(), home.into()),
        ("USER".into(), spec.account.into()),
        ("LOGNAME".into(), spec.account.into()),
        ("PATH".into(), CHAT_PATH.into()),
        ("SHELL".into(), SHELL.into()),
        // G2b PA-4: zsh reads its start-up files from here, never from the
        // chat's own HOME.
        ("ZDOTDIR".into(), ZDOTDIR.into()),
        ("TMPDIR".into(), format!("{}/tmp", spec.chat_dir)),
        // Item 3's review Q1: Claude Code 2.1.322 writes an inline
        // `--settings` value under `CLAUDE_CODE_TMPDIR`, else under
        // `/tmp/claude-<uid>`, which this profile refuses, and then exits 1
        // ("Error processing settings"; probe run 49221127756). The chat's
        // own TMPDIR is a write root, the account's 0700 folder made by
        // root before the drop, and not a link, as Claude Code requires.
        (
            "CLAUDE_CODE_TMPDIR".into(),
            format!("{}/tmp", spec.chat_dir),
        ),
        // L-F fix round 6 (CI 50237058424): Apple's `/usr/bin` tool shims
        // (`python3`, `git`, ...) find the real tool through Xcode's
        // `libxcrun`, which keeps a lookup cache, `xcrun_db`, in the
        // account's own Darwin temporary folder (`confstr(
        // _CS_DARWIN_USER_TEMP_DIR)`, not `TMPDIR`: Libc `gen/confstr.c`).
        // This profile closes that folder, so every shim call printed
        // "couldn't create cache file ... (errno=Operation not permitted)".
        // `libxcrun` takes the file from `xcrun_db` when its value is
        // absolute (its own strings: "environment variable 'xcrun_db' is
        // not absolute, ignoring"; prior art: sandcastle's Seatbelt
        // sandbox). The chat's TMPDIR: a write root already, this chat's
        // alone, so no folder opens and no chat reads another's cache.
        ("xcrun_db".into(), format!("{}/tmp/xcrun_db", spec.chat_dir)),
        ("LANG".into(), LANG.into()),
        ("TERM".into(), TERM.into()),
        ("DERM_CHAT_ID".into(), spec.chat.into()),
        (
            "DERM_CHAT_TOKEN_FILE".into(),
            format!("{}/{TOKEN_FILE}", spec.chat_dir),
        ),
        ("CLAUDE_SECURESTORAGE_CONFIG_DIR".into(), spec.store.into()),
    ];
    // G2b L-F (design 2.2 and 2.4; decisions 42 and 45): a Claude Code
    // chat's config folder, `CLAUDE_CONFIG_DIR` = `<home>/projects/<id>/
    // .claude` beside its HOME, which Claude Code reads and writes in place
    // of HOME (`.claude.json`, `settings.json`, `shell-snapshots`; V on
    // linux-x64 by 0.2.1 item 3 and on darwin by probe round 1 `homero`),
    // and its shell, `CLAUDE_CODE_SHELL` = `SHELL` = `/bin/zsh` (decision
    // 42: no tool shell entry on macOS). Constants: the plan cannot name
    // either (`PLAN_NAMES`), and derm's block pins both
    // (`claude_gate::pin_block_env`).
    if spec.store.ends_with("/signin/claude-code") {
        if let Some(cfg) = spec.project_home.and_then(claude_config_of) {
            env.push(("CLAUDE_CONFIG_DIR".into(), cfg));
        }
        env.push(("CLAUDE_CODE_SHELL".into(), SHELL.into()));
    }
    // G2b decision 40 (b) (design 3.2; L-F fix round 3): HOME is
    // write-denied, so every cache and tool home points into the project's
    // cache folder, a write root beside the working folder that the helper
    // makes with the chat's other folders and refuses a chat of a project
    // without (`helper::run_steps`); `XDG_CONFIG_HOME` stays unset (HOME's,
    // read-only). With no project home (the helper's own transport tests)
    // there is no cache folder, and none is named.
    if let Some(cache) = spec.project_home.and_then(cache_of) {
        for (name, sub) in CACHE_REDIRECTS {
            env.push((name.into(), format!("{cache}/{sub}")));
        }
    }
    // less(1)'s history file: none (design 3.2), rather than a refused
    // write in HOME.
    env.push(("LESSHISTFILE".into(), "-".into()));
    // Design 3.2 (git): `git config --global` cannot write a read-only HOME,
    // and `GIT_CONFIG_GLOBAL` never names a writable file (it is not set:
    // git reads HOME's `.gitconfig` and `.config/git/config`, both
    // read-only). The identity goes by git's own variables instead, which
    // win over every config file and over `EMAIL` (git-config(1),
    // `user.name`; `ident.c` `fmt_ident`, v2.39.0 and v2.43.0: a name or
    // address given there is never guessed, so `user.useConfigOnly` does not
    // refuse it). The account's name, and an address at a reserved domain.
    let email = format!("{}@{GIT_EMAIL_DOMAIN}", spec.account);
    for (name, value) in [
        ("GIT_AUTHOR_NAME", spec.account),
        ("GIT_AUTHOR_EMAIL", email.as_str()),
        ("GIT_COMMITTER_NAME", spec.account),
        ("GIT_COMMITTER_EMAIL", email.as_str()),
    ] {
        env.push((name.into(), value.into()));
    }
    // G2b PA-6: a Codex chat's own Codex home, held to its one form. A
    // constant: the plan cannot name `CODEX_HOME` (`PLAN_NAMES`).
    if let Some(ch) = spec.codex_home {
        if !plain_abs(ch) || !is_codex_home(spec.home, ch) {
            return refuse(format!(
                "its Codex home {ch:?} is not {}/projects/<id>/codex",
                spec.home
            ));
        }
        env.push(("CODEX_HOME".into(), ch.into()));
    }
    for (n, _) in spec.plan_env {
        if REFUSED_NAMES.contains(&n.as_str()) {
            return refuse(format!(
                "its plan carries {n}, a subscription token (rules case 286)"
            ));
        }
    }
    let mut kept: Vec<(String, String)> = Vec::new();
    for (n, val) in spec.plan_env {
        if !PLAN_NAMES.contains(&n.as_str()) {
            continue;
        }
        if val.contains(spec.token) {
            return refuse(format!("{n}'s value holds the chat token"));
        }
        if val.contains('\0') || val.contains('\n') {
            return refuse(format!("{n}'s value holds a NUL or a newline"));
        }
        if let Some((_, was)) = kept.iter().find(|(k, _)| k == n) {
            if was != val {
                return refuse(format!("its plan sets {n} twice, to two values"));
            }
            continue;
        }
        kept.push((n.clone(), val.clone()));
    }
    env.extend(kept);
    Ok(env)
}

/// What the helper read of the plan file with `fstat` on the descriptor it
/// opened (`O_NOFOLLOW`), and the uid the kernel names as its caller.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PlanFile {
    /// `S_ISREG` (a link refuses at `open` with `O_NOFOLLOW`).
    pub regular: bool,
    pub owner: u32,
    pub mode: u32,
    pub size: u64,
}

/// `Ok` only for a regular file of at most [`PLAN_MAX`] bytes, mode 0600
/// or stricter, owned by `caller` (the person as the kernel names them),
/// with `caller` neither root nor the account. Every other reading refuses,
/// naming it (fail safe).
pub(crate) fn plan_file_verdict(f: PlanFile, caller: u32, account_uid: u32) -> Result<(), String> {
    let refuse = |why: String| Err(format!("derm: the plan file is refused: {why}"));
    if caller == 0 || caller == account_uid || caller == u32::MAX {
        return refuse(format!(
            "the caller the kernel names (uid {caller}) is root, the account or unset"
        ));
    }
    if !f.regular {
        return refuse("not a regular file".into());
    }
    if f.owner != caller {
        return refuse(format!(
            "owned by uid {}, not the caller's uid {caller}",
            f.owner
        ));
    }
    if f.mode & 0o077 != 0 {
        return refuse(format!(
            "mode {:o}: others can read or write it",
            f.mode & 0o7777
        ));
    }
    if f.size > PLAN_MAX {
        return refuse(format!("{} bytes, more than {PLAN_MAX}", f.size));
    }
    Ok(())
}

/// The plan file's text: one `NAME=value` per line, each value with `\`
/// and newline escaped (`\\`, `\n`). Only names of letters, digits and `_`.
pub(crate) fn encode_plan(env: &[(String, String)]) -> Result<String, String> {
    let mut s = String::new();
    for (n, v) in env {
        if !name_ok(n) {
            return Err(format!("derm run: {n:?} is not a variable name"));
        }
        if v.contains('\0') {
            return Err(format!("derm run: {n}'s value holds a NUL"));
        }
        let _ = write!(s, "{n}=");
        for c in v.chars() {
            match c {
                '\\' => s.push_str("\\\\"),
                '\n' => s.push_str("\\n"),
                c => s.push(c),
            }
        }
        s.push('\n');
    }
    Ok(s)
}

/// The plan file's one line that carries the chat token (part 3): the
/// helper takes it out before [`super::chat_env`] and writes it to
/// `DERM_CHAT_TOKEN_FILE` as the account; it never reaches the chat's
/// environment (`PLAN_NAMES` does not hold it, and `chat_env` refuses any
/// kept value that holds the token).
pub(crate) const PLAN_TOKEN: &str = "DERM_CHAT_TOKEN";

/// The plan file's text for `derm run` to write: [`encode_plan`] of `env`
/// with the chat token on its own [`PLAN_TOKEN`] line. Refuses an `env`
/// that already names [`PLAN_TOKEN`].
pub(crate) fn encode_plan_with_token(
    env: &[(String, String)],
    token: &str,
) -> Result<String, String> {
    if env.iter().any(|(n, _)| n == PLAN_TOKEN) {
        return Err(format!("derm run: the plan already names {PLAN_TOKEN}"));
    }
    let mut all = env.to_vec();
    all.push((PLAN_TOKEN.to_string(), token.to_string()));
    encode_plan(&all)
}

/// The helper's split of a decoded plan: the chat token (exactly one
/// [`PLAN_TOKEN`] line, else refused) and every other line.
pub(crate) fn split_token(
    plan: Vec<(String, String)>,
) -> Result<(String, Vec<(String, String)>), String> {
    let (tok, rest): (Vec<_>, Vec<_>) = plan.into_iter().partition(|(n, _)| n == PLAN_TOKEN);
    match tok.as_slice() {
        [(_, t)] => Ok((t.clone(), rest)),
        [] => Err(format!(
            "derm: the plan file is refused: it has no {PLAN_TOKEN} line"
        )),
        _ => Err(format!(
            "derm: the plan file is refused: it has more than one {PLAN_TOKEN} line"
        )),
    }
}

/// [`encode_plan`]'s reverse; any line it would not write refuses.
pub(crate) fn decode_plan(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let bad = || format!("derm: the plan file's line {} is not NAME=value", i + 1);
        let (n, raw) = line.split_once('=').ok_or_else(bad)?;
        if !name_ok(n) || raw.contains('\0') {
            return Err(bad());
        }
        let mut v = String::new();
        let mut it = raw.chars();
        while let Some(c) = it.next() {
            if c != '\\' {
                v.push(c);
                continue;
            }
            match it.next() {
                Some('\\') => v.push('\\'),
                Some('n') => v.push('\n'),
                _ => return Err(bad()),
            }
        }
        out.push((n.to_string(), v));
    }
    Ok(out)
}

fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/private/var/lib/derm/agents/max";
    const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
    const TOKEN: &str = "c0ffee00c0ffee00c0ffee00c0ffee00";

    fn launch<'a>(
        args: &'a [String],
        helper: &'a str,
        dir: &'a str,
    ) -> super::super::LaunchSpec<'a> {
        super::super::LaunchSpec {
            account: "derm-max",
            home: HOME,
            chat: "c1",
            chat_dir: dir,
            helper,
            harness: "/usr/local/lib/derm/harness/claude-code/claude",
            harness_args: args,
            profile: ProfileArgs::default(),
        }
    }

    #[test]
    fn the_line_names_the_plan_by_path_and_refuses_paths_outside_derms_copies() {
        let a = vec!["-p".to_string()];
        let h = "/usr/local/lib/derm/bin/derm-macos-account";
        let v = super::super::launch_argv_with_plan(
            &launch(&a, h, DIR),
            "/Users/p/.local/state/derm/plans/c1",
        )
        .unwrap();
        let end = v.iter().position(|x| x == "--").unwrap();
        let plan = v.iter().position(|x| x == "--plan").unwrap();
        assert!(plan > end && v[plan + 1].ends_with("/plans/c1"), "{v:?}");
        let inner_end = v.iter().rposition(|x| x == "--").unwrap();
        assert!(plan < inner_end, "{v:?}");
        assert!(launch_argv(&launch(&a, "/opt/homebrew/bin/derm", DIR), None).is_err());
        assert!(launch_argv(
            &launch(&a, h, "/private/var/lib/derm/agents/other/c1"),
            None
        )
        .is_err());
        assert!(launch_argv(
            &launch(&a, h, "/private/var/lib/derm/agents/max/../x"),
            None
        )
        .is_err());
        assert!(super::super::launch_argv_with_plan(&launch(&a, h, DIR), "plans/c1").is_err());
    }

    /// Re-review N3: the person-side line applies the helper's own chat
    /// folder and write-root rule (p3d review 1, R2), so `prepare` refuses
    /// before the lock and the plan file, not the helper after them.
    #[test]
    fn n3_the_launch_line_refuses_what_the_helpers_profile_refuses() {
        let a = vec!["-p".to_string()];
        let h = "/usr/local/lib/derm/bin/derm-macos-account";
        let pid = "0123456789abcdef";
        // G2b decision 40 (b) (changed roots and words, recorded; the
        // project's write root was its home): the working folder.
        let ok = vec![format!("{HOME}/projects/{pid}/work")];
        let mut s = launch(&a, h, DIR);
        s.profile.write_roots = &ok;
        assert!(launch_argv(&s, None).is_ok());
        // The chat folder must be `<home>/chats/<chat>`, this chat's own.
        for dir in [format!("{HOME}/chats/c2"), format!("{HOME}/c1")] {
            let e = launch_argv(&launch(&a, h, &dir), None).unwrap_err();
            assert!(e.contains("this chat's own"), "{dir}: {e}");
        }
        for bad in [
            format!("{HOME}/chats/c2"),
            format!("{HOME}/signin/codex"),
            format!("{HOME}/.ssh"),
            format!("{HOME}/projects/web/home"),
            format!("{HOME}/projects/web/work"),
            format!("{HOME}/projects/{pid}"),
        ] {
            let roots = vec![bad.clone()];
            let mut s = launch(&a, h, DIR);
            s.profile.write_roots = &roots;
            let e = launch_argv(&s, None).unwrap_err();
            assert!(
                e.contains("not this chat's folder or a project's working folder"),
                "{bad}: {e}"
            );
        }
        // Decision 40 (b): the project's HOME is never a write root.
        let roots = vec![format!("{HOME}/projects/{pid}/home")];
        let mut s = launch(&a, h, DIR);
        s.profile.write_roots = &roots;
        let e = launch_argv(&s, None).unwrap_err();
        assert!(e.contains("decision 40"), "{e}");
        let two = vec![
            format!("{HOME}/projects/{pid}/work"),
            format!("{HOME}/projects/fedcba9876543210/work"),
        ];
        let mut s = launch(&a, h, DIR);
        s.profile.write_roots = &two;
        let e = launch_argv(&s, None).unwrap_err();
        assert!(e.contains("second project"), "{e}");
    }

    fn spec<'a>(plan: &'a [(String, String)], store: &'a str) -> super::super::ChatEnvSpec<'a> {
        super::super::ChatEnvSpec {
            account: "derm-max",
            home: HOME,
            chat: "c1",
            chat_dir: DIR,
            project_home: None,
            codex_home: None,
            store,
            token: TOKEN,
            plan_env: plan,
        }
    }

    /// G2a line 5, test 1: a chat with a project home has it as `HOME`;
    /// one not of the form the write roots are held to refuses (N2).
    #[test]
    fn g2a_5_home_is_the_project_home() {
        let store = "/private/var/lib/derm/agents/max/signin/claude-code";
        let project = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/home";
        let mut s = spec(&[], store);
        let home = |s: &super::super::ChatEnvSpec<'_>| {
            chat_env(s).map(|env| env.into_iter().find(|(n, _)| n == "HOME").map(|(_, v)| v))
        };
        assert_eq!(
            home(&s),
            Ok(Some(HOME.to_string())),
            "no project: the account home"
        );
        s.project_home = Some(project);
        assert_eq!(home(&s), Ok(Some(project.to_string())));
        for bad in [
            "/private/var/lib/derm/agents/max/projects/0123456789abcdef",
            "/private/var/lib/derm/agents/max/projects/not-an-id/home",
            "/private/var/lib/derm/agents/max/chats/c1",
            "/private/var/lib/derm/agents/other/projects/0123456789abcdef/home",
            "/private/var/lib/derm/agents/max/projects/0123456789abcdef/home/../../x/home",
        ] {
            s.project_home = Some(bad);
            assert!(
                home(&s).is_err_and(|e| e.contains("project")),
                "{bad}: {:?}",
                home(&s)
            );
        }
    }

    #[test]
    fn the_constants_win_and_unknown_or_twice_set_names_are_handled() {
        let store = "/private/var/lib/derm/agents/max/signin/claude-code";
        let plan: Vec<(String, String)> = [
            ("TERM", "dumb"),
            ("DERM_GATEWAY_URL", "https://u:p@gw"),
            ("DERM_HARNESS", "claude-code"),
            ("DERM_HARNESS", "claude-code"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let env = chat_env(&spec(&plan, store)).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("TERM"), Some(TERM));
        assert_eq!(get("DERM_GATEWAY_URL"), None);
        assert_eq!(get("TMPDIR"), Some(&*format!("{DIR}/tmp")));
        assert_eq!(env.iter().filter(|(n, _)| n == "DERM_HARNESS").count(), 1);
        let mut twice = plan.clone();
        twice.push(("DERM_HARNESS".into(), "codex".into()));
        assert!(chat_env(&spec(&twice, store))
            .unwrap_err()
            .contains("twice"));
        // A store outside the account's home, or a short token, refuses.
        assert!(chat_env(&spec(&plan, "/Users/p/store")).is_err());
        let mut s = spec(&plan, store);
        s.token = "";
        assert!(chat_env(&s).is_err());
    }

    #[test]
    fn the_plan_file_round_trips_and_a_bad_line_refuses() {
        let env: Vec<(String, String)> = vec![
            ("A".into(), "x=y\\z\nw".into()),
            ("HTTPS_PROXY".into(), "http://derm:pw@127.0.0.1:1".into()),
            ("EMPTY".into(), String::new()),
        ];
        let text = encode_plan(&env).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert_eq!(decode_plan(&text).unwrap(), env);
        for bad in ["NOEQUALS\n", "1A=x\n", "A B=x\n", "A=x\\q\n", "A=x\\\n"] {
            assert!(decode_plan(bad).is_err(), "{bad:?}");
        }
        assert!(encode_plan(&[("A=B".into(), "x".into())]).is_err());
    }

    #[test]
    fn only_the_callers_own_0600_file_is_read() {
        let ok = PlanFile {
            regular: true,
            owner: 501,
            mode: 0o100600,
            size: 10,
        };
        assert!(plan_file_verdict(ok, 501, 480).is_ok());
        let cases = [
            (PlanFile { owner: 502, ..ok }, 501, "owned by uid 502"),
            (
                PlanFile {
                    mode: 0o100640,
                    ..ok
                },
                501,
                "others can",
            ),
            (
                PlanFile {
                    regular: false,
                    ..ok
                },
                501,
                "regular",
            ),
            (
                PlanFile {
                    size: PLAN_MAX + 1,
                    ..ok
                },
                501,
                "bytes",
            ),
            (PlanFile { owner: 0, ..ok }, 0, "root"),
            (PlanFile { owner: 480, ..ok }, 480, "the account"),
            (ok, u32::MAX, "unset"),
        ];
        for (f, caller, want) in cases {
            let e = plan_file_verdict(f, caller, 480).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
    }

    // ---- part 3 slice d: finding F1 and the login's environment ----

    const CLAUDE: &str = "/usr/local/lib/derm/bin/claude";
    const STORE: &str = "/private/var/lib/derm/agents/max/signin/claude-code";
    /// A project id (`derm_core::project::ProjectId`: 16 lower-case hex).
    const PID: &str = "0123456789abcdef";

    #[test]
    fn f1_only_the_c6_harness_programs_are_taken_never_node_derm_or_the_helper() {
        assert_eq!(harness_entry(CLAUDE), Ok(("claude-code", CLAUDE)));
        assert_eq!(
            harness_entry("/usr/local/lib/derm/bin/codex").map(|e| e.0),
            Ok("codex")
        );
        for bad in [
            "/usr/local/lib/derm/bin/node",
            "/usr/local/lib/derm/bin/derm",
            "/usr/local/lib/derm/bin/derm-macos-account",
            "/usr/local/lib/derm/agent-user/install.sh",
            "/usr/local/lib/derm/harness/claude-code/claude",
            "/usr/local/lib/derm/bin/../bin/claude",
            "/opt/homebrew/bin/claude",
            "claude",
        ] {
            let e = harness_entry(bad).unwrap_err();
            assert!(
                e.contains("not one of derm's harness programs"),
                "{bad}: {e}"
            );
        }
    }

    /// Review Q1 (item 3): Claude Code 2.1.322 writes an inline
    /// `--settings` value to a file under `/tmp/claude-<uid>` unless
    /// `CLAUDE_CODE_TMPDIR` names a folder of its own, and exits 1 when it
    /// cannot (the review's read of the pinned binary). The chat's profile
    /// refuses `/tmp`, so the variable names the chat's own `TMPDIR`.
    #[test]
    fn q1_claude_codes_temporary_folder_is_the_chats_own() {
        let store = "/private/var/lib/derm/agents/max/signin/claude-code";
        let env = chat_env(&spec(&[], store)).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("CLAUDE_CODE_TMPDIR"), Some(format!("{DIR}/tmp")));
        assert_eq!(get("CLAUDE_CODE_TMPDIR"), get("TMPDIR"));
        // A plan's own value never wins over the constant.
        let plan = vec![("CLAUDE_CODE_TMPDIR".to_string(), "/tmp".to_string())];
        let env = chat_env(&spec(&plan, store)).unwrap();
        let all: Vec<_> = env
            .iter()
            .filter(|(n, _)| n == "CLAUDE_CODE_TMPDIR")
            .collect();
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].1, format!("{DIR}/tmp"));
    }

    const BRIDGE: &str = "/private/var/lib/derm/bridges/501/c1-0123456789abcdef";

    /// G2a line 6, U2: the bridge folder's form, the profile's one literal
    /// line for its socket, and `--bridge` on the helper's line.
    #[test]
    fn g2a_6_u2_the_bridge_folder_its_line_and_the_helper_argument() {
        assert!(bridge_folder_ok("c1", BRIDGE));
        for bad in [
            "/private/var/lib/derm/bridges/501/c2-0123456789abcdef",
            "/private/var/lib/derm/bridges/501/c1-0123456789abcde",
            "/private/var/lib/derm/bridges/501/c1-0123456789abcdeF",
            "/private/var/lib/derm/bridges/501/c1-0123456789abcdef0",
            "/private/var/lib/derm/bridges/x1/c1-0123456789abcdef",
            "/private/var/lib/derm/bridges/501",
            "/private/var/lib/derm/bridges/501/../c1-0123456789abcdef",
            "/private/var/lib/derm/bridges/501/x/c1-0123456789abcdef",
            "/run/derm-agent/501/c1-0123456789abcdef",
        ] {
            assert!(!bridge_folder_ok("c1", bad), "{bad}");
        }
        // G2b decision 40 (b) and design 2.2 (changed roots, recorded).
        let (_, _, roots) = work_and_cfg();
        let p = ProfileArgs {
            write_roots: &roots,
            bridge: Some(BRIDGE),
            ..ProfileArgs::default()
        };
        let text = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &p).unwrap();
        let lit = format!(
            "(allow network-outbound (remote unix-socket (path-literal \"{BRIDGE}/daemon.sock\")))"
        );
        assert_eq!(text.matches(&lit).count(), 1, "{text}");
        assert_eq!(
            text.matches("/private/var/lib/derm/bridges").count(),
            2 + 3,
            "{text}"
        );
        let wrong = ProfileArgs {
            bridge: Some("/private/var/lib/derm/bridges/501/c2-0123456789abcdef"),
            ..p
        };
        assert!(helper_profile("c1", DIR, HOME, STORE, CLAUDE, &wrong).is_err());
        let none = helper_profile(
            "c1",
            DIR,
            HOME,
            STORE,
            CLAUDE,
            &ProfileArgs { bridge: None, ..p },
        )
        .unwrap();
        assert!(!none.contains("/private/var/lib/derm/bridges"), "{none}");
    }

    /// G2a line 6, U3 and review R3-L2: the deny of other chats' bridge
    /// folders sits in the read section, before the home's write deny, and
    /// no later line of `helper_profile`'s whole output allows a read under
    /// the bridge base again (the last match wins).
    #[test]
    fn g2a_6_u3_the_read_deny_of_other_bridges_is_never_undone() {
        // G2b decision 40 (b) and design 2.2 (changed roots, recorded).
        let (_, _, roots) = work_and_cfg();
        let p = ProfileArgs {
            write_roots: &roots,
            bridge: Some(BRIDGE),
            ..ProfileArgs::default()
        };
        let text = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &p).unwrap();
        let base = crate::run::seatbelt::MAC_BRIDGES;
        let deny = format!(
            "(deny file-read* (require-all (subpath \"{base}\") (require-not (literal \"{base}\")) (require-not (literal \"{base}/501\")) (require-not (subpath \"{BRIDGE}\"))))"
        );
        let at = text
            .find(&deny)
            .unwrap_or_else(|| panic!("no read deny in {text}"));
        let home_deny = text
            .find(&format!(
                "(deny file-write* (require-all (subpath \"{HOME}\")"
            ))
            .unwrap();
        assert!(at < home_deny, "{text}");
        for line in text[at + deny.len()..].lines() {
            if line.starts_with("(allow file-read") {
                assert!(
                    line != "(allow file-read*)"
                        && !line.contains(base)
                        && !line.contains("\"/private/var/lib\"")
                        && !line.contains("\"/private/var\""),
                    "a later read allow may undo the deny: {line}"
                );
            }
        }
    }

    /// Review Q3 (item 3): the write roots' own names, closed to writes.
    fn roots_named(roots: &[&str]) -> String {
        let lits: String = roots
            .iter()
            .map(|r| format!(" (literal \"{r}\")"))
            .collect();
        format!(
            "; The write roots' own names: no rename, unlink, link or mode change (G2a line 5, review Q3)\n\
             (deny file-write*{lits})\n"
        )
    }

    /// Review Q3: the chat folder and the project home cannot be renamed,
    /// replaced or changed themselves, after every allow; what is inside
    /// them stays writable (CI test 2).
    #[test]
    fn q3_the_write_roots_own_names_are_closed() {
        // G2b decision 40 (b) and design 2.2 (changed roots, recorded; the
        // project's write root was its home): the working folder and the
        // config folder are the roots whose names are closed.
        let (work, cfg, roots) = work_and_cfg();
        let p = ProfileArgs {
            write_roots: &roots,
            ..ProfileArgs::default()
        };
        let text = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &p).unwrap();
        let named = roots_named(&[DIR, &work, &cfg]);
        let at = text
            .find(&named)
            .unwrap_or_else(|| panic!("no literal denies of the roots in {text}"));
        assert!(text.rfind("(allow file-write*").unwrap() < at, "{text}");
        let bare = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &ProfileArgs::default()).unwrap();
        assert!(bare.contains(&roots_named(&[DIR])), "{bare}");
    }

    /// G2a line 5: the rules that pin a project home's keychain view.
    fn keychain_view(ph: &str) -> String {
        format!(
            "; The project home's keychain view, pinned by the helper (G2a line 5)\n\
             (deny file-write* (subpath \"{ph}/Library/Preferences\"))\n\
             (deny file-write* (subpath \"{ph}/Library/Keychains\"))\n\
             (deny file-write* (literal \"{ph}/Library\") (literal \"{ph}/Library/Preferences\"))\n"
        )
    }

    /// G2b decision 40 (b) and design 2.2: a Claude Code chat's write roots,
    /// the project's working folder and its config folder.
    fn work_and_cfg() -> (String, String, Vec<String>) {
        let work = format!("{HOME}/projects/{PID}/work");
        let cfg = format!("{HOME}/projects/{PID}/.claude");
        (work.clone(), cfg.clone(), vec![work, cfg])
    }

    /// The task-port denies at the profile's end (G2b decisions 39, 49).
    fn task_ports() -> String {
        let mut t = "; No task port of any flavour (G2b decisions 39 and 49)\n".to_string();
        for r in crate::run::seatbelt::TASK_PORT_DENIES {
            t.push_str(r);
            t.push('\n');
        }
        t
    }

    /// G2a line 5 (note section 7 (a) 2): with a project home, its
    /// `Library/Preferences` and `Library/Keychains` and the two names
    /// `Library` and `Library/Preferences` are closed to writes, after every
    /// allow (the last match wins); with none, no such rule.
    #[test]
    fn g2a_5_the_profile_pins_the_project_homes_keychain_view() {
        // G2b decision 40 (b) (changed roots, recorded): the project home
        // is found from the working folder, no write root itself.
        let project = format!("{HOME}/projects/{PID}/home");
        let (_, _, roots) = work_and_cfg();
        let p = ProfileArgs {
            write_roots: &roots,
            ..ProfileArgs::default()
        };
        let text = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &p).unwrap();
        let view = keychain_view(&project);
        let at = text
            .find(&view)
            .unwrap_or_else(|| panic!("no keychain view in {text}"));
        assert!(text.rfind("(allow file-write*").unwrap() < at, "{text}");
        let bare = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &ProfileArgs::default()).unwrap();
        assert!(!bare.contains("Library/Preferences"), "{bare}");
    }

    #[test]
    fn f1_the_helper_builds_the_profile_from_checked_parts_with_its_own_chat_folder() {
        // G2b decision 40 (b) and design 2.2 (changed roots, recorded; the
        // project's write root was its home).
        let project = format!("{HOME}/projects/{PID}/home");
        let (work, cfg, roots) = work_and_cfg();
        let deny = vec![format!("{HOME}/chats/c2")];
        let ports = [41011u16];
        let p = ProfileArgs {
            write_roots: &roots,
            deny_read: &deny,
            ports: &ports,
            bridge: None,
        };
        let text = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &p).unwrap();
        let want = crate::run::seatbelt::chat_profile(&crate::run::seatbelt::ProfileSpec {
            chat: "c1",
            write_roots: &[DIR.to_string(), work.clone(), cfg.clone()],
            deny_read: &deny,
            loopback_ports: &ports,
            store: STORE,
            store_reader: CLAUDE,
            account_home: HOME,
            bridge: None,
        })
        .unwrap();
        // P3B-R3: the account's other chats and other projects are denied
        // to reads, without listing the home; the other sign-in stores to
        // reads and writes (p3d review 1, R3); then the three parents' own
        // metadata (p3d review 2, finding 1). G2b design 2.7 (changed
        // assertion, recorded; these came after chat_profile's text): they
        // go before its tail, so every gate of the tail stays after every
        // allow.
        let mid = |projects: &str| {
            format!(
                "; Reads of the account's other chats and projects (P3B-R3)\n\
                 (deny file-read* (require-all (subpath \"{HOME}/chats\") (require-not (subpath \"{DIR}\"))))\n\
                 {projects}\n\
                 ; Reads and writes of the account's other sign-in stores (p3d review 1, R3)\n\
                 (deny file-read* file-write* (require-all (subpath \"{HOME}/signin\") (require-not (subpath \"{STORE}\"))))\n\
                 ; The metadata of those three folders alone, so realpath() passes them (srt 0.0.81)\n\
                 (allow file-read-metadata (literal \"{HOME}/chats\") (literal \"{HOME}/projects\") (literal \"{HOME}/signin\"))\n"
            )
        };
        let split = |t: &str| {
            let at = t.find(crate::run::seatbelt::AFTER_EVERY_ALLOW).unwrap();
            (t[..at].to_string(), t[at..].to_string())
        };
        let (head, tail) = split(&want);
        // G2a line 5 (changed assertion, recorded): the profile then has the
        // project home's keychain view, then (review Q3, changed assertion,
        // recorded) the write roots' own names, after every allow; then (G2b
        // PA-6, changed assertion, recorded) the project's Codex home,
        // closed whole to a chat of another harness; then (G2b L-F, changed
        // assertion, recorded) Claude Code's config folder gate (design
        // 2.2), the HOME write deny with its `.zshrc` literal (decision 40
        // (b), design 2.4) and the four task-port denies (decisions 39, 49).
        assert_eq!(
            text,
            format!(
                "{head}{}{tail}{}{}{}{}{}{}",
                mid(&format!("(deny file-read* (require-all (subpath \"{HOME}/projects\") (require-not (subpath \"{HOME}/projects/{PID}\"))))")),
                keychain_view(&project),
                roots_named(&[DIR, &work, &cfg]),
                format_args!("; This project's Codex home: closed to a chat of another harness (G2b PA-6)\n(deny file-read* file-write* (subpath \"{HOME}/projects/{PID}/codex\"))\n"),
                format_args!("; Claude Code's config folder: only Claude Code reads or writes it (G2b design 2.2)\n{}", claude_config_gate(&cfg, CLAUDE)),
                format_args!("; The chat's HOME: write-denied (G2b decision 40 (b)), .zshrc by name\n(deny file-write* (subpath \"{project}\"))\n(deny file-write* (literal \"{project}/.zshrc\"))\n"),
                task_ports(),
            )
        );
        // With no project write root, every project is denied (review Q3,
        // changed assertion, recorded: the chat folder's own name follows;
        // G2b L-F, changed assertion, recorded: the read rules sit before
        // the tail, and the task-port denies end the profile).
        let bare = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &ProfileArgs::default()).unwrap();
        let (bare_head, _) = split(&bare);
        assert!(
            bare_head.ends_with(&mid(&format!(
                "(deny file-read* (subpath \"{HOME}/projects\"))"
            ))),
            "{bare}"
        );
        assert!(
            bare.ends_with(&format!("{}{}", roots_named(&[DIR]), task_ports())),
            "{bare}"
        );
        // The store gate and the home's write deny are always there.
        assert!(text.contains("(require-not (process-path \"/usr/local/lib/derm/bin/claude\"))"));
        assert!(text.contains(&format!(
            "(deny file-write* (require-all (subpath \"{HOME}\")"
        )));
        // Refused: a write root outside the home, the home itself, its
        // Library; a store that is another harness's; port 0; node.
        for (roots, store, harness, ports, says) in [
            (
                vec!["/private/tmp".to_string()],
                STORE,
                CLAUDE,
                vec![],
                "not inside",
            ),
            (vec![HOME.to_string()], STORE, CLAUDE, vec![], "not inside"),
            (
                vec![format!("{HOME}/Library")],
                STORE,
                CLAUDE,
                vec![],
                "Library",
            ),
            (
                vec![],
                "/private/var/lib/derm/agents/max/signin/codex",
                CLAUDE,
                vec![],
                "not claude-code's store",
            ),
            (vec![], STORE, CLAUDE, vec![0u16], "port 0"),
            (
                vec![],
                STORE,
                "/usr/local/lib/derm/bin/node",
                vec![],
                "harness programs",
            ),
        ] {
            let p = ProfileArgs {
                write_roots: &roots,
                deny_read: &[],
                ports: &ports,
                bridge: None,
            };
            let e = helper_profile("c1", DIR, HOME, store, harness, &p).unwrap_err();
            assert!(e.contains(says), "want {says:?} in {e}");
        }
    }

    #[test]
    fn f1_the_line_names_the_profiles_parts_never_a_profile_text() {
        let a = vec!["-p".to_string()];
        // G2b decision 40 (b) (changed root, recorded): the working folder.
        let roots = vec![format!("{HOME}/projects/{PID}/work")];
        let mut spec = launch(&a, "/usr/local/lib/derm/bin/derm-macos-account", DIR);
        spec.profile = ProfileArgs {
            write_roots: &roots,
            deny_read: &[],
            ports: &[41011],
            bridge: None,
        };
        let v = super::super::helper_argv(&spec, "/Users/p/plan", STORE, false).unwrap();
        assert!(!v.iter().any(|x| x == "--profile"), "{v:?}");
        let end = v.iter().position(|x| x == "--").unwrap();
        let end = end + 1 + v[end + 1..].iter().position(|x| x == "--").unwrap();
        let before = &v[..end];
        assert!(before
            .windows(2)
            .any(|w| w[0] == "--write-root" && w[1] == roots[0]));
        assert!(before
            .windows(2)
            .any(|w| w[0] == "--port" && w[1] == "41011"));
    }

    #[test]
    fn the_logins_environment_is_constants_and_the_sign_ins_names_only() {
        let plan: Vec<(String, String)> = [
            ("HOME", "/Users/p"),
            ("PATH", "/Users/p/bin"),
            ("TERM", "xterm"),
            ("HTTPS_PROXY", "http://u:p@127.0.0.1:4001"),
            ("https_proxy", "http://u:p@127.0.0.1:4001"),
            ("NO_PROXY", ""),
            ("DYLD_INSERT_LIBRARIES", "/Users/p/x.dylib"),
            ("NODE_OPTIONS", "--require /Users/p/x.js"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let env = login_env("derm-max", HOME, STORE, "claude-code", &plan).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("HOME"), Some(HOME));
        assert_eq!(get("USER"), Some("derm-max"));
        assert_eq!(get("PATH"), Some(CHAT_PATH));
        assert_eq!(get("CLAUDE_SECURESTORAGE_CONFIG_DIR"), Some(STORE));
        assert_eq!(get("TERM"), Some("xterm"));
        assert_eq!(get("HTTPS_PROXY"), Some("http://u:p@127.0.0.1:4001"));
        assert_eq!(get("DYLD_INSERT_LIBRARIES"), None);
        assert_eq!(get("NODE_OPTIONS"), None);
        assert_eq!(env.iter().filter(|(n, _)| n == "HOME").count(), 1);
        let codex = "/private/var/lib/derm/agents/max/signin/codex";
        let env = login_env("derm-max", HOME, codex, "codex", &plan).unwrap();
        assert!(env.iter().any(|(n, v)| n == "CODEX_HOME" && v == codex));
        for bad in [
            ("CLAUDE_CODE_OAUTH_TOKEN", "sk-x", "case 286"),
            (PLAN_TOKEN, "c0ffee00c0ffee00", PLAN_TOKEN),
            ("TERM", "a\nb", "newline"),
        ] {
            let mut p = plan.clone();
            p.push((bad.0.to_string(), bad.1.to_string()));
            let e = login_env("derm-max", HOME, STORE, "claude-code", &p).unwrap_err();
            assert!(e.contains(bad.2), "want {:?} in {e}", bad.2);
        }
    }

    // ---- fix round 1 (plans/parallel/auto_A2B_fix1b.md) ----

    /// p3d review 1, R2, and review 2, finding 3: the chat folder is
    /// `<home>/chats/<chat>`; the write roots only it and one
    /// `<home>/projects/<id>/home`.
    #[test]
    fn r2_the_chat_folder_is_chats_chat_and_the_write_roots_only_it_and_one_project_home() {
        // G2b decision 40 (b) and design 2.2 (changed roots, recorded; the
        // project's write root was its home `<id>/home`): its working
        // folder, and beside it Claude Code's config folder.
        let proj = format!("{HOME}/projects/{PID}/work");
        let cfg = format!("{HOME}/projects/{PID}/.claude");
        for roots in [
            vec![],
            vec![DIR.to_string()],
            vec![proj.clone()],
            vec![DIR.to_string(), proj.clone()],
            vec![proj.clone(), proj.clone()],
            vec![proj.clone(), cfg.clone()],
            vec![DIR.to_string(), proj.clone(), cfg.clone(), cfg.clone()],
        ] {
            let p = ProfileArgs {
                write_roots: &roots,
                ..ProfileArgs::default()
            };
            if let Err(e) = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &p) {
                panic!("{roots:?}: {e}");
            }
        }
        for dir in [
            format!("{HOME}/chats"),
            format!("{HOME}/chats/c2"),
            format!("{HOME}/chats/c1/sub"),
            proj.clone(),
            format!("{HOME}/signin/codex"),
            format!("{HOME}/c1"),
        ] {
            let e = helper_profile("c1", &dir, HOME, STORE, CLAUDE, &ProfileArgs::default())
                .unwrap_err();
            assert!(e.contains("chat folder"), "{dir}: {e}");
        }
        for (w, what) in [
            (format!("{HOME}/chats/c2"), "(a) a sibling chat"),
            (format!("{HOME}/chats"), "(b) every chat"),
            (
                format!("{HOME}/projects/fedcba9876543210/work"),
                "(c) a second project",
            ),
            (format!("{HOME}/signin"), "(d) every store"),
            (format!("{HOME}/signin/codex"), "(d) another store"),
            (format!("{HOME}/.claude"), "(e) a dotfile folder"),
            (format!("{HOME}/projects"), "every project"),
            (format!("{HOME}/projects/{PID}"), "a project, not its home"),
            (
                format!("{HOME}/projects/{PID}/home/sub"),
                "inside a project home",
            ),
            (format!("{HOME}/projects/web/home"), "not a project id"),
            // G2b decision 40 (b): the project's HOME is no write root.
            (format!("{HOME}/projects/{PID}/home"), "the project's HOME"),
            (
                format!("{HOME}/projects/{PID}/work/sub"),
                "inside a working folder",
            ),
            (
                format!("{HOME}/projects/fedcba9876543210/.claude"),
                "another project's config folder",
            ),
            (
                format!("{HOME}/projects/{PID}/.claude/shell-snapshots"),
                "inside a config folder",
            ),
        ] {
            let roots = vec![proj.clone(), w.clone()];
            let p = ProfileArgs {
                write_roots: &roots,
                ..ProfileArgs::default()
            };
            let e = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &p).unwrap_err();
            assert!(e.contains("write root"), "{what}: {e}");
        }
    }

    /// p3d review 1, R3: every other sign-in store is closed to the chat's
    /// reads and writes, after every allow; its own keeps its gate.
    #[test]
    fn r3_other_sign_in_stores_are_closed_and_the_chats_own_keeps_its_gate() {
        let text = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &ProfileArgs::default()).unwrap();
        let deny = format!(
            "(deny file-read* file-write* (require-all (subpath \"{HOME}/signin\") (require-not (subpath \"{STORE}\"))))"
        );
        let at = text.find(&deny).unwrap_or_else(|| panic!("{text}"));
        let last_allow = text
            .rfind("(allow file-read*")
            .max(text.rfind("(allow file-write*"))
            .unwrap();
        assert!(at > last_allow, "{text}");
        assert!(text.contains(&format!(
            "(deny file-read* file-write* (require-all (subpath \"{STORE}\") (require-not (process-path \"{CLAUDE}\"))))"
        )));
    }

    /// p3d review 2, finding 1: the denied parents of the chat's own
    /// folders keep their metadata (srt 0.0.81 `macos-sandbox-utils.js:
    /// 660-667`), those three folders alone, after the denies.
    #[test]
    fn r4_the_parents_of_the_chats_own_folders_keep_their_metadata_alone() {
        let text = helper_profile("c1", DIR, HOME, STORE, CLAUDE, &ProfileArgs::default()).unwrap();
        let allow = format!(
            "(allow file-read-metadata (literal \"{HOME}/chats\") (literal \"{HOME}/projects\") (literal \"{HOME}/signin\"))"
        );
        let at = text.find(&allow).unwrap_or_else(|| panic!("{text}"));
        for d in [
            format!("(deny file-read* (require-all (subpath \"{HOME}/chats\")"),
            format!("(deny file-read* (subpath \"{HOME}/projects\"))"),
            format!("(deny file-read* file-write* (require-all (subpath \"{HOME}/signin\")"),
        ] {
            assert!(text.find(&d).is_some_and(|i| i < at), "{d}\n{text}");
        }
        assert!(!text.contains("vnode-type"), "{text}");
        assert_eq!(text.matches("file-read-metadata").count(), 1, "{text}");
    }

    /// The helper's profile applied by `sandbox-exec` on macOS (rust-macos,
    /// as the runner's own user): the chat's own files read, the denied
    /// parents `stat` but do not list, a sibling chat's, another project's
    /// and another store's files are refused (p3d review 2, finding 1;
    /// Seatbelt's reading of the profile, I until this runs).
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_the_helpers_profile_lets_the_chat_stat_its_parents_and_reads_no_sibling() {
        use std::process::Command;
        let base = std::env::temp_dir().join(format!("dprof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let home = std::fs::canonicalize(&base).unwrap().display().to_string();
        let dir = format!("{home}/chats/c1");
        // G2b decision 40 (b) (changed root, recorded; fix round 1: the
        // project's write root was its HOME, which the helper now refuses
        // as a root): the project's working folder. What the test asserts
        // is unchanged: the chat's own files read, its parents stat, no
        // sibling's file read.
        let proj = format!("{home}/projects/{PID}/work");
        let store = format!("{home}/signin/claude-code");
        for d in [
            dir.as_str(),
            &format!("{home}/chats/c2"),
            &proj,
            &format!("{home}/projects/fedcba9876543210/home"),
            &store,
            &format!("{home}/signin/codex"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let files = [
            (format!("{dir}/own"), true),
            (format!("{proj}/own"), true),
            (format!("{home}/chats/c2/token"), false),
            (format!("{home}/projects/fedcba9876543210/home/x"), false),
            (format!("{home}/signin/codex/auth.json"), false),
        ];
        for (f, _) in &files {
            std::fs::write(f, "x").unwrap();
        }
        let roots = vec![proj.clone()];
        let p = ProfileArgs {
            write_roots: &roots,
            ..ProfileArgs::default()
        };
        let profile = helper_profile("c1", &dir, &home, &store, CLAUDE, &p).unwrap();
        let run = |argv: &[&str]| {
            Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&profile)
                .args(argv)
                .output()
                .unwrap()
        };
        let mut bad = Vec::new();
        for (f, ok) in &files {
            let o = run(&["/bin/cat", f]);
            if o.status.success() != *ok {
                bad.push(format!(
                    "cat {f}: {:?} {}",
                    o.status,
                    String::from_utf8_lossy(&o.stderr)
                ));
            }
        }
        for parent in ["chats", "projects", "signin"] {
            let pth = format!("{home}/{parent}");
            let o = run(&["/usr/bin/stat", &pth]);
            if !o.status.success() {
                bad.push(format!(
                    "stat {pth}: {}",
                    String::from_utf8_lossy(&o.stderr)
                ));
            }
            let o = run(&["/bin/ls", &pth]);
            if o.status.success() {
                bad.push(format!("ls {pth} listed it"));
            }
        }
        if std::path::Path::new("/bin/realpath").exists() {
            let o = run(&["/bin/realpath", &proj, &dir]);
            if !o.status.success() {
                bad.push(format!("realpath: {}", String::from_utf8_lossy(&o.stderr)));
            }
        }
        let _ = std::fs::remove_dir_all(&base);
        assert!(bad.is_empty(), "{bad:#?}\n{profile}");
    }

    /// M1 step 11 (B-C16) under the helper's profile, on macOS (rust-macos, as
    /// the runner's own user): the walk up finds the `derm run` above the chat,
    /// outside its sandbox, by the path of its program. The profile allows
    /// process info only `(target same-sandbox)`, and a chat was seen to read
    /// that path all the same (contract C12). Another program there is no chat.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_under_the_helpers_profile_the_walk_finds_the_derm_run_above_it() {
        use derm_core::peer;
        use std::process::Command;
        const THIS: [&str; 4] = [
            "run::user::macos::launch::tests::macos_under_the_helpers_profile_the_walk_finds_the_derm_run_above_it",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ];
        match std::env::var("DERM_WALK_STEP").as_deref() {
            // In `derm run`'s place, outside the sandbox.
            Ok("above") => {
                let st = Command::new("/usr/bin/sandbox-exec")
                    .arg("-p")
                    .arg(std::env::var_os("DERM_WALK_PROFILE").unwrap())
                    .arg(std::env::var_os("DERM_WALK_EXE").unwrap())
                    .args(THIS)
                    .env("DERM_WALK_STEP", "chat")
                    .status()
                    .unwrap();
                std::process::exit(st.code().unwrap_or(99));
            }
            Ok("chat") => {
                let me = std::process::id();
                let path = peer::parent(me).and_then(peer::program);
                println!("WALK path={path:?} found={:?}", peer::derm_run_ancestor(me));
                std::process::exit(0);
            }
            _ => {}
        }
        let base = std::env::temp_dir().join(format!("dwalk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let home = std::fs::canonicalize(&base).unwrap().display().to_string();
        let dir = format!("{home}/chats/c1");
        let store = format!("{home}/signin/claude-code");
        for d in [&dir, &store] {
            std::fs::create_dir_all(d).unwrap();
        }
        let profile =
            helper_profile("c1", &dir, &home, &store, CLAUDE, &ProfileArgs::default()).unwrap();
        let exe = std::env::current_exe().unwrap();
        let mut said = Vec::new();
        for name in ["derm", "other"] {
            let above = base.join(name);
            crate::test_exec::copy_exec(&exe, &above, 0o755);
            let child = Command::new(&above)
                .args(THIS)
                .env("DERM_WALK_STEP", "above")
                .env("DERM_WALK_PROFILE", &profile)
                .env("DERM_WALK_EXE", &exe)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let pid = child.id();
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            // libtest prints "test <name> ... " before the test's own output.
            let line = text.lines().find_map(|l| l.split_once("WALK "));
            let line = line.unwrap_or_else(|| panic!("{name}: {out:?}\n{profile}"));
            said.push((name, pid, line.1.to_string()));
        }
        let _ = std::fs::remove_dir_all(&base);
        let (_, pid, derm) = &said[0];
        assert!(derm.ends_with(&format!("found=Some({pid})")), "{said:?}");
        assert!(said[1].2.ends_with("found=None"), "{said:?}");
    }

    /// G2b PA-4 (design section 3.1; Look out for 2): a chat's zsh reads
    /// `$ZDOTDIR/.zshenv`, else `$HOME/.zshenv`, for every shell, `-c`
    /// included (zsh manual, Startup/Shutdown Files; PR-2), and `HOME` is
    /// the chat's to write. `ZDOTDIR` is a constant: an empty folder of
    /// root's that the installer makes. A plan's own `ZDOTDIR` does not
    /// change it.
    #[test]
    fn g2b_a_zdotdir_is_a_constant_empty_root_folder() {
        let plan: Vec<(String, String)> = vec![("ZDOTDIR".into(), "/Users/p/z".into())];
        for store in [STORE, "/private/var/lib/derm/agents/max/signin/codex"] {
            let env = chat_env(&spec(&plan, store)).unwrap();
            let z: Vec<&str> = env
                .iter()
                .filter(|(n, _)| n == "ZDOTDIR")
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(z, ["/usr/local/lib/derm/zdotdir"], "{env:?}");
        }
    }

    /// G2b PA-16 (design section 3.2; Look out for 5; PR-14, PR-14b, PR-15):
    /// after every allow, only `sandbox-exec` (starting the harness) or the
    /// harness itself (Claude Code's Grep and Glob run its own program as
    /// `rg`) may run the harness program; any other process of the chat may
    /// not, by any route.
    #[test]
    fn g2b_a_the_profile_lets_only_sandbox_exec_or_the_harness_run_it() {
        let codex_store = "/private/var/lib/derm/agents/max/signin/codex";
        let codex = "/usr/local/lib/derm/bin/codex";
        for (store, reader) in [(STORE, CLAUDE), (codex_store, codex)] {
            let text =
                helper_profile("c1", DIR, HOME, store, reader, &ProfileArgs::default()).unwrap();
            let line = format!(
                "(deny process-exec (require-all (literal \"{reader}\") (require-not (process-path \"/usr/bin/sandbox-exec\")) (require-not (process-path \"{reader}\"))))"
            );
            let at = text.find(&line).unwrap_or_else(|| panic!("{text}"));
            let last_allow = [
                "(allow file-read*",
                "(allow file-write*",
                "(allow process-exec",
            ]
            .iter()
            .filter_map(|a| text.rfind(a))
            .max()
            .unwrap();
            assert!(at > last_allow, "{text}");
            assert_eq!(
                text.matches("(deny process-exec (require-all").count(),
                1,
                "{text}"
            );
        }
    }

    /// G2b PA-6 (design section 3.2): a Codex chat writes its own Codex
    /// home `<home>/projects/<id>/codex` beside its project's home, and
    /// after every allow only Codex itself reads, writes or moves it (other
    /// programs may read `shell_snapshots` and `skills`); a chat of another
    /// harness cannot touch it at all. `CODEX_HOME` is that folder.
    #[test]
    fn g2b_b_the_codex_home_gate_is_in_the_profile() {
        // G2b decision 40 (b) (changed roots, recorded; the Codex home sat
        // beside the project's home as a write root): beside its working
        // folder.
        let ph = format!("{HOME}/projects/0123456789abcdef/work");
        let ch = format!("{HOME}/projects/0123456789abcdef/codex");
        let codex = "/usr/local/lib/derm/bin/codex";
        let codex_store = format!("{HOME}/signin/codex");
        let roots = vec![ph.clone(), ch.clone()];
        let text = helper_profile(
            "c1",
            DIR,
            HOME,
            &codex_store,
            codex,
            &ProfileArgs {
                write_roots: &roots,
                ..ProfileArgs::default()
            },
        )
        .unwrap();
        let gate = codex_home_gate(&ch, codex);
        for line in gate.lines() {
            let at = text.find(line).unwrap_or_else(|| panic!("{line}\n{text}"));
            let last_allow = ["(allow file-read*", "(allow file-write*"]
                .iter()
                .filter_map(|a| text.rfind(a))
                .max()
                .unwrap();
            assert!(at > last_allow, "{line}");
        }
        assert!(gate.contains(&format!(
            "(deny file-read* file-write* (require-all (subpath \"{ch}\") (require-not (process-path \"{codex}\")) (require-not (subpath \"{ch}/shell_snapshots\")) (require-not (subpath \"{ch}/skills\"))))"
        )));
        assert!(gate.contains(&format!(
            "(deny file-write-unlink (literal \"{ch}\") (literal \"{HOME}/projects/0123456789abcdef\"))"
        )));
        assert!(
            text.contains(&format!("(allow file-write* (subpath \"{ch}\"))")),
            "{text}"
        );
        // A Claude Code chat of the same project: closed whole.
        let text = helper_profile(
            "c1",
            DIR,
            HOME,
            STORE,
            CLAUDE,
            &ProfileArgs {
                write_roots: std::slice::from_ref(&ph),
                ..ProfileArgs::default()
            },
        )
        .unwrap();
        assert!(
            text.contains(&format!("(deny file-read* file-write* (subpath \"{ch}\"))")),
            "{text}"
        );
        // The write roots: a Codex home only beside its own project's
        // working folder.
        assert_eq!(chat_folder_and_write_roots("c1", DIR, HOME, &roots), Ok(()));
        for bad in [
            vec![ch.clone()],
            vec![
                ph.clone(),
                format!("{HOME}/projects/fedcba9876543210/codex"),
            ],
            vec![
                ph.clone(),
                format!("{HOME}/projects/0123456789abcdef/.codex"),
            ],
        ] {
            assert!(
                chat_folder_and_write_roots("c1", DIR, HOME, &bad).is_err(),
                "{bad:?}"
            );
        }
        // CODEX_HOME, a constant the plan cannot set.
        let plan = vec![("CODEX_HOME".to_string(), "/tmp/x".to_string())];
        let mut sp = spec(&plan, &codex_store);
        sp.codex_home = Some(&ch);
        let env = chat_env(&sp).unwrap();
        let got: Vec<&str> = env
            .iter()
            .filter(|(n, _)| n == "CODEX_HOME")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(got, [ch.as_str()], "{env:?}");
        sp.codex_home = Some("/tmp/x");
        assert!(chat_env(&sp).is_err());
    }
}
