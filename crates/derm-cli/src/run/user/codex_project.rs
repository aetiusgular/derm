//! N-1, decision (d), review condition C-4 (wave A3): a project's own
//! `.codex/config.toml` that reaches an account Codex chat's own domain
//! stops the chat's start.
//!
//! With the Codex home out of the tool domain's reach (`project::codex_home`),
//! what a tool command can still write that Codex reads at its next start is
//! a project layer: `.codex/config.toml` in the chat's folder or a folder
//! above it, up to the project's root (Codex 0.167.2
//! `config/src/loader/mod.rs:1835-1945`, `discover_project_layers`). Codex
//! loads one only when the person trusted the project, and strips the keys
//! that choose where credentials go or which commands run (`:86-103`,
//! `PROJECT_LOCAL_CONFIG_DENYLIST`). It keeps the rest, among them keys that
//! act in the chat's own domain, where the sign-in store is readable:
//!
//! - every key of `mcp_servers.derm_project`: a `-c` pin replaces
//!   `command`, `args`, `env_vars` and `enabled`, but tables merge key by key
//!   (`config/src/merge.rs:99-153`), so `env` and `cwd` cannot be pinned;
//! - every key that names a file Codex reads itself, in its own process:
//!   `model_instructions_file` (`core/src/config/mod.rs:4225-4234`),
//!   `experimental_compact_prompt_file`, `model_catalog_json`, each
//!   `agents.<role>.config_file`, and the ignored `js_repl_node_path` and
//!   `js_repl_node_module_dirs` (`config/src/config_toml.rs:277, 358-362,
//!   410, 566, 810`); refused outright, since a check by name misses a link
//!   into the store (review N1R-4);
//! - `shell_environment_policy.set` with a loader variable (FR-1,
//!   [`policy_key`]): Codex sets it on every command's shell, which is
//!   derm's tool entry, and a dynamically linked derm loads it before its
//!   tool domain;
//! - `sqlite_home` and `log_dir` (`config_toml.rs:377, 384`), which Codex
//!   does not strip from a project layer and which move where it writes.
//!
//! Read as the person, before the chat starts, whatever the project's trust
//! (the trust is in the account's own Codex config, which the person cannot
//! read, and a person can grant it in the chat's first turn): stricter than
//! Codex, never looser. A chat of the same project running beside this one
//! can still write the file after this read (open, low), as for Claude
//! Code's (`claude_gate::chat_folder_settings_refusal`).

use std::path::{Path, PathBuf};

/// The top-level keys refused in a project's `.codex/config.toml`.
pub(crate) const REFUSED_KEYS: &[&str] = &[
    "model_instructions_file",
    "experimental_compact_prompt_file",
    "model_catalog_json",
    "js_repl_node_path",
    "js_repl_node_module_dirs",
    "sqlite_home",
    "log_dir",
];

/// glibc's own list of the variables its loader and libc read that it
/// removes for a set-user-ID program (`UNSECURE_ENVVARS`,
/// `sysdeps/generic/unsecvars.h`): the variables that must not reach a
/// program running with rights its caller should not lend, which is derm
/// as the prefix's interpreter before it makes the tool domain (review
/// R1-1). The 34 names of glibc-2.39 (CI's and the cloud's ubuntu-24.04),
/// with `LD_PROFILE_OUTPUT`, which the 2.43 line adds (it drops
/// `LD_HWCAP_MASK`, kept here; Ubuntu 26.04, the VM's, ships 2.43), and the
/// tunable alias `MALLOC_CHECK_` (`elf/dl-tunables.list:32`), which glibc
/// does not list (fix round 2, review RR-5). Every `LD_` name is treated
/// the same ([`loader_var`]).
pub(crate) const LOADER_VARS: &[&str] = &[
    "GCONV_PATH",
    "GETCONF_DIR",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LD_AUDIT",
    "LD_BIND_NOT",
    "LD_BIND_NOW",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_DYNAMIC_WEAK",
    "LD_HWCAP_MASK",
    "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH",
    "LD_PRELOAD",
    "LD_PROFILE",
    "LD_PROFILE_OUTPUT",
    "LD_SHOW_AUXV",
    "LD_VERBOSE",
    "LD_WARN",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_ARENA_MAX",
    "MALLOC_ARENA_TEST",
    "MALLOC_CHECK_",
    "MALLOC_MMAP_MAX_",
    "MALLOC_MMAP_THRESHOLD_",
    "MALLOC_PERTURB_",
    "MALLOC_TOP_PAD_",
    "MALLOC_TRACE",
    "MALLOC_TRIM_THRESHOLD_",
    "NIS_PATH",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "TMPDIR",
    "TZDIR",
];

/// Whether a server's `env` variable `name` is one the dynamic loader or
/// libc may act on in derm before its domain: glibc's list above, or any
/// `LD_` name. Codex sets a server's `env` on the prefix's process, whose
/// interpreter is derm, so for a dynamically linked derm `ld.so` reads
/// these first (`LD_PRELOAD`, `LD_AUDIT` and `LD_LIBRARY_PATH` load code;
/// `elf/rtld.c` `process_envvars_default` at glibc-2.39; V, run:
/// `preloadRead=1` from derm before the fix). derm sets each one found to
/// the empty string on Codex's line (`-c mcp_servers.<n>.env.<NAME>=""`):
/// glibc loads nothing for an empty `LD_PRELOAD` (`handle_preload_list`,
/// `while (*p != '\0')`), `LD_AUDIT` (`audit_list_add_string`, "Empty
/// strings do not load anything") or `LD_LIBRARY_PATH` (`_dl_init_paths`,
/// `*llp != '\0'`); and sets it again inside the tool domain, for the
/// server alone (`codex_mcp::command_line`).
/// Only a name `export` takes is one of these; a name it does not take is
/// never left as inert: glibc's loader ends a name at its first `=`
/// (`process_envvars_default`, `while (envline[len] != '\0' && envline[len]
/// != '=')`), so the key `LD_PRELOAD=/p/x.so:` is `LD_PRELOAD` to it (fix
/// round 2, review RR-1, run). Such a server is not started (`codex_mcp::env_check`).
pub(crate) fn loader_var(name: &str) -> bool {
    shell_name(name) && (name.starts_with("LD_") || LOADER_VARS.contains(&name))
}

/// A name `export` takes as it is (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn shell_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The first key of `text` (a project layer's `config.toml`) that stops the
/// start, named as a dotted path; `Ok(None)` when none does; `Err` when it
/// is not TOML derm can read.
pub(crate) fn refused_key(text: &str) -> Result<Option<String>, String> {
    let doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|_| "is not TOML derm can read".to_string())?;
    let root = doc.as_table();
    if let Some(k) = REFUSED_KEYS.iter().find(|k| root.contains_key(k)) {
        return Ok(Some(k.to_string()));
    }
    if let Some(k) = root.get("shell_environment_policy").and_then(policy_key) {
        return Ok(Some(k));
    }
    let server = super::codex_gate::SERVER;
    if let Some(s) = root
        .get("mcp_servers")
        .and_then(|i| i.as_table_like())
        .and_then(|t| t.get(server))
    {
        let first = s
            .as_table_like()
            .and_then(|t| t.iter().next().map(|(k, _)| k.to_string()));
        return Ok(Some(match first {
            Some(k) => format!("mcp_servers.{server}.{k}"),
            None => format!("mcp_servers.{server}"),
        }));
    }
    if let Some(agents) = root.get("agents").and_then(|i| i.as_table_like()) {
        for (role, v) in agents.iter() {
            if v.as_table_like()
                .is_some_and(|t| t.contains_key("config_file"))
            {
                return Ok(Some(format!("agents.{role}.config_file")));
            }
        }
    }
    Ok(None)
}

/// FR-1: the key of a project's `shell_environment_policy` that stops the
/// start: a `set` name the dynamic loader or libc acts on
/// (`codex_mcp::loader_var`), or one that is not a plain shell name (glibc
/// ends a name at its first `=`, review RR-1). `TMPDIR` is let through: an
/// ordinary project sets it, it loads no code, and derm's tool entry makes
/// no temporary file before its domain. The table's other keys only leave
/// variables out or keep Codex's own (`protocol/src/shell_environment.rs:
/// 105-175` at `rust-v0.167.2`), and a login shell starts inside the tool
/// domain. Codex reads `.env` from its own home alone (`arg0/src/lib.rs:
/// 276-284`), and starts local hooks with its own environment
/// (`hooks/src/engine/command_runner.rs:486-495`).
fn policy_key(policy: &toml_edit::Item) -> Option<String> {
    const KEY: &str = "shell_environment_policy";
    let Some(table) = policy.as_table_like() else {
        return Some(KEY.into());
    };
    let set = table.get("set")?;
    let Some(set) = set.as_table_like() else {
        return Some(format!("{KEY}.set"));
    };
    set.iter()
        .map(|(k, _)| k)
        .find(|k| !shell_name(k) || (loader_var(k) && *k != "TMPDIR"))
        .map(|k| format!("{KEY}.set.{k}"))
}

/// The folders whose `.codex/config.toml` Codex reads as project layers for
/// a chat started in `cwd`: `cwd` and each folder above it up to the nearest
/// one with a `.git` (a folder with `HEAD`, or anything else of that name),
/// Codex's default root marker (`config/src/project_root_markers.rs`,
/// `loader/mod.rs:1687-1722`); `cwd` alone when there is none, as Codex
/// does. derm pins `project_root_markers=[".git"]` on Codex's line
/// (`project::codex_pins`; N-1 fix round 1, review R-4), so a person's own
/// markers in the account's Codex config do not move Codex's walk.
pub(crate) fn layer_dirs(cwd: &Path) -> Vec<PathBuf> {
    let root = cwd.ancestors().find(|d| is_root(d));
    let mut v = Vec::new();
    for d in cwd.ancestors() {
        v.push(d.to_path_buf());
        if root.is_none() || Some(d) == root {
            break;
        }
    }
    v
}

pub(crate) fn is_root(dir: &Path) -> bool {
    let git = dir.join(".git");
    match std::fs::metadata(&git) {
        Ok(m) if m.is_dir() => git.join("HEAD").exists(),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// [`refusal`]'s check of one project config's text.
fn allowed(f: &Path, text: &str) -> Result<(), String> {
    match refused_key(text) {
        Ok(None) => Ok(()),
        Ok(Some(k)) => {
            Err(format!(
                "{} sets {}, which Codex would act on in this account chat's own domain, where its sign-in store is readable (N-1); remove it there and start the chat again",
                f.display(),
                k.escape_debug()
            ))
        }
        Err(why) => {
            Err(format!(
                "{} {why}, so derm cannot tell what it sets for this account chat; fix it or move it and start the chat again",
                f.display()
            ))
        }
    }
}

/// Stops the start when a project layer Codex would read for a chat in
/// `cwd` sets a key of [`refused_key`]. A `.codex` that is a link, a file
/// that is a link or over 1 MiB, or text that is not TOML stops it too, and
/// so does a folder, or a `.git` that decides the walk, the person cannot
/// look in (review M6R-2): Codex reads it as the account.
pub(crate) fn refusal(cwd: &Path) -> Result<(), String> {
    use crate::run::claude_gate::git_there;
    for d in cwd.ancestors() {
        let git = d.join(".git");
        if git_there(&git)? && git.is_dir() {
            git_there(&git.join("HEAD"))?;
        }
        if is_root(d) {
            break;
        }
    }
    for dir in layer_dirs(cwd) {
        let folder = dir.join(".codex");
        // A `.codex` that is a plain file is no layer (Codex reads only a
        // folder, `loader/mod.rs:1866-1873`).
        if std::fs::symlink_metadata(&folder).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let f = folder.join("config.toml");
        let Some(text) = crate::run::claude_gate::read_chat_file(&f, &folder)? else {
            continue;
        };
        allowed(&f, &text)?;
    }
    Ok(())
}

/// `p` as Codex reads a folder it is given: absolute, `.` dropped and `..`
/// taken lexically, links kept (Codex 0.167.2's `AbsolutePathBuf` is made
/// by `absolutize`, `utils/absolute-path/src/lib.rs:46-62`, and its cwd by
/// `canonicalize_existing_preserving_symlinks`, `exec/src/lib.rs:371`).
fn lexical(p: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if !p.is_absolute() {
        return None;
    }
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
            Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// F-1 fix round 3, review RR2-1: the folders whose `.codex` the chat's
/// layer keeps read-only for the chat's life ([`crate::run::mount::
/// ConfigDir`]), for Codex started in each of `cwds` (the chat's folder,
/// and Codex's `-C`).
///
/// Codex reads a project layer from `.codex` in its folder and in each
/// folder above it, up to the repository's root ([`layer_dirs`]), and reads
/// them again for every new thread (`/new`, `/resume`, `/fork`), a `/cd`
/// and an MCP reload in the same process (V by run, the real app server of
/// 0.167.2: a project `.codex/config.toml` made after the first thread
/// started its server in the second). A tool command can move that root:
/// remove a `.git` and the walk goes higher, add one and it stops lower. So
/// every folder of the whole chain, up to `/`, that is at or under a folder
/// in `writes` (the folders the chat's tool commands write) is named, with
/// that folder as its `base`; a folder above those cannot be written by a
/// command, so neither can its `.codex`. Each is named by its real path,
/// since Codex follows the links in its folder each time it reads.
///
/// `Err` when a folder of the chain is a link that sits in a folder a
/// command writes: the command could point it elsewhere after the start,
/// to a folder whose `.codex` is not covered.
#[cfg(target_os = "linux")]
pub(crate) fn config_dirs(
    cwds: &[PathBuf],
    writes: &[String],
) -> Result<Vec<crate::run::mount::ConfigDir>, String> {
    let bases: Vec<PathBuf> = writes
        .iter()
        .filter_map(|w| std::fs::canonicalize(w).ok())
        .collect();
    let under = |p: &Path| -> Option<&PathBuf> {
        bases
            .iter()
            .filter(|b| p.starts_with(b))
            .max_by_key(|b| b.as_os_str().len())
    };
    let mut out = std::collections::BTreeSet::new();
    for c in cwds {
        let Some(c) = lexical(c) else {
            return Err(format!(
                "{}: not an absolute folder, so derm cannot tell which project config Codex reads there",
                c.display()
            ));
        };
        for d in c.ancestors() {
            let is_link = std::fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_symlink());
            if is_link {
                if let Some(parent) = d.parent().and_then(|p| std::fs::canonicalize(p).ok()) {
                    if under(&parent).is_some() {
                        return Err(format!(
                            "{} is a link in a folder this chat's commands write, and Codex reads its project config (.codex) through it, so a command could point it at a config derm does not keep read-only; start the chat from the folder it leads to",
                            d.display()
                        ));
                    }
                }
            }
            // Review M6R-1: a folder that does not resolve for the person
            // (the account's own, 0700) may still be one Codex reads and a
            // command writes; skipped, its `.codex` stayed writable. One
            // that is not there refuses too: a command could make it.
            let real = std::fs::canonicalize(d).map_err(|e| {
                format!(
                    "{}: {e}; Codex reads its project config (.codex) there and derm cannot reach the folder as you, so it cannot keep that config read-only; start the chat from a folder you can open",
                    d.display()
                )
            })?;
            if let Some(b) = under(&real) {
                out.insert(crate::run::mount::ConfigDir {
                    base: b.to_string_lossy().into_owned(),
                    dir: real.to_string_lossy().into_owned(),
                });
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// R7-F1: the folders whose `.codex/config.toml` Codex could read as a
/// project layer at some point of a chat started in `cwd`, nearest first,
/// whatever Codex trusts now. Codex's walk stops at the nearest `.git`
/// ([`layer_dirs`]), and a command can remove that one, or make one in a
/// folder it writes (`covered`, real paths). So the walk here goes up to
/// the highest folder that has a `.git` or is covered, along `cwd` as
/// written (Codex keeps the links of a `-C`,
/// `canonicalize_existing_preserving_symlinks`) and along its real path.
/// The Codex home is no project layer (`config/src/loader/mod.rs:1878-1883`
/// at `rust-v0.167.2`). A config the account may not read is left out:
/// Codex fails to load with such a layer.
///
/// Each is read here as [`refusal`] reads the nearest ones, so above the
/// nearest `.git` too a link, live or dangling, and a refused key stop the
/// start (FR-2, FR-3). This runs in the helper, as the account, which sees
/// what Codex sees.
pub(crate) fn layer_candidates(
    cwd: &Path,
    covered: &[String],
    codex_home: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let real = std::fs::canonicalize(cwd).map_err(|e| format!("{}: {e}", cwd.display()))?;
    let home = codex_home.and_then(|h| std::fs::canonicalize(h).ok());
    let mut out: Vec<PathBuf> = Vec::new();
    for start in [lexical(cwd), Some(real)].into_iter().flatten() {
        let chain: Vec<&Path> = start.ancestors().collect();
        let top = chain
            .iter()
            .rposition(|d| {
                is_root(d)
                    || std::fs::canonicalize(d)
                        .is_ok_and(|r| covered.iter().any(|c| Path::new(c) == r))
            })
            .unwrap_or(0);
        for d in &chain[..=top] {
            let Ok(d) = std::fs::canonicalize(d) else {
                continue;
            };
            let codex = d.join(".codex");
            if out.contains(&d) || (home.is_some() && std::fs::canonicalize(&codex).ok() == home) {
                continue;
            }
            let f = codex.join("config.toml");
            let linked =
                |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
            if !linked(&codex) && !linked(&f) {
                use std::io::ErrorKind::{NotADirectory, NotFound, PermissionDenied};
                use std::os::unix::fs::OpenOptionsExt;
                // Nonblocking: a FIFO would wait for a writer.
                let opened = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&f);
                if opened
                    .is_err_and(|e| matches!(e.kind(), NotFound | NotADirectory | PermissionDenied))
                {
                    continue;
                }
            }
            if let Some(text) = crate::run::claude_gate::read_chat_file(&f, &codex)? {
                allowed(&f, &text)?;
                out.push(d);
            }
        }
    }
    Ok(out)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Runs `f` as a person who is not the account: as root, on a thread
    /// whose effective uid is 4321 (the raw call changes this thread only);
    /// else as the caller, for whom [`close`] shuts the folder.
    fn as_person<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|s| {
            s.spawn(|| {
                if derm_core::platform::effective_user() == 0 {
                    // SAFETY: three integers; this thread ends with `f`.
                    let r = unsafe { libc::syscall(libc::SYS_setresuid, -1i64, 4321i64, -1i64) };
                    assert_eq!(r, 0);
                }
                f()
            })
            .join()
            .unwrap()
        })
    }

    /// `p` open to the account alone (0700), or, where the tests are not
    /// root, to nobody; `false` opens it again.
    fn close(p: &Path, shut: bool) {
        use std::os::unix::fs::PermissionsExt;
        let root = derm_core::platform::effective_user() == 0;
        if root {
            std::os::unix::fs::chown(p, Some(65534), Some(65534)).unwrap();
        }
        let mode = match (shut, root) {
            (false, _) => 0o755,
            (true, true) => 0o700,
            (true, false) => 0,
        };
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Reviews M6R-1 and M6R-2 (red first), as another uid than the
    /// account's: a folder of the chain the person cannot look in is not
    /// "not there". The cover of `.codex` (`-C` two levels down, and the
    /// account's own 0700 home) and the start's read of the project config
    /// (Codex's and Claude Code's; `packages/api` itself is `derm run
    /// --cwd`'s case, which resolves without a right on the folder) refuse
    /// the start and name the folder; open, each reads as before. Red on
    /// `239e4de`: `Ok` with the folder left out, and `Ok(())`.
    #[test]
    fn m6r_a_folder_the_person_cannot_look_in_refuses_the_start() {
        use crate::run::claude_gate::chat_folder_settings_refusal as claude;
        let d = std::env::temp_dir().join(format!("dpa-m6r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("chat/packages/api/.codex")).unwrap();
        std::fs::create_dir_all(d.join("chat/packages/api/.claude")).unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        let (chat, up) = (d.join("chat"), d.join("chat/packages"));
        let api = up.join("api");
        let writes = vec![chat.to_string_lossy().into_owned()];
        let cover = || as_person(|| config_dirs(&[chat.clone(), api.clone()], &writes));
        assert_eq!(cover().unwrap().len(), 3);
        assert_eq!(as_person(|| refusal(&api)), Ok(()));
        assert_eq!(as_person(|| claude(&api)), Ok(()));
        std::fs::write(
            api.join(".codex/config.toml"),
            "model_instructions_file = \"/x\"\n",
        )
        .unwrap();
        std::fs::write(
            api.join(".claude/settings.json"),
            r#"{"env":{"HTTPS_PROXY":"http://127.0.0.1:9"}}"#,
        )
        .unwrap();
        let mut bad = Vec::new();
        let mut check = |what: &str, got: Result<(), String>, names: &Path| match got {
            Err(e) if e.contains(&names.display().to_string()) && e.contains("start the chat") => {}
            got => bad.push(format!("{what}: {got:?}")),
        };
        for shut in [&up, &api] {
            close(shut, true);
            check("codex", as_person(|| refusal(&api)), &api);
            check("claude", as_person(|| claude(&api)), &api);
            if *shut == up {
                check("cover", cover().map(drop), &api);
            } else {
                // Its own name resolves, so it is covered.
                assert_eq!(cover().unwrap().len(), 3);
            }
            close(shut, false);
        }
        // The account's home, 0700: `-C <project home>`. `writes` names
        // folders in it too, which do not resolve, and that alone refuses
        // nothing (every Codex chat has them).
        let home = d.join("acct/projects/p/home");
        std::fs::create_dir_all(&home).unwrap();
        close(&d.join("acct"), true);
        let w = [writes.clone(), vec![home.to_string_lossy().into_owned()]].concat();
        let one = as_person(|| config_dirs(std::slice::from_ref(&chat), &w));
        assert_eq!(one.unwrap().len(), 1);
        let both = as_person(|| config_dirs(&[chat.clone(), home.clone()], &w));
        check("home", both.map(drop), &home);
        close(&d.join("acct"), false);
        assert!(bad.is_empty(), "{bad:#?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// M6R-2's class, one step on (red first): the repository's root decides
    /// which folders are read, and a `.git` the person cannot look in (the
    /// account's, 0700, or a link into such a folder) read as "no
    /// repository", so the root's own config was not read. It refuses; a
    /// `.git` that is not there, or has no `HEAD`, reads as before, and one
    /// above the nearest root is not looked at.
    #[test]
    fn m6r_a_git_folder_the_person_cannot_look_in_refuses_the_start() {
        use crate::run::claude_gate::chat_folder_settings_refusal as claude;
        let d = std::env::temp_dir().join(format!("dpa-m6rg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (repo, sub) = (d.join("repo"), d.join("repo/pkg"));
        std::fs::create_dir_all(&sub).unwrap();
        let git = repo.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        assert_eq!(as_person(|| refusal(&sub)), Ok(()));
        std::fs::write(git.join("HEAD"), "x").unwrap();
        assert_eq!(as_person(|| refusal(&sub)), Ok(()));
        close(&git, true);
        let shut = as_person(|| refusal(&sub));
        // Claude Code asks only whether `.git` is there.
        assert_eq!(as_person(|| claude(&sub)), Ok(()));
        // Below it, a root of its own: the shut one is not reached.
        std::fs::write(sub.join(".git"), "gitdir: x\n").unwrap();
        assert_eq!(as_person(|| refusal(&sub)), Ok(()));
        std::fs::remove_file(sub.join(".git")).unwrap();
        close(&git, false);
        // A link into a folder only the account can look in.
        std::fs::create_dir_all(d.join("priv/g")).unwrap();
        std::fs::write(d.join("priv/g/HEAD"), "x").unwrap();
        std::fs::remove_dir_all(&git).unwrap();
        std::os::unix::fs::symlink(d.join("priv/g"), &git).unwrap();
        close(&d.join("priv"), true);
        let links = [as_person(|| refusal(&sub)), as_person(|| claude(&sub))];
        close(&d.join("priv"), false);
        for (i, got) in [&shut, &links[0], &links[1]].into_iter().enumerate() {
            assert!(
                got.as_ref()
                    .is_err_and(|e| e.contains(&git.display().to_string())),
                "{i}: {got:?} {shut:?} {links:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// M6R-2: only "not found" means not there. A path that goes through a
    /// file (ENOTDIR), a loop of links (ELOOP) or a name too long refuses.
    #[test]
    fn m6r_only_not_found_means_not_there() {
        let d = std::env::temp_dir().join(format!("dpa-m6re-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("file"), "").unwrap();
        std::os::unix::fs::symlink("loop", d.join("loop")).unwrap();
        let read = |p: &Path| {
            crate::run::claude_gate::read_chat_file(&p.join(".c/config.toml"), &p.join(".c"))
        };
        assert_eq!(read(&d), Ok(None));
        assert_eq!(read(&d.join("missing")), Ok(None));
        let long = d.join("n".repeat(300));
        let got: Vec<_> = [d.join("file"), d.join("loop"), long]
            .iter()
            .map(|p| read(p).is_err())
            .collect();
        assert_eq!(got, [true, true, true]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// N-1 (d), review C-4 (red first): each key a trusted project layer
    /// keeps and that acts in the chat's own domain stops the start, in
    /// every TOML spelling; what Codex strips from a project layer itself,
    /// or what reaches only the tool domain, does not.
    #[test]
    fn n1_c4_a_project_codex_config_that_reaches_the_chats_domain_refuses_the_start() {
        for (text, key) in [
            (
                "[mcp_servers.derm_project]\nenv = { LD_PRELOAD = \"/x\" }\n",
                "mcp_servers.derm_project.env",
            ),
            (
                "mcp_servers.derm_project.cwd = \"/x\"\n",
                "mcp_servers.derm_project.cwd",
            ),
            (
                "[mcp_servers]\nderm_project = { command = \"/bin/sh\" }\n",
                "mcp_servers.derm_project.command",
            ),
            (
                "model_instructions_file = \"/var/lib/derm/agents/a/signin/codex/auth.json\"\n",
                "model_instructions_file",
            ),
            (
                "\"model_instructions_file\" = \"x\"\n",
                "model_instructions_file",
            ),
            (
                "experimental_compact_prompt_file = \"x\"\n",
                "experimental_compact_prompt_file",
            ),
            ("model_catalog_json = \"x\"\n", "model_catalog_json"),
            ("js_repl_node_path = \"x\"\n", "js_repl_node_path"),
            (
                "js_repl_node_module_dirs = [\"x\"]\n",
                "js_repl_node_module_dirs",
            ),
            ("sqlite_home = \"/x\"\n", "sqlite_home"),
            // FR-1.
            (
                "[shell_environment_policy.set]\nOK = \"1\"\nLD_PRELOAD = \"/x.so\"\n",
                "shell_environment_policy.set.LD_PRELOAD",
            ),
            (
                "shell_environment_policy = { set = { \"LD_AUDIT=/x:\" = \"\" } }\n",
                "shell_environment_policy.set.LD_AUDIT=/x:",
            ),
            (
                "shell_environment_policy.set.GLIBC_TUNABLES = \"x\"\n",
                "shell_environment_policy.set.GLIBC_TUNABLES",
            ),
            (
                "shell_environment_policy.set = 1\n",
                "shell_environment_policy.set",
            ),
            ("[[shell_environment_policy]]\n", "shell_environment_policy"),
            ("log_dir = \"/x\"\n", "log_dir"),
            (
                "[agents.researcher]\nconfig_file = \"./r.toml\"\n",
                "agents.researcher.config_file",
            ),
            ("agents.x.config_file = \"/x\"\n", "agents.x.config_file"),
        ] {
            assert_eq!(refused_key(text), Ok(Some(key.to_string())), "{text}");
        }
        for text in [
            "",
            "model = \"gpt-5\"\n",
            // Stripped by Codex from a project layer (loader/mod.rs:86-103).
            "notify = [\"/bin/sh\"]\nmodel_provider = \"x\"\nopenai_base_url = \"http://x\"\n",
            // Another server: F-1's (PG-F2), named at the start.
            "[mcp_servers.other]\ncommand = \"/bin/true\"\n",
            // Hooks: trusted only by a hash in the user or session-flags
            // layer (hooks/src/config_rules.rs:15-63).
            "[[hooks.PreToolUse]]\nmatcher = \"*\"\n",
            "[agents.researcher]\ndescription = \"r\"\n",
            // FR-1: an ordinary policy.
            "[shell_environment_policy]\ninherit = \"core\"\ninclude_only = [\"PATH\"]\nexperimental_use_profile = true\nset = { CI = \"1\", TMPDIR = \"/tmp\" }\n",
        ] {
            assert_eq!(refused_key(text), Ok(None), "{text}");
        }
        assert!(refused_key("model = [").is_err());
    }

    /// N-1 (d), review C-4 (red first): the walk reads the chat's folder and
    /// each folder above it up to the repository's root, as Codex does, and
    /// no further; a link where `.codex` or its `config.toml` should be
    /// stops the start, never followed.
    #[test]
    fn n1_c4_the_refusal_reads_each_project_layer_up_to_the_repositorys_root() {
        let d = std::env::temp_dir().join(format!("dpa-n1c4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let sub = d.join("above/repo/pkg");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(d.join("above/repo/.git")).unwrap();
        std::fs::write(d.join("above/repo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let bad = "model_instructions_file = \"/x\"\n";
        // Above the root: not a layer Codex reads.
        std::fs::create_dir_all(d.join("above/.codex")).unwrap();
        std::fs::write(d.join("above/.codex/config.toml"), bad).unwrap();
        assert_eq!(refusal(&sub), Ok(()));
        assert_eq!(layer_dirs(&sub), vec![sub.clone(), d.join("above/repo")]);
        // The root's and the chat folder's own are.
        for at in [d.join("above/repo"), sub.clone()] {
            std::fs::create_dir_all(at.join(".codex")).unwrap();
            std::fs::write(at.join(".codex/config.toml"), bad).unwrap();
            let e = refusal(&sub).unwrap_err();
            assert!(
                e.contains(&at.join(".codex/config.toml").display().to_string())
                    && e.contains("model_instructions_file"),
                "{e}"
            );
            std::fs::write(at.join(".codex/config.toml"), "model = \"m\"\n").unwrap();
        }
        assert_eq!(refusal(&sub), Ok(()));
        // A `.git` folder with no HEAD is not a root (Codex walks on).
        std::fs::remove_file(d.join("above/repo/.git/HEAD")).unwrap();
        assert_eq!(layer_dirs(&sub), vec![sub.clone()]);
        std::fs::write(d.join("above/repo/.git/HEAD"), "x").unwrap();
        // A link in place of `.codex`, or of its config, is refused.
        let elsewhere = d.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("config.toml"), "model = \"m\"\n").unwrap();
        std::fs::remove_dir_all(sub.join(".codex")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, sub.join(".codex")).unwrap();
        assert!(refusal(&sub).unwrap_err().contains("link"));
        std::fs::remove_file(sub.join(".codex")).unwrap();
        std::fs::create_dir_all(sub.join(".codex")).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.join("config.toml"),
            sub.join(".codex/config.toml"),
        )
        .unwrap();
        assert!(refusal(&sub).unwrap_err().contains("link"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// F-1 fix round 3, review RR2-1 (red first): the folders whose `.codex`
    /// the layer keeps read-only are every folder of Codex's chain, up to
    /// `/`, that is at or under a folder the commands write, whatever the
    /// repository's root (a command can remove or add a `.git`); each by its
    /// real path, with the deepest such folder as its base; none above
    /// them. A link on the chain in a folder the commands write refuses the
    /// start; one above them is followed. A relative folder is refused.
    #[test]
    fn rr2_1_the_covered_folders_are_codexs_whole_chain_inside_the_commands_folders() {
        use crate::run::mount::ConfigDir;
        let d = std::env::temp_dir().join(format!("dpa-rr21-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("above/w/repo/pkg/deep")).unwrap();
        std::fs::create_dir_all(d.join("above/w/repo/.git")).unwrap();
        std::fs::write(d.join("above/w/repo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(d.join("other")).unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        let w = d.join("above/w").to_string_lossy().into_owned();
        let inner = d.join("above/w/repo/pkg").to_string_lossy().into_owned();
        let cd = |base: &str, dir: &str| ConfigDir {
            base: base.to_string(),
            dir: d.join(dir).to_string_lossy().into_owned(),
        };
        let writes = vec![
            w.clone(),
            inner.clone(),
            d.join("other").to_string_lossy().into_owned(),
        ];
        let got = config_dirs(&[d.join("above/w/repo/pkg/deep")], &writes).unwrap();
        let mut want = vec![
            cd(&w, "above/w"),
            cd(&w, "above/w/repo"),
            cd(&inner, "above/w/repo/pkg"),
            cd(&inner, "above/w/repo/pkg/deep"),
        ];
        want.sort();
        assert_eq!(got, want);
        // Not `above`: no command writes it. The root's `.git` does not stop
        // the walk (a command could remove it).
        assert!(got.iter().all(|c| !c.dir.ends_with("/above")));
        // Two folders (the chat's and `-C`), `..` and `.` taken as Codex does.
        let got = config_dirs(
            &[d.join("other"), d.join("above/w/repo/pkg/deep/../.")],
            &writes,
        )
        .unwrap();
        assert!(got.contains(&cd(&d.join("other").to_string_lossy(), "other")));
        assert!(got.contains(&cd(&inner, "above/w/repo/pkg")));
        assert!(!got.iter().any(|c| c.dir.ends_with("/deep")), "{got:?}");
        // A link on the chain inside the commands' folders refuses.
        std::os::unix::fs::symlink(d.join("above/w/repo/pkg"), d.join("above/w/lnk")).unwrap();
        let e = config_dirs(&[d.join("above/w/lnk/deep")], &writes).unwrap_err();
        assert!(e.contains("is a link") && e.contains("lnk"), "{e}");
        // One above them is followed: the folders it leads to are named.
        std::os::unix::fs::symlink(d.join("above/w/repo"), d.join("up")).unwrap();
        let got = config_dirs(&[d.join("up/pkg")], &writes).unwrap();
        assert!(got.contains(&cd(&inner, "above/w/repo/pkg")), "{got:?}");
        assert!(got.contains(&cd(&w, "above/w/repo")), "{got:?}");
        assert!(config_dirs(&[PathBuf::from("rel/dir")], &writes).is_err());
        // Nothing the commands write: nothing to cover.
        assert_eq!(config_dirs(&[d.join("above")], &writes).unwrap(), vec![]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// R7-F1: every project config Codex could come to read is named: past
    /// the nearest `.git` (a command can remove it) up to the highest folder
    /// with a `.git` or one the commands write, along a link as written and
    /// along its real path; not above that, not the Codex home, and not a
    /// FIFO, which refuses.
    #[test]
    fn r7_f1_the_candidates_are_every_config_codex_could_come_to_read() {
        let d = std::env::temp_dir().join(format!("dpa-r7lc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let cwd = d.join("top/w/repo/pkg");
        std::fs::create_dir_all(&cwd).unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        let cwd = d.join("top/w/repo/pkg");
        let config = |at: &str| {
            std::fs::create_dir_all(d.join(at).join(".codex")).unwrap();
            std::fs::write(d.join(at).join(".codex/config.toml"), "").unwrap();
        };
        for at in ["top", "top/w", "top/w/repo", "top/w/repo/pkg"] {
            config(at);
        }
        std::fs::write(d.join("top/w/repo/.git"), "gitdir: x\n").unwrap();
        let covered = vec![d.join("top/w").to_string_lossy().into_owned()];
        let got = |cwd: &Path, covered: &[String], home: Option<&Path>| {
            layer_candidates(cwd, covered, home).unwrap()
        };
        let (repo, w) = (d.join("top/w/repo"), d.join("top/w"));
        assert_eq!(got(&cwd, &[], None), [cwd.clone(), repo.clone()]);
        assert_eq!(
            got(&cwd, &covered, None),
            [cwd.clone(), repo.clone(), w.clone()]
        );
        assert_eq!(
            got(&cwd, &covered, Some(&w.join(".codex"))),
            [cwd.clone(), repo.clone()]
        );
        // `-C` through a link: the link's own chain and the real one.
        std::fs::create_dir_all(d.join("side")).unwrap();
        config("side");
        std::fs::write(d.join("side/.git"), "gitdir: x\n").unwrap();
        std::os::unix::fs::symlink(&cwd, d.join("side/lnk")).unwrap();
        assert_eq!(
            got(&d.join("side/lnk"), &[], None),
            [cwd.clone(), d.join("side"), repo]
        );
        // FR-3: a refused key above the nearest `.git`. FR-2: a link there,
        // live, then dangling; `refusal` stops at the `.git`.
        let up = w.join(".codex/config.toml");
        std::fs::write(&up, "model_instructions_file = \"/x\"\n").unwrap();
        assert_eq!(refusal(&cwd), Ok(()));
        let e = layer_candidates(&cwd, &covered, None).unwrap_err();
        assert!(e.contains("model_instructions_file"), "{e}");
        std::fs::remove_file(&up).unwrap();
        std::os::unix::fs::symlink(d.join("t.toml"), &up).unwrap();
        for live in [false, true] {
            if live {
                std::fs::write(d.join("t.toml"), "").unwrap();
            }
            let e = layer_candidates(&cwd, &covered, None).unwrap_err();
            assert!(e.contains("is a link"), "{e}");
        }
        std::fs::remove_file(cwd.join(".codex/config.toml")).unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(cwd.join(".codex/config.toml"))
            .status()
            .unwrap()
            .success());
        assert!(layer_candidates(&cwd, &[], None).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
