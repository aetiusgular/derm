//! One Landlock domain per chat (accounts build, lane L1; note CB sections
//! 5 and 6; rules case 156).
//!
//! Many chats run as one agent account (one account per subscription), so
//! the uid no longer keeps one chat from another. Landlock does: a process
//! in a domain may ptrace, read `/proc/<pid>/environ` of, signal, or reach
//! the abstract Unix sockets of, only processes in its own domain or a
//! sub-domain of it (kernel docs, "the tracee must be in a sub-domain of the
//! tracer"; scopes since ABI 6). Two chats in sibling domains reach none of
//! that in each other (note CB section 6, run on Linux 6.18, ABI 7).
//!
//! Landlock needs no_new_privs or `CAP_SYS_ADMIN` before
//! `landlock_restrict_self` (kernel docs), and no_new_privs stops `sudo`'s
//! set-user-id bit (rules case 162). So the domain cannot be made by
//! `derm run` before `sudo`: `sudo` starts this module's [`enter_main`] as
//! the account, which restricts itself and then execs the harness. A domain
//! restricts "the thread enforcing it, and its future children" (kernel
//! docs), and survives `execve`.
//!
//! The spec travels in the environment (`DERM_LANDLOCK_SPEC`), never on
//! argv: `/proc/<pid>/cmdline` stays readable across domains (note CB
//! section 6, reading 3). It holds paths only, and is removed before the
//! harness starts.
//!
//! Linux only: `run/user/mod.rs` declares this module for Linux, where
//! agent accounts exist.

use serde::{Deserialize, Serialize};

/// Lane PG (P9): the chat's mount layer by bubblewrap, run as the account
/// before this domain. Declared in `run/mod.rs` since P2 integration
/// (request PG-1); named here so `landlock::mount` still reads.
pub(crate) use crate::run::mount;
pub(crate) mod codex_mcp;
pub(crate) mod netcheck;
pub(crate) mod reprobe;
pub(crate) mod setup;
mod sys;
pub(crate) use sys::RESOLVE_UNIX_ABI;

#[cfg(test)]
pub(crate) mod tests;

/// The variable that carries a [`Spec`] from `derm run` to [`enter_main`].
pub(crate) const SPEC_VAR: &str = "DERM_LANDLOCK_SPEC";
/// The subcommand `sudo` runs as the account (`derm landlock -- <argv>`).
pub(crate) const SUBCOMMAND: &str = "landlock";
/// The first ABI with the signal and abstract-socket scopes (Linux 6.12),
/// and the one every agent account needs (C37 (a)).
pub(crate) const SCOPES_ABI: i64 = 6;

/// What a chat's domain allows. Every path not under one of these is
/// refused every handled right.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Spec {
    pub version: u32,
    /// Read files and list folders.
    pub read: Vec<String>,
    /// Read, list and execute.
    pub exec: Vec<String>,
    /// Every filesystem right.
    pub write: Vec<String>,
    /// Refuse to start when the kernel has no signal and abstract-socket
    /// scopes (ABI 6). `derm run` clears it only on the person's yes.
    pub require_scopes: bool,
    /// Check, as the account and before the domain, that lane L2's table
    /// still refuses the account's own network (`netcheck.rs`; L2's request
    /// to L1, applied by integration). Every chat's spec sets it.
    #[serde(default)]
    pub check_network: bool,
    /// Step P (lane PA): the project folders, sign-in links and gateway
    /// entries the helper makes as the account before the domain
    /// (`setup.rs`; contracts/projects.md section 2.2).
    #[serde(default)]
    pub setup: Option<setup::Setup>,
    /// Step P10's I-1 (lane PA): the network check again every this many
    /// seconds while the chat runs, from a process outside the chat's
    /// domain; 0 checks only at the start (`reprobe.rs`).
    #[serde(default)]
    pub reprobe_secs: u64,
    /// Lane PG (P8's last part): folders where a pathname Unix socket made
    /// outside this domain may be reached (`connect(2)`, a `sendmsg(2)` with
    /// an address), when the kernel has Landlock ABI 9; below it the right
    /// does not exist and nothing here changes. Every other path, `write`'s
    /// shared temporary folders included, keeps its other rights without it.
    #[serde(default)]
    pub unix: Vec<String>,
    /// Lane PG (P9): the chat's mount layer, made by bubblewrap as the
    /// account outside this domain (`run/mount/`). `None`: no layer.
    #[serde(default)]
    pub mount: Option<mount::Layer>,
    /// Set by the mount layer for the stage inside it: every path was checked
    /// and made real outside the layer's user namespace, where root's links
    /// still show root as their owner; inside, a path is opened with no link
    /// followed at any part ([`open_no_links`]), never through [`rule_fd`]'s
    /// owner check, which the namespace would read as "not root's".
    #[serde(default)]
    pub resolved: bool,
    /// F-1 (PG-F2, wave A3): in an account Codex chat with the tool shell,
    /// the stage inside the layer lists Codex's MCP servers (with no TCP)
    /// and starts each stdio one through the tool shell's prefix
    /// (`codex_mcp.rs`). `None`: nothing is listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_mcp: Option<codex_mcp::CodexMcp>,
    /// Set by the mount layer for the stage inside it: the links to root's
    /// programs it makes before the domain ([`mount::link_programs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<mount::Links>,
    /// C47: the Codex home a sign-in command gets, checked as the account
    /// before it starts (`setup::codex_home_refusal`). A chat's is checked by
    /// its setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_home: Option<String>,
    /// SI-1 F3: set for a sign-in command only (`derm agents login`,
    /// `logout`, `status`): its own temporary folder, `<account home>/
    /// signin/.tmp`. As the account and before the domain, `derm landlock`
    /// makes it when it is missing and refuses one that is a link, not a
    /// folder, not the account's or not 0700 (`setup::signin_tmp`); the
    /// command then starts in `/`, not the person's working folder, with
    /// `TMPDIR` and `CLAUDE_CODE_TMPDIR` set to it ([`harness_command`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signin_tmp: Option<String>,
}

/// What [`apply`] put in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Applied {
    /// The kernel's ABI; 0 when it has no Landlock.
    pub abi: i64,
    /// The filesystem rights the domain handles.
    pub fs: u64,
    /// The signal and abstract-socket scopes are on.
    pub scoped: bool,
    /// ABI 9's pathname-socket right is handled (lane PG).
    pub unix: bool,
}

/// What a chat's domain is built from (`derm run`, as the person).
pub(crate) struct ChatPaths<'a> {
    /// The chat's folders: its working folder and every `--folder`.
    pub folders: &'a [String],
    /// The agent account's home: its logins, settings and installs.
    pub account_home: &'a str,
    /// The chat's own bridge folder (`user/bridge.rs`), read-only.
    pub bridge: Option<&'a str>,
    /// The account's `PATH`: each folder is readable and executable, so the
    /// harness runs wherever the account installed it.
    pub path: &'a str,
    pub require_scopes: bool,
}

/// The system's own programs and libraries: read and execute.
const SYSTEM_EXEC: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/snap",
];
/// Read only: configuration, the process and system views, the resolver's
/// stub file (`/etc/resolv.conf` links there on systemd hosts, and Landlock
/// checks the link's target).
const SYSTEM_READ: &[&str] = &["/etc", "/proc", "/sys", "/run/systemd/resolve"];
/// Every right: temporary folders and the devices a terminal program opens.
/// `/tmp`, `/var/tmp`, `/dev/shm` and `/dev/pts` are shared by every chat of
/// the account (one uid): the status doc names it. A project chat keeps
/// `/dev/pts` only when its harness makes terminals ([`makes_ptys`]).
const SYSTEM_WRITE: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
    "/dev/pts",
];

/// The pty devices' folder. Out of a domain, a new pty's slave cannot be
/// opened, by path or by `TIOCGPTPEER` (run on Linux 6.18, ABI 7: both
/// EACCES), while a terminal the chat was handed as an open descriptor keeps
/// working (P5's stopgap, plan 4a; note CC section 4).
pub(crate) const PTS: &str = "/dev/pts";

/// Whether `harness` makes terminals for its tools, so its chat keeps
/// `/dev/pts` (P5's stopgap). Read at the pins: Pi 1.4.0's and 1.6.0's bash
/// tool spawns with pipes (`dist/core/tools/bash.js:63-68`) and the package
/// carries no pty library; Claude Code 2.1.322's Bash tool runs with pipes
/// (`-p`, run, note CD premise 25) and only its background sessions make a
/// pty (`new Bun.Terminal`, binary read), which outlive the chat outside
/// `derm run` and so are refused in an account chat (the lane's reading);
/// Codex 0.167.2 opens a pty for a command that asks for one
/// (`utils/pty` with `portable-pty`, `unified_exec/mod.rs:187`). Every
/// harness not read keeps it.
pub(crate) fn makes_ptys(harness: &str) -> bool {
    !matches!(harness, "pi" | "claude-code")
}

/// What a project chat's domain is built from (lane PA; contracts/
/// projects.md section 2.2's "Domain right" column).
pub(crate) struct ProjectPaths<'a> {
    /// The chat's folders: its working folder and every `--folder`.
    pub folders: &'a [String],
    /// The project's home, temp and runtime folders, and the chat's own
    /// harness's sign-in store folder.
    pub writable: &'a [String],
    pub bridge: Option<&'a str>,
    /// The chat's `PATH` (no home entry).
    pub path: &'a str,
    /// Keep `/dev/pts` in the domain.
    pub pts: bool,
    pub require_scopes: bool,
}

/// The spec for one project chat: the system read-only, its own folders,
/// its project's folders and the temporary folders writable, `/dev/pts`
/// only when its harness makes terminals, its own bridge read-only. Not the
/// account home, so no chat writes what another project's chat runs (AI-1
/// across projects).
pub(crate) fn project_spec(p: &ProjectPaths) -> Spec {
    let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut exec = owned(SYSTEM_EXEC);
    exec.extend(
        p.path
            .split(':')
            .filter(|d| d.starts_with('/'))
            .map(str::to_string),
    );
    let mut read = owned(SYSTEM_READ);
    read.extend(p.bridge.map(str::to_string));
    let mut write: Vec<String> = SYSTEM_WRITE
        .iter()
        .filter(|w| p.pts || **w != PTS)
        .map(|s| s.to_string())
        .collect();
    write.extend(p.writable.iter().cloned());
    write.extend(p.folders.iter().cloned());
    // Lane PG, P8 (call 21): with ABI 9 the chat reaches the pathname
    // sockets of its own project's folders and its own bridge, and no
    // other's; not the sign-in store, which holds none.
    let mut unix: Vec<String> = p
        .folders
        .iter()
        .chain(p.writable.iter().filter(|w| !is_store(w)))
        .cloned()
        .collect();
    unix.extend(p.bridge.map(str::to_string));
    for v in [&mut exec, &mut read, &mut write, &mut unix] {
        v.sort();
        v.dedup();
    }
    Spec {
        version: 1,
        read,
        exec,
        write,
        require_scopes: p.require_scopes,
        check_network: true,
        setup: None,
        reprobe_secs: 0,
        unix,
        mount: None,
        resolved: false,
        codex_mcp: None,
        links: None,
        codex_home: None,
        signin_tmp: None,
    }
}

/// Whether `path` is a sign-in store folder (`<account>/signin/<harness>`,
/// `derm_core::project::layout`).
pub(crate) fn is_store(path: &str) -> bool {
    std::path::Path::new(path)
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == "signin")
}

/// The spec for one chat: the system read-only, its own folders, the account
/// home and the temporary folders writable, its own bridge read-only, and
/// nothing else: not the person's home, not another chat's folders or
/// bridge.
pub(crate) fn chat_spec(p: &ChatPaths) -> Spec {
    let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut exec = owned(SYSTEM_EXEC);
    exec.extend(
        p.path
            .split(':')
            .filter(|d| d.starts_with('/'))
            .map(str::to_string),
    );
    let mut read = owned(SYSTEM_READ);
    read.extend(p.bridge.map(str::to_string));
    let mut write = owned(SYSTEM_WRITE);
    write.push(p.account_home.to_string());
    write.extend(p.folders.iter().cloned());
    let mut unix: Vec<String> = p.folders.to_vec();
    unix.push(p.account_home.to_string());
    unix.extend(p.bridge.map(str::to_string));
    for v in [&mut exec, &mut read, &mut write, &mut unix] {
        v.sort();
        v.dedup();
    }
    Spec {
        version: 1,
        read,
        exec,
        write,
        require_scopes: p.require_scopes,
        check_network: true,
        setup: None,
        reprobe_secs: 0,
        unix,
        mount: None,
        resolved: false,
        codex_mcp: None,
        links: None,
        codex_home: None,
        signin_tmp: None,
    }
}

/// The kernel's Landlock ABI, or 0 when it has none (not built, not in the
/// LSM list, or not Linux).
pub(crate) fn abi() -> i64 {
    sys::abi()
}

/// Refuses a Landlock too old for an agent account ([`SCOPES_ABI`]), in the
/// process that would apply the rules (review U-3).
fn enough(abi: i64) -> Result<(), String> {
    if abi >= SCOPES_ABI {
        Ok(())
    } else if abi < 1 {
        Err("this kernel has no Landlock (not built, or not in the lsm= list)".into())
    } else {
        Err(format!(
            "this kernel's Landlock is ABI {abi}; an agent account needs ABI {SCOPES_ABI} (Linux 6.12)"
        ))
    }
}

/// Puts this thread (and every process it later starts) in a new domain
/// built from `spec`, with no_new_privs set. Best effort per ABI, as the
/// kernel docs' compatibility example does, except where the spec requires
/// what the kernel lacks: then it refuses and changes nothing.
pub(crate) fn apply(spec: &Spec) -> Result<Applied, String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let abi = abi();
    enough(abi)?;
    let scoped = abi >= SCOPES_ABI;
    if spec.require_scopes && !scoped {
        return Err(format!(
            "Landlock ABI {abi} has no signal or abstract-socket scope (ABI {SCOPES_ABI}, Linux 6.12)"
        ));
    }
    let fs = sys::fs_rights(abi);
    let attr = sys::RulesetAttr {
        handled_access_fs: fs,
        handled_access_net: 0,
        scoped: if scoped {
            sys::SCOPE_ABSTRACT_UNIX_SOCKET | sys::SCOPE_SIGNAL
        } else {
            0
        },
    };
    // SAFETY: `attr` lives across the call; the size is the part of it the
    // kernel at this ABI reads.
    let rs = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const sys::RulesetAttr,
            sys::attr_size(abi),
            0u32,
        )
    };
    if rs < 0 {
        return Err(format!(
            "landlock_create_ruleset: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    let ruleset = unsafe { OwnedFd::from_raw_fd(rs as i32) };
    let read = sys::FS_READ_FILE | sys::FS_READ_DIR;
    // Lane PG: ABI 9's socket right only where `unix` names it, never on the
    // shared temporary folders `write` holds: a socket another chat of the
    // account made there is out of reach, one this chat made stays in
    // (`hook_unix_find` clears the access for the same domain).
    let groups: [(&[String], u64); 4] = [
        (&spec.read, read),
        (&spec.exec, read | sys::FS_EXECUTE),
        (&spec.write, fs & !sys::FS_RESOLVE_UNIX),
        (&spec.unix, sys::FS_RESOLVE_UNIX),
    ];
    for (paths, rights) in groups {
        for p in paths {
            if !p.starts_with('/') {
                return Err(format!("{p:?} is not an absolute path"));
            }
            if rights & fs == 0 {
                continue;
            }
            // A path that is not there gets no rule, so it stays refused.
            let opened = if spec.resolved {
                open_no_links(std::path::Path::new(p), p)?
            } else {
                rule_fd(p)?
            };
            let Some(f) = opened else {
                continue;
            };
            let is_dir = f.metadata().map(|m| m.is_dir()).unwrap_or(false);
            let allowed = rights & fs & if is_dir { u64::MAX } else { sys::FS_FILE };
            if allowed == 0 {
                continue;
            }
            let rule = sys::PathBeneathAttr {
                allowed_access: allowed,
                parent_fd: f.as_raw_fd(),
            };
            // SAFETY: `rule` and both descriptors live across the call.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset.as_raw_fd(),
                    sys::RULE_PATH_BENEATH,
                    &rule as *const sys::PathBeneathAttr,
                    0u32,
                )
            };
            if r != 0 {
                return Err(format!(
                    "landlock_add_rule {p}: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    set_no_new_privs()?;
    // SAFETY: a ruleset descriptor and no flags.
    let r = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    if r != 0 {
        return Err(format!(
            "landlock_restrict_self: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Applied {
        abi,
        fs,
        scoped,
        unix: fs & sys::FS_RESOLVE_UNIX != 0,
    })
}

/// The descriptor a rule for `p` is made from, or `None` when `p` is not
/// there (no rule, so it stays refused).
///
/// Review AI-2 (accounts integration, reproduced by the reviewer): a rule
/// opened with links followed covers the link's target, so a chat that
/// replaces a folder of the account's (`~/.local/bin`, a chat folder) with a
/// link to `/run/derm-agent/<uid>` widened the next chat's domain to every
/// chat's bridge and `chat.token`. Every part of `p` that is a link must be
/// root's (merged /usr's `/bin -> usr/bin`; a chat cannot make one), and the
/// real path is then opened one part at a time with
/// `openat(O_PATH | O_NOFOLLOW)`, so a link put there after the check fails
/// the open instead of being followed (BT-5 replaced `openat2`'s
/// `RESOLVE_NO_SYMLINKS`, which the Linux feed records as a write).
pub(crate) fn rule_fd(p: &str) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    let path = Path::new(p);
    let mut at = PathBuf::new();
    for c in path.components() {
        at.push(c);
        match std::fs::symlink_metadata(&at) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", at.display())),
            Ok(m) if m.file_type().is_symlink() && m.uid() != 0 => {
                return Err(format!(
                    "{} is a link that root does not own (uid {}); a chat may have put it there, so its target gets no rule. Remove it, or give the real path",
                    at.display(),
                    m.uid()
                ));
            }
            Ok(_) => {}
        }
    }
    let real = match std::fs::canonicalize(path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{p}: {e}")),
    };
    // BT-5 (P box test): one part at a time with `openat(O_PATH |
    // O_NOFOLLOW)`, which follows no link at any part, as
    // `RESOLVE_NO_SYMLINKS` did; not `openat2`, which the Linux feed records
    // as a write of every rule path (its flags are in a struct the audit
    // record does not show). A link at the last part opens as the link
    // itself under `O_PATH | O_NOFOLLOW` (open(2)), so it is refused by its
    // type; one above it fails `O_DIRECTORY`.
    open_no_links(&real, p)
}

/// `real`, an absolute path, opened one part at a time with `openat(O_PATH |
/// O_NOFOLLOW)` (BT-5): a link at any part fails, never followed; `None`
/// when a part is not there. [`rule_fd`]'s second half, apart so a test can
/// give it a path with a link in it (R3-9, P review 3: `rule_fd` resolves a
/// root-owned link first, by design, so its own test never reached this).
pub(crate) fn open_no_links(
    real: &std::path::Path,
    p: &str,
) -> Result<Option<std::fs::File>, String> {
    use std::os::fd::FromRawFd;
    let refused = |e: std::io::Error| {
        format!(
            "{} (for {p}): {e}; a link may have been put there since it was checked",
            real.display()
        )
    };
    let parts: Vec<_> = real.components().skip(1).collect();
    let root = std::ffi::CString::new("/").expect("no NUL");
    // SAFETY: a constant path; the descriptor is checked below.
    let mut fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(refused(std::io::Error::last_os_error()));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let mut held = unsafe { std::fs::File::from_raw_fd(fd) };
    for (i, c) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let name = std::ffi::CString::new(c.as_os_str().as_encoded_bytes())
            .map_err(|_| format!("{p}: a NUL in the path"))?;
        let dir = if last { 0 } else { libc::O_DIRECTORY };
        // SAFETY: `name` lives across the call; `held` is an open folder.
        fd = unsafe {
            libc::openat(
                std::os::fd::AsRawFd::as_raw_fd(&held),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | dir,
            )
        };
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(refused(e));
        }
        // SAFETY: as above.
        held = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    let m = held.metadata().map_err(refused)?;
    if m.file_type().is_symlink() {
        return Err(refused(std::io::Error::from_raw_os_error(libc::ELOOP)));
    }
    Ok(Some(held))
}

fn set_no_new_privs() -> Result<(), String> {
    // SAFETY: prctl with integer arguments.
    let r = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if r != 0 {
        return Err(format!(
            "PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// `derm landlock -- <program> <args>`: run as the account by `sudo`;
/// reads the spec, restricts itself, execs the program with the spec
/// variable removed. Exit codes: 126 when the domain cannot be made, 127
/// when the program cannot be started, 2 for a usage error.
pub(crate) fn enter_main(args: &[String]) -> u8 {
    // Lane PG, call 1a: the tool shell the layer binds
    // (`derm landlock --tool <spec file> -- <shell> <args>`).
    if let (Some("--tool"), Some(file), Some("--")) = (
        args.first().map(String::as_str),
        args.get(1),
        args.get(2).map(String::as_str),
    ) {
        if args.len() > 3 {
            return mount::tool_main(file, &args[3..]);
        }
    }
    let argv = match args.first().map(String::as_str) {
        Some("--") if args.len() > 1 => &args[1..],
        _ => {
            eprintln!("usage: derm {SUBCOMMAND} -- <program> <args>  (started by derm run as an agent account)");
            return 2;
        }
    };
    let spec = match std::env::var(SPEC_VAR) {
        Ok(text) => match serde_json::from_str::<Spec>(&text) {
            Ok(s) if s.version == 1 => s,
            _ => {
                eprintln!(
                    "derm {SUBCOMMAND}: {SPEC_VAR} is not a version 1 spec; not starting {}",
                    argv[0]
                );
                return 126;
            }
        },
        Err(_) => {
            eprintln!("derm {SUBCOMMAND}: no {SPEC_VAR}; not starting {}", argv[0]);
            return 126;
        }
    };
    enter(&spec, argv)
}

/// Fix round 1, R-1 (b): the network watchdog started by `start`, after
/// the setup made a Pi chat's agent folder; when it does not start, the
/// chat does not either, and the folder goes with it.
pub(crate) fn start_watchdog(
    spec: &Spec,
    start: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    start().inspect_err(|_| {
        if let Err(why) = setup::end(spec.setup.as_ref()) {
            eprintln!(
                "derm {SUBCOMMAND}: {why}; this Pi chat's agent folder stays until it is removed"
            );
        }
    })
}

/// C47: the exit code when [`Spec::codex_home`] stops the start.
fn codex_home_stops(spec: &Spec, argv: &[String]) -> Option<u8> {
    let why = setup::codex_home_refusal(spec.codex_home.as_deref()?).err()?;
    eprintln!("derm {SUBCOMMAND}: {why}; not starting {}", argv[0]);
    Some(126)
}

/// SI-1 F1: what stops a Codex sign-in command ([`Spec::codex_home`] set)
/// before anything else runs: C47's `.env` first, with its own words
/// ([`codex_home_stops`]); then anything in the store the sign-in does not
/// make itself ([`setup::codex_store_refusal`]); then any other process of
/// the account, from `others` ([`other_processes`]), which could write the
/// store after this check ([`setup::account_busy_refusal`]), or a list that
/// cannot be read. A chat's command is not stopped here.
fn sign_in_stops(
    spec: &Spec,
    argv: &[String],
    others: &dyn Fn() -> Result<Vec<u32>, String>,
) -> Option<u8> {
    if let Some(code) = codex_home_stops(spec, argv) {
        return Some(code);
    }
    let home = spec.codex_home.as_deref()?;
    let why = setup::codex_store_refusal(home)
        .and_then(|()| others())
        .and_then(|pids| setup::account_busy_refusal(&pids))
        .err()?;
    eprintln!("derm {SUBCOMMAND}: {why}; not starting {}", argv[0]);
    Some(126)
}

/// Every other process of this account: its pids by real, effective or
/// saved uid (`kinfo::processes_of`, `/proc/<pid>/status`), not this one,
/// and not a zombie, which runs no code. An error when `/proc` cannot be
/// read: the caller refuses.
fn other_processes() -> Result<Vec<u32>, String> {
    // SAFETY: geteuid takes no arguments and cannot fail.
    let me = unsafe { libc::geteuid() };
    let this = std::process::id();
    Ok(derm_core::kinfo::processes_of(me)?
        .into_iter()
        .filter(|o| o.pid != this && !o.zombie)
        .map(|o| o.pid)
        .collect())
}

/// SI-1 F3: for a sign-in command ([`Spec::signin_tmp`] set), its own
/// temporary folder made or checked as the account ([`setup::signin_tmp`]),
/// and the variables that send the harness's temporary files there in place
/// of the `/tmp` every chat of the account shares: `TMPDIR`, and Claude
/// Code's own `CLAUDE_CODE_TMPDIR` (docs/si1_signin_research.md, review
/// L3). Nothing for a chat's command.
fn signin_start(spec: &Spec) -> Result<Vec<(String, String)>, String> {
    let Some(tmp) = &spec.signin_tmp else {
        return Ok(Vec::new());
    };
    setup::signin_tmp(tmp)?;
    Ok(["TMPDIR", "CLAUDE_CODE_TMPDIR"]
        .iter()
        .map(|k| (k.to_string(), tmp.clone()))
        .collect())
}

/// The harness's command: `argv` with `extra` in its environment and the
/// spec variable removed. SI-1 F3: a sign-in command starts in `/`, which
/// only root changes, never in the person's working folder, whose
/// `.claude/settings.json` a chat of the account may have written (`/tmp`,
/// `/var/tmp`, `/dev/shm`); a chat's keeps its own working folder.
fn harness_command(
    spec: &Spec,
    argv: &[String],
    extra: &[(String, String)],
) -> std::process::Command {
    let mut c = std::process::Command::new(&argv[0]);
    c.args(&argv[1..])
        .envs(extra.iter().cloned())
        .env_remove(SPEC_VAR);
    if spec.signin_tmp.is_some() {
        c.current_dir("/");
    }
    c
}

pub(crate) fn enter(spec: &Spec, argv: &[String]) -> u8 {
    use std::os::unix::process::CommandExt;
    if let Some(code) = sign_in_stops(spec, argv, &other_processes) {
        return code;
    }
    let mut extra = match signin_start(spec) {
        Ok(env) => env,
        Err(why) => {
            eprintln!("derm {SUBCOMMAND}: {why}; not starting {}", argv[0]);
            return 126;
        }
    };
    if spec.check_network {
        if let Err(why) = netcheck::check() {
            eprintln!("derm {SUBCOMMAND}: {why}; not starting {}", argv[0]);
            return 126;
        }
    }
    // As the account, before the domain: the project's folders, the
    // sign-in links and the gateway entries (lane PA, step P2).
    if let Some(s) = &spec.setup {
        match setup::make(s) {
            Ok(env) => extra.extend(env),
            Err(why) => {
                eprintln!("derm {SUBCOMMAND}: {why}; not starting {}", argv[0]);
                return 126;
            }
        }
    }
    // The watchdog forks before the domain, so it stays outside it: the
    // chat can neither signal nor trace it (scopes, ABI 6).
    if spec.check_network && spec.reprobe_secs > 0 {
        if let Err(why) = start_watchdog(spec, || {
            reprobe::start(std::time::Duration::from_secs(spec.reprobe_secs))
        }) {
            eprintln!("derm {SUBCOMMAND}: {why}; not starting {}", argv[0]);
            return 126;
        }
    }
    // Lane PG: the layer first, made outside this domain; this process runs
    // `derm landlock` again inside it, which makes the domain.
    if let Some(layer) = &spec.mount {
        return mount::run(spec, layer, argv, &extra);
    }
    let path = crate::run::user::project::PATH;
    let linked = match &spec.links {
        Some(l) => mount::link_programs(l, path),
        None => Ok(()),
    };
    if let Err(why) = linked.and_then(|()| apply(spec).map(drop)) {
        eprintln!("derm {SUBCOMMAND}: {why}; not starting {}", argv[0]);
        return 126;
    }
    if spec.resolved {
        // The stage inside the layer: what bubblewrap's processes ignore is
        // the default again, and no descriptor bubblewrap handed down (its
        // info pipe) reaches the harness; sudo passed none past 2.
        mount::reset_signals();
        // SAFETY: close_range with the CLOEXEC flag marks descriptors only.
        unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
        }
    }
    // F-1 (PG-F2): in the chat's domain, as the account, before the
    // harness: Codex's stdio MCP servers through the tool shell's prefix.
    let routed: Vec<String>;
    let argv = match &spec.codex_mcp {
        Some(m) => {
            // Fix round 2, review RR-2: what a config can choose to keep a
            // server off the tool shell stops the start instead.
            match codex_mcp::route(m, argv, abi()) {
                Ok((a, line)) => {
                    eprintln!("{line}");
                    routed = a;
                    &routed[..]
                }
                Err(why) => {
                    let codex = argv.get(m.program).unwrap_or(&argv[0]);
                    eprintln!("derm {SUBCOMMAND}: {why}; not starting {codex}");
                    return 126;
                }
            }
        }
        None => argv,
    };
    let err = harness_command(spec, argv, &extra).exec();
    eprintln!("derm {SUBCOMMAND}: {}: {err}", argv[0]);
    127
}
