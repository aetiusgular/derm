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
//!   write right to: a script `bash`, its spec, and a marker, each a
//!   read-only bind of data the helper wrote (`--ro-bind-data`).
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
/// transport/mod.rs:56-73`), which in an account chat is the project home's
/// `.codex` (`CODEX_HOME` unset, `HOME` the project home). Codex's TUI run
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
/// P2B-2: Claude Code's `CLAUDE_CODE_SHELL_PREFIX`, one program that takes
/// one command string. Claude Code 2.1.322 runs a stdio MCP server as the
/// whole prefix with the server's quoted command line as its one argument
/// (no split), and a Bash command or hook as `'<prefix>' '<command>'` when
/// the prefix has no " -" (`Gwe`); `<dir>/bash -c` split for the second and
/// was spawned whole, and failed, for the first ([`prefix_script`]).
pub(crate) const PREFIX: &str = "prefix";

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
}

impl Layer {
    /// The tool shell's folder inside the layer.
    pub(crate) fn tool_dir(&self) -> Option<String> {
        let p = self.projects.as_ref()?;
        (!self.tool_hides.is_empty()).then(|| format!("{}/{TOOL_DIR}", p.trim_end_matches('/')))
    }
}

/// What the layer for a project chat is.
pub(crate) struct ProjectLayer<'a> {
    pub account_home: &'a str,
    pub project_dir: &'a str,
    /// The harness's sign-in store folder, when the harness has a tool
    /// shell route (Claude Code, Codex).
    pub tool_hides: Vec<String>,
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
        // home is in reach of any of the project's chats.
        cover_dirs: vec![format!(
            "{}/home/{CODEX_APP_SERVER_DIR}",
            p.project_dir.trim_end_matches('/')
        )],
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
            let keep = |v: &mut Vec<String>| v.retain(|p| !hides.contains(p) && *p != dir);
            keep(&mut t.read);
            keep(&mut t.exec);
            keep(&mut t.write);
            keep(&mut t.unix);
            t.exec.push(format!("{dir}/bash"));
            t.exec.push(format!("{dir}/{PREFIX}"));
            Some(t)
        }
    };
    Ok(Stages { inner, tool })
}

/// The tool shell's script: the harness's shell route runs it with the
/// shell's own arguments (Codex's `bash` found on `PATH`,
/// `shell_detect.rs:205-247` at `rust-v0.167.2`; Claude Code reaches it
/// through [`prefix_script`]), and it runs bash in a further domain without
/// the store.
pub(crate) fn tool_script(derm: &str, dir: &str) -> String {
    format!("#!/bin/sh\nexec '{derm}' landlock --tool '{dir}/tool.json' -- /bin/bash \"$@\"\n")
}

/// P2B-2: Claude Code's prefix ([`PREFIX`]): its one argument is a command
/// string, run by bash in the tool domain as the tool shell runs `-c`. Any
/// other count of arguments is not one Claude Code 2.1.322 sends (its MCP
/// connect, `Gwe`), and stops.
pub(crate) fn prefix_script(derm: &str, dir: &str) -> String {
    format!(
        "#!/bin/sh\n[ \"$#\" -eq 1 ] || {{ echo \"derm's tool shell prefix: one command string expected, got $#\" >&2; exit 2; }}\nexec '{derm}' landlock --tool '{dir}/tool.json' -- /bin/bash -c \"$1\"\n"
    )
}

/// The tool shell's files, by name in its folder, as the layer binds them.
pub(crate) fn tool_files(derm: &str, dir: &str, spec: Vec<u8>) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("bash", tool_script(derm, dir).into_bytes()),
        (PREFIX, prefix_script(derm, dir).into_bytes()),
        ("tool.json", spec),
        (
            MARKER,
            b"derm's tool shell adds its domain where this can be read\n".to_vec(),
        ),
    ]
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
    if let (Some(all), Some(own)) = (&layer.projects, &layer.project) {
        a.extend([
            "--perms".into(),
            "0755".into(),
            "--tmpfs".into(),
            all.clone(),
        ]);
        a.extend(["--bind".into(), own.clone(), own.clone()]);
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
            a.extend(["--perms".into(), "0755".into(), "--dir".into(), dir]);
            for (fd, dest) in data {
                let perms = if dest.ends_with("/bash") || dest.ends_with(&format!("/{PREFIX}")) {
                    "0555"
                } else {
                    "0444"
                };
                a.extend([
                    "--perms".into(),
                    perms.into(),
                    "--ro-bind-data".into(),
                    fd.to_string(),
                    dest.clone(),
                ]);
            }
        }
    }
    // Covers go last, after the project is bound back, so one inside the
    // project (SBT-5's Codex app-server socket) is not undone by the bind.
    for h in &layer.hide {
        a.extend(["--ro-bind".into(), "/dev/null".into(), h.clone()]);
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
    let fail = |why: String| {
        eprintln!(
            "derm {}: the mount layer: {why}; not starting {name}",
            landlock::SUBCOMMAND
        );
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
    let stages = match stages(spec, &layer) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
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
        for (n, bytes) in tool_files(&derm, &dir, json) {
            match memfd(n, &bytes) {
                Ok(f) => {
                    data.push((f.as_raw_fd(), format!("{dir}/{n}")));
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
/// refuses an open: already in a tool domain. Anything else (EMFILE, ENOMEM,
/// a missing marker) says neither, and the tool shell stops rather than run
/// the shell with the store in reach.
pub(crate) fn marker_says(r: std::io::Result<()>) -> Result<bool, String> {
    match r {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// Reads the tool spec the layer bound read-only, adds its domain unless
/// this process is already in one (the marker beside the spec cannot be
/// read), and execs the shell. Exit codes as [`landlock::enter_main`].
pub(crate) fn tool_main(file: &str, argv: &[String]) -> u8 {
    use std::os::unix::process::CommandExt;
    let Some(prog) = argv.first() else {
        return 2;
    };
    let path = std::path::Path::new(file);
    let marker = path.with_file_name(MARKER);
    let outer = match marker_says(std::fs::File::open(&marker).map(drop)) {
        Ok(o) => o,
        Err(why) => {
            eprintln!(
                "derm {} --tool: {}: {why}; not starting {prog}",
                landlock::SUBCOMMAND,
                marker.display()
            );
            return 126;
        }
    };
    if outer {
        let spec = match read_spec(path) {
            Ok(s) => s,
            Err(why) => {
                eprintln!(
                    "derm {} --tool: {why}; not starting {prog}",
                    landlock::SUBCOMMAND
                );
                return 126;
            }
        };
        if let Err(why) = landlock::apply(&spec) {
            eprintln!(
                "derm {} --tool: {why}; not starting {prog}",
                landlock::SUBCOMMAND
            );
            return 126;
        }
    }
    let err = std::process::Command::new(prog).args(&argv[1..]).exec();
    eprintln!("derm {} --tool: {prog}: {err}", landlock::SUBCOMMAND);
    127
}

fn read_spec(path: &std::path::Path) -> Result<Spec, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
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
