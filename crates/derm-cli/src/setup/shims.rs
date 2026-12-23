//! The launch route (the universal plan's miss 1): a shim per agent in
//! `~/.derm/bin` that execs `derm run <agent>`, so an agent started from a
//! plain terminal goes through derm's boundary, gate and records. The shim
//! takes its own folder off `PATH` before it runs derm, so `derm run` finds
//! the real agent and not the shim again; derm does the same when it is typed
//! by hand ([`leave_path`]), and looks past a shim in any other folder
//! ([`past`]). Written only behind a question; derm never edits a shell's
//! startup file: it prints the `PATH` line.

use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;

/// The line every shim derm writes holds, so a later run replaces only its own.
pub const MARKER: &str = "# derm setup shim (wave 5 lane W)";

/// `~/.derm/bin`.
pub fn folder(home: &Path) -> PathBuf {
    home.join(".derm").join("bin")
}

/// A path that can sit inside single quotes in `sh`: absolute, no quote, no
/// control character.
fn quotable(p: &str) -> bool {
    p.starts_with('/') && !p.contains('\'') && !p.chars().any(char::is_control)
}

/// The shim's text, or why there is none.
pub fn text(exe: &str, id: &str, derm: &Path, dir: &Path) -> Result<String, String> {
    let derm = derm.to_str().ok_or("derm's path is not text")?;
    let dir = dir.to_str().ok_or("the shim folder's path is not text")?;
    if !quotable(derm) || !quotable(dir) {
        return Err("derm's path or the shim folder holds a quote or is not absolute".into());
    }
    if !is_name(exe) || !is_name(id) {
        return Err(format!("{exe:?} is not a plain program name"));
    }
    Ok(format!(
        "#!/bin/sh
{MARKER}: runs {exe} through `derm run {id}` (derm's boundary, gate and records).
# Remove this file, or this folder from PATH, to run {exe} without derm.
set -f
derm_shims='{dir}'
p=''
IFS=:
for e in $PATH; do
  [ \"$e\" = \"$derm_shims\" ] || [ \"$e\" = \"$derm_shims/\" ] || p=\"${{p:+$p:}}$e\"
done
unset IFS
# An empty PATH would mean the current folder.
if [ -n \"$p\" ]; then PATH=$p; export PATH; else unset PATH; fi
exec '{derm}' run '{id}' -- \"$@\"
"
    ))
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        && !s.starts_with(['-', '.'])
}

/// (executable, agent id) for each installed agent `derm run` knows, from the
/// preset rows' `executables` (`presets/wave5/executables.json`).
pub fn plan(rows: &[Value], installed: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for row in rows {
        let Some(id) = row.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !installed.iter().any(|i| i == id) || crate::run::harness::find(id).is_none() {
            continue;
        }
        for exe in row
            .get("executables")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            out.push((exe.to_string(), id.to_string()));
        }
    }
    out
}

/// Takes the shims' folder off this process's `PATH`, and so off that of all
/// it starts. A shim is never the agent derm looks for: found there, it runs
/// `derm run` a second time, without the flags typed. A relative entry is read
/// from `cwd`, the folder a chat starts in, else from the current one. For
/// `main` alone, while one thread runs.
pub fn leave_path(cwd: Option<&str>) {
    let (path, home) = (std::env::var_os("PATH"), derm_core::runtime::home_dir());
    let (Some(path), Some(home)) = (path, home) else {
        return;
    };
    let left = match without(&path, &home, Path::new(cwd.unwrap_or_default())) {
        Some(left) => left,
        // What derm 0.2.1's shims hand on when `PATH` held their folder alone.
        None if path.is_empty() => Vec::new(),
        None => return,
    };
    // SAFETY: one thread runs, so nothing else reads the environment.
    unsafe {
        match std::env::join_paths(&left) {
            Ok(p) if !left.is_empty() => std::env::set_var("PATH", p),
            // An empty PATH would mean the current folder.
            _ => std::env::remove_var("PATH"),
        }
    }
}

/// The entries of `path` without `home`'s shim folder, each as it was
/// written; `None` when it is not among them.
///
/// The folder is known by what it is, not by its text. A shim compares the
/// text, so with its folder on `PATH` through a link or with a doubled slash,
/// `derm run` and the shim started each other without end.
pub(super) fn without(path: &OsStr, home: &Path, cwd: &Path) -> Option<Vec<PathBuf>> {
    let shims = folder(home);
    let id = |m: std::fs::Metadata| (m.dev(), m.ino());
    // derm writes no shim through a link (`files::own_folder`), so where a
    // link there leads may be a folder of the person's own.
    let own = std::fs::symlink_metadata(&shims)
        .ok()
        .filter(std::fs::Metadata::is_dir)
        .map(id);
    let is_shims = |entry: &Path| {
        // An empty entry means the current folder, and stays.
        if entry.as_os_str().is_empty() {
            return false;
        }
        // bash reads a leading `~` on PATH as the home.
        let at = match entry.strip_prefix("~") {
            Ok(rest) => home.join(rest),
            Err(_) => cwd.join(entry),
        };
        at == shims || (own.is_some() && std::fs::metadata(&at).ok().map(id) == own)
    };
    let all: Vec<PathBuf> = std::env::split_paths(path).collect();
    let left: Vec<PathBuf> = all.iter().filter(|e| !is_shims(e)).cloned().collect();
    (left.len() < all.len()).then_some(left)
}

/// Whether `path` is a shim that derm wrote, a copy of one or a link to one:
/// one of its first lines is [`MARKER`]'s. Only a plain file is read, and
/// nothing is waited for.
pub fn is_shim(path: &Path) -> bool {
    let plain = |m: std::io::Result<std::fs::Metadata>| m.is_ok_and(|m| m.is_file());
    if !plain(std::fs::metadata(path)) {
        return false;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path);
    // Asked again of what was opened: something else may be at the path now.
    let Some(file) = file.ok().filter(|f| plain(f.metadata())) else {
        return false;
    };
    let mut head = Vec::new();
    let _ = file.take(256).read_to_end(&mut head);
    head.split(|b| *b == b'\n')
        .any(|line| line.starts_with(MARKER.as_bytes()))
}

/// The program that `name` means on `path` where a shim comes first: the next
/// one that is no shim. `Ok(None)` when no shim comes first, so the name alone
/// finds the program; `Err` is the shim, when nothing else has that name.
/// A relative entry is read from `cwd`, as [`leave_path`] does.
pub fn past(name: &str, path: &OsStr, cwd: &Path) -> Result<Option<PathBuf>, PathBuf> {
    let mut shim = None;
    for entry in std::env::split_paths(path) {
        let program = cwd.join(entry).join(name);
        if !std::fs::metadata(&program).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0) {
            continue;
        }
        if !is_shim(&program) {
            return Ok(shim.map(|_| program));
        }
        shim.get_or_insert(program);
    }
    shim.map_or(Ok(None), Err)
}

/// The line to put in a shell's startup file, which derm does not edit.
pub fn path_line(dir: &Path) -> String {
    format!("export PATH=\"{}:$PATH\"", dir.display())
}

/// C38 (b), and C47 for Codex: beside that override, here and in `docs/install/setup.md`.
pub const ORCA_DRIVEN: &str = "On a Linux agent account, derm refuses a Claude Code or Codex chat that a program drives outside a terminal, so Orca cannot drive Claude Code or Codex there. Orca cannot drive Pi there either: Orca adds its own extension (--extension) to its Pi chats, which derm refuses there. Orca's own Claude Code chats do not start there, since derm cannot ask Anthropic which plan the account is signed in with (C48), and derm refuses Codex's app-server there, so Orca's own Codex chats do not start either: run them in a terminal. Without an account, a program that drives Codex can turn derm's gate off, save a sign-in that later Codex chats use and write .env in your Codex home, and a program that drives Claude Code can turn derm's gate off and answer its permission asks, so the chat can change settings and hooks that later Claude Code chats read. From reading Orca's code, not a test, its commit text by Codex is refused there too.";

/// What Orca's per-agent command override (`agentCmdOverrides`, note AQ
/// section 8) would hold for an agent: derm prints it, and you set it in
/// Orca's settings. Orca appends its own arguments after it.
pub fn orca_override(id: &str) -> String {
    format!("derm run {id} --")
}
