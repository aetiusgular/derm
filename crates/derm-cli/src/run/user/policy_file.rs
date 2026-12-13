//! G4: derm's gate for an account chat that a program drives (an app's own
//! chat, an editor). Such a program can change what stands on the harness's
//! command line, so the gate comes from the harness's own system-wide policy
//! file instead, which no setting of a chat outranks: a file of root's that
//! the chat's mount layer binds read-only over the harness's folder in
//! `/etc`, for that chat alone.
//!
//! Root writes one file for each account and harness ([`write`], called by
//! `derm agents policy <slug> --write`, which the installer runs). Its text
//! is the same for every chat of the account: the hook finds its own chat in
//! [`GATE_FILE`], which the helper puts in the layer, read-only
//! (`gate::given::layer_in_arguments`). Before a driven chat starts, [`ready`]
//! holds the file to the text this derm would write, and refuses otherwise.
//!
//! A folder of `/etc` that holds anything is a company's, or the person's:
//! the bind would cover it, so the chat is refused.

use std::path::{Path, PathBuf};

use derm_core::owner::{read_anchor, Anchor};

use crate::run::claude_gate;
use crate::run::mount::{Layer, LayerChat, GATE_FILE, TOOL_DIR};

/// Root's folder: `<this>/<slug>/<harness>/<file>`.
pub(crate) const ROOT: &str = "etc/derm/policy";
/// The folders of `/etc` that [`write`] made, one a line, for the uninstaller.
const MADE: &str = "made";

/// Each harness's own policy file: its folder, from `/`, and its name.
const FILES: [(&str, &str, &str); 2] = [
    ("claude-code", "etc/claude-code", "managed-settings.json"),
    ("codex", "etc/codex", "requirements.toml"),
];

/// The system's root folder and who owns it; another in tests.
#[derive(Clone, Copy)]
pub(crate) struct Place<'a> {
    pub top: &'a Path,
    pub root: u32,
}

impl Place<'static> {
    pub(crate) fn system() -> Self {
        Place {
            top: Path::new("/"),
            root: 0,
        }
    }
}

impl Place<'_> {
    fn dir(&self, slug: &str, harness: &str) -> PathBuf {
        self.top.join(ROOT).join(slug).join(harness)
    }
}

/// The text of the account's policy file for `harness`. `None` for a harness
/// that has none, or a path that cannot stand in Codex's hook line.
pub(crate) fn text(harness: &str, derm: &str, account_home: &str) -> Option<String> {
    text_pinned(harness, derm, account_home, None)
}

/// [`text`], with Codex's file pinned to the sign-in a plan check saw
/// (review H-1); Claude Code's file takes no pin.
pub(crate) fn text_pinned(
    harness: &str,
    derm: &str,
    account_home: &str,
    pin: Option<&super::codex_plan::Pin>,
) -> Option<String> {
    let tool = format!("{}/projects/{TOOL_DIR}", account_home.trim_end_matches('/'));
    let gate = format!("{tool}/{GATE_FILE}");
    match harness {
        "claude-code" => {
            let prefix = format!("{tool}/{}", crate::run::mount::PREFIX);
            let block = claude_gate::policy_settings(derm, ["--layer", &gate], &prefix);
            Some(serde_json::to_string_pretty(&block).ok()? + "\n")
        }
        "codex" => super::project::codex_policy(derm, &gate)
            .map(|t| pin.map(|p| p.lines() + "\n").unwrap_or_default() + &t),
        _ => None,
    }
}

/// Root's folder for a driven chat of `harness`, and the folder of `/etc` it
/// goes over; or why the chat may not start.
pub(crate) fn ready(
    at: Place,
    harness: &str,
    slug: &str,
    derm: &str,
    account_home: &str,
) -> Result<[String; 2], String> {
    ready_pinned(at, harness, slug, derm, account_home, None)
}

/// [`ready`] for a file pinned to the sign-in `pin` names (review H-1).
pub(crate) fn ready_pinned(
    at: Place,
    harness: &str,
    slug: &str,
    derm: &str,
    account_home: &str,
    pin: Option<&super::codex_plan::Pin>,
) -> Result<[String; 2], String> {
    let again = format!("sudo {derm} agents policy {slug} --write");
    let (_, over, name) = FILES
        .iter()
        .find(|f| f.0 == harness)
        .ok_or_else(|| format!("{harness} has no policy file derm can use"))?;
    let want = text_pinned(harness, derm, account_home, pin)
        .ok_or_else(|| format!("{derm} is not a plain path"))?;
    let over = at.top.join(over);
    place(at, &over).map_err(|why| format!("{why}; run: {again}"))?;
    if let Some(found) = entries(&over)?.first() {
        return Err(format!(
            "{} holds {found:?}: a policy of your company's or your own, which derm's would cover. derm does not merge the two, so a program cannot drive an account chat on this computer while it is there",
            over.display()
        ));
    }
    let dir = at.dir(slug, harness);
    let file = dir.join(name);
    match read_anchor(&file, at.top, at.root) {
        Anchor::Text(t) if t == want && entries(&dir)? == [*name] => {
            Ok([shown(&dir)?, shown(&over)?])
        }
        Anchor::Text(_) => Err(format!(
            "{} is not what this derm writes there for this sign-in (an update of derm, or a new sign-in, can change it); run: {again}",
            file.display()
        )),
        Anchor::Absent => Err(format!("there is no {}; run: {again}", file.display())),
        Anchor::Problem(why) => Err(format!("{why}; run: {again}")),
    }
}

/// Whether `dir` is a folder of root's that only root can change.
fn place(at: Place, dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !m.is_dir() || m.uid() != at.root || m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is not a folder that only root can change",
            dir.display()
        ));
    }
    Ok(())
}

fn entries(dir: &Path) -> Result<Vec<String>, String> {
    let bad = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).map_err(bad)? {
        out.push(e.map_err(bad)?.file_name().to_string_lossy().into_owned());
    }
    out.sort();
    Ok(out)
}

fn shown(p: &Path) -> Result<String, String> {
    p.to_str()
        .filter(|s| crate::run::mount::plain(s))
        .map(str::to_string)
        .ok_or_else(|| format!("{} is not a plain path", p.display()))
}

/// Writes the account's files, and the empty folders of `/etc` they go over
/// where those are missing. As root. Says what it did.
/// Unpinned: only the tests call it since review H-1; `derm agents policy
/// --write` pins Codex's file ([`write_pinned`]).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn write(
    at: Place,
    slug: &str,
    derm: &str,
    account_home: &str,
) -> Result<Vec<String>, String> {
    write_pinned(at, slug, derm, account_home, None)
}

/// [`write`], with Codex's file pinned to the sign-in `pin` names (review
/// H-1).
pub(crate) fn write_pinned(
    at: Place,
    slug: &str,
    derm: &str,
    account_home: &str,
    pin: Option<&super::codex_plan::Pin>,
) -> Result<Vec<String>, String> {
    let mut said = Vec::new();
    let mut failed = Vec::new();
    // Review B-5: one harness's problem does not stop the other's file.
    for (harness, over, name) in FILES {
        if let Err(why) = write_one(
            at,
            slug,
            derm,
            account_home,
            (harness, over, name),
            pin,
            &mut said,
        ) {
            failed.push(format!("{harness}: {why}"));
        }
    }
    match failed.is_empty() {
        true => Ok(said),
        false => Err(said
            .into_iter()
            .chain(failed)
            .collect::<Vec<_>>()
            .join("; ")),
    }
}

fn write_one(
    at: Place,
    slug: &str,
    derm: &str,
    account_home: &str,
    (harness, over, name): (&str, &str, &str),
    pin: Option<&super::codex_plan::Pin>,
    said: &mut Vec<String>,
) -> Result<(), String> {
    let text = text_pinned(harness, derm, account_home, pin)
        .ok_or_else(|| format!("{derm} is not a plain path"))?;
    let dir = at.dir(slug, harness);
    folders(at, &dir)?;
    clear_leftovers(&dir, name)?;
    let file = dir.join(name);
    replace(&file, &text)?;
    said.push(format!("wrote {}", file.display()));
    let over = at.top.join(over);
    if std::fs::symlink_metadata(&over).is_err() {
        folders(at, &over)?;
        let made = at.top.join(ROOT).join(MADE);
        let before = std::fs::read_to_string(&made).unwrap_or_default();
        replace(&made, &format!("{before}{}\n", over.display()))?;
        said.push(format!("made {}, empty", over.display()));
    }
    place(at, &over)
}

/// Review B-5: what a cut-off [`replace`] of `name` left in `dir`
/// (`<stem>.<32 hex>.new`), and nothing else.
fn clear_leftovers(dir: &Path, name: &str) -> Result<(), String> {
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    for e in entries(dir)? {
        let mid = e
            .strip_prefix(stem)
            .and_then(|r| r.strip_prefix('.'))
            .and_then(|r| r.strip_suffix(".new"));
        if mid.is_some_and(|m| m.len() == 32 && m.bytes().all(|b| b.is_ascii_hexdigit())) {
            let f = dir.join(&e);
            std::fs::remove_file(&f).map_err(|err| format!("{}: {err}", f.display()))?;
        }
    }
    Ok(())
}

/// Makes `dir` and each missing folder above it, 0755 whatever the umask
/// (review B-4: under sudo a person's 077 stays, and Codex takes a folder of
/// `/etc` it cannot read as an error, for every user); each must be root's.
fn folders(at: Place, dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let rel = dir.strip_prefix(at.top).map_err(|e| e.to_string())?;
    let mut p = at.top.to_path_buf();
    for c in rel.components() {
        p.push(c);
        match std::fs::DirBuilder::new().mode(0o755).create(&p) {
            Ok(()) => std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("{}: {e}", p.display()))?,
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(format!("{}: {e}", p.display()))
            }
            Err(_) => {}
        }
        place(at, &p)?;
    }
    Ok(())
}

/// A new file, 0644, renamed into place.
fn replace(file: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let tmp = file.with_extension(format!("{}.new", uuid::Uuid::new_v4().simple()));
    let go = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, file)
    };
    go().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", file.display())
    })
}

/// Review B-1: whether a driven chat of `harness` may start before the plan
/// check is built. An organization's settings from claude.ai outrank root's
/// policy file, and a driven chat has none of derm's hooks on its line.
pub(crate) fn plan_known(harness: &str) -> Result<(), String> {
    match harness {
        "claude-code" => Err("derm cannot yet tell whether this account's Claude Code sign-in is a Team or Enterprise one, whose organization's settings would outrank derm's gate, so a program cannot drive a Claude Code chat on an agent account yet; run Claude Code in a terminal, or without an account; not starting the harness".into()),
        _ => Ok(()),
    }
}

/// What a driven chat that may not start is told.
pub(crate) fn refusal(why: &str) -> String {
    format!("a program drives this chat, so derm's gate must come from root's policy file, which that program cannot change; the chat does not start: {why}")
}

/// A driven chat needs bubblewrap, which puts the file in its place.
pub(crate) fn needs_layer(
    policy: &Option<[String; 2]>,
    bwrap: &Result<String, String>,
) -> Result<(), String> {
    match (policy, bwrap) {
        (Some(_), Err(why)) => Err(format!(
            "derm puts that file in the chat with bubblewrap, which does not work here: {why}"
        )),
        _ => Ok(()),
    }
}

/// `layer` with the file and the hook's own chat in it.
pub(crate) fn in_layer(
    layer: Option<Layer>,
    policy: &Option<[String; 2]>,
    bridge: Option<&str>,
    chat: &str,
) -> Result<Option<Layer>, String> {
    if policy.is_none() {
        return Ok(layer);
    }
    let (Some(mut l), Some(bridge)) = (layer.filter(|l| l.tool_dir().is_some()), bridge) else {
        return Err("internal: no mount layer, tool folder or bridge for it".into());
    };
    l.policy = policy.clone();
    l.gate = Some(LayerChat {
        bridge: bridge.into(),
        chat: chat.into(),
    });
    Ok(Some(l))
}

#[cfg(test)]
#[path = "policy_file_tests.rs"]
mod tests;
