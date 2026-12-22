//! The checked policy load, moved here unchanged from `run/mod.rs` by the
//! wave 5b base (plans/toolkit_wave5b_plan.md section 2.0, part 3), so
//! `derm run`, `derm acp`, `derm hook` and `derm gate serve` load the policy
//! by one set of rules (case 226, FPW-S2). `run` re-exports it.

use std::path::{Path, PathBuf};

/// The policy `derm acp` and goose's ask mode decide with (integration w5's
/// Windows fix pass, reviews FPW-S2, FPWR-4, FPWR-5), loaded by the hook
/// core's rules (`loadPolicyFrom`, `loadPolicy` in
/// `packages/derm-claude-plugin/src/core/policy.ts`): a `DERM_POLICY` inside
/// the folder the chat starts in is refused (a project can set it there);
/// the file is opened once, links followed as the hook's `openSync` follows
/// them (the folder checks below follow them too, review FPWR2-3), never
/// blocking on a FIFO (FPWR2-2), and that handle is judged and read, so the
/// file checked is the file applied; on Unix it is the user's own
/// with no group or other write bit (stricter than the hook's trusted owners,
/// which can include the agents' user), on Windows no one but its owner may
/// write it (lane Z's rule, judged by the handle); and its folder, as written
/// and as its target's, may be written by no one else either, since a folder
/// others can write (such as `/tmp`, which srt lets a chat write) lets them
/// swap the file. Anything else gives the empty policy, so every call asks,
/// and the problem says why. `derm_core::policy::load` checks none of this.
pub(crate) fn load_policy_checked(
    path: &str,
    from_env: bool,
    cwd: &str,
) -> (derm_core::policy::PolicyFile, Option<String>) {
    #[cfg(unix)]
    let mine = |uid: u32| uid == derm_core::platform::real_user();
    #[cfg(not(unix))]
    let mine = |_uid: u32| true;
    load_checked_by(path, from_env, cwd, &mine)
}

/// [`load_policy_checked`] with the file owner's rule passed in (the wave 5b
/// base: [`load_for_hook`] passes the trusted owners). Unix only: on Windows
/// the access list decides and `owner_ok` is not read.
pub(crate) fn load_checked_by(
    path: &str,
    from_env: bool,
    cwd: &str,
    owner_ok: &dyn Fn(u32) -> bool,
) -> (derm_core::policy::PolicyFile, Option<String>) {
    let empty = |why: String| (derm_core::policy::PolicyFile::default(), Some(why));
    let p = Path::new(path);
    if from_env {
        // By its real path, through the deepest part that exists: on macOS
        // `/var` is a link to `/private/var`, so a path not there yet would
        // compare as written and escape the check (case 111; CI's
        // `rust-macos` on `f1d3a6f`).
        let real = real_through_existing(p);
        let folder = std::fs::canonicalize(cwd).unwrap_or_else(|_| PathBuf::from(cwd));
        if real.starts_with(&folder) {
            return empty(
                "DERM_POLICY is inside the chat's folder, which a project can set; not used, so every call asks".into(),
            );
        }
    }
    let text = match read_checked(p, owner_ok) {
        Ok(t) => t,
        Err(why) => return empty(why),
    };
    match derm_core::policy::parse(&text) {
        Ok(policy) => (policy, None),
        Err(problem) => empty(problem.to_string()),
    }
}

/// The text of a regular file only its trusted owner may write, in a folder
/// no one else may write, read from the handle that was judged; else why not.
pub(super) fn read_checked(p: &Path, owner_ok: &dyn Fn(u32) -> bool) -> Result<String, String> {
    use std::io::Read;
    let file = match open_policy(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(derm_core::policy::LoadProblem::Missing.to_string())
        }
        Err(e) => return Err(format!("policy file unreadable: {}", e.kind())),
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return Err(format!("policy file unreadable: {}", e.kind())),
    };
    if !meta.is_file() {
        return Err("policy file is not a regular file; every call asks".into());
    }
    if !policy_file_private(&file, &meta, owner_ok) {
        return Err(format!(
            "someone other than you may write this policy file{}; not used, so every call asks",
            policy_owner_note(&file)
        ));
    }
    let real_parent = std::fs::canonicalize(p)
        .ok()
        .and_then(|r| r.parent().map(Path::to_path_buf));
    for folder in [p.parent().map(Path::to_path_buf), real_parent]
        .into_iter()
        .flatten()
    {
        if !policy_folder_private(&folder) {
            return Err(format!(
                "someone other than you may write {}, the policy file's folder, and swap the file; not used, so every call asks",
                folder.display()
            ));
        }
    }
    if meta.len() > derm_core::policy::MAX_POLICY_BYTES {
        return Err("policy file is over 1 MiB; every call asks".into());
    }
    let mut text = String::new();
    if let Err(e) = (&file)
        .take(derm_core::policy::MAX_POLICY_BYTES + 1)
        .read_to_string(&mut text)
    {
        return Err(format!("policy file unreadable: {}", e.kind()));
    }
    // A file that grew after the size was read (review FPWR2-7).
    if text.len() as u64 > derm_core::policy::MAX_POLICY_BYTES {
        return Err("policy file is over 1 MiB; every call asks".into());
    }
    Ok(text)
}

/// Opens the policy for reading without blocking on what is not a file
/// (review FPWR2-2): on Unix `O_NONBLOCK`, so a FIFO planted at the path
/// returns at once and the `is_file` check after refuses it, as derm-pi's
/// memory record does (`memory.ts`); on Windows only a path that is a
/// regular file now is opened (a pipe name opens a pipe client).
fn open_policy(p: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(p)
    }
    #[cfg(windows)]
    {
        if !std::fs::metadata(p)?.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        std::fs::File::open(p)
    }
}

/// `p` with its deepest existing ancestor replaced by that ancestor's real
/// path, the rest kept as written; `p` itself when no part resolves.
fn real_through_existing(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = p;
    loop {
        if let Ok(real) = std::fs::canonicalize(at) {
            return rest.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                at = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}

#[cfg(unix)]
fn policy_file_private(
    _file: &std::fs::File,
    meta: &std::fs::Metadata,
    owner_ok: &dyn Fn(u32) -> bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    owner_ok(meta.uid()) && meta.mode() & 0o022 == 0
}

#[cfg(windows)]
fn policy_file_private(
    file: &std::fs::File,
    _meta: &std::fs::Metadata,
    _owner_ok: &dyn Fn(u32) -> bool,
) -> bool {
    derm_core::platform::windows::only_owner_writes_file(file)
}

/// Windows test w6, WW6-7: the refusal named writers and not the owner,
/// though the owner was the cause (an elevated session's file is owned by
/// Administrators). Names an owner derm does not trust.
#[cfg(windows)]
fn policy_owner_note(file: &std::fs::File) -> String {
    match derm_core::platform::windows::owner_of_file(file) {
        Ok(o) if !derm_core::platform::windows::trusted_owner(&o) => {
            format!(" (its owner is {o}, not you)")
        }
        _ => String::new(),
    }
}

#[cfg(not(windows))]
fn policy_owner_note(_file: &std::fs::File) -> String {
    String::new()
}

/// The hook core's folder rule: no group or other write bit (links
/// followed, as its `statSync`); on Windows lane Z's `only_owner_writes`.
#[cfg(unix)]
fn policy_folder_private(folder: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(folder).is_ok_and(|m| m.is_dir() && m.mode() & 0o022 == 0)
}

#[cfg(windows)]
fn policy_folder_private(folder: &Path) -> bool {
    std::fs::canonicalize(folder)
        .is_ok_and(|real| derm_core::platform::windows::only_owner_writes(&real))
}

/// The policy a gate reads (`loadPolicyFrom` in the hook core): the one
/// `derm run` gave the chat (`DERM_POLICY` in [`super::given::for_hook`]'s
/// environment), else the one `~/.derm/gate.json` names, else
/// `~/.derm/policy.json`, by [`load_policy_checked`]'s rules,
/// with a relative `DERM_POLICY` refused (FPWR2-5). On Unix the file's owner
/// is judged by the trusted owners (`derm_core::owner`; under an agents' user,
/// the person it works for, note BB BBR-4) and not by the real uid alone; on
/// Windows by its access list, as [`load_policy_checked`] does.
pub(crate) fn load_for_hook(
    env: &crate::gate::daemon::Env,
    cwd: &Path,
) -> (derm_core::policy::PolicyFile, Option<String>) {
    let home = env
        .home()
        .or_else(derm_core::runtime::home_dir)
        .unwrap_or_default();
    // `given::for_hook` found a reason to trust no policy here.
    if let Some(why) = env.get(super::given::REFUSED) {
        return (derm_core::policy::PolicyFile::default(), Some(why.into()));
    }
    let mut set = env
        .raw("DERM_POLICY")
        .filter(|p| !p.trim().is_empty())
        .map(str::to_string);
    if set.is_none() && !here_the_agent_can_write(&home, &super::given::gate_file(&home)) {
        match super::given::policy_path(&home) {
            Ok(named) => set = named.map(|p| p.to_string_lossy().into_owned()),
            Err(why) => {
                return (
                    derm_core::policy::PolicyFile::default(),
                    Some(format!("{why}; not used, so every call asks")),
                )
            }
        }
    }
    if let Some(p) = &set {
        if !Path::new(p).is_absolute() {
            return (
                derm_core::policy::PolicyFile::default(),
                Some("DERM_POLICY is not an absolute path; not used, so every call asks".into()),
            );
        }
    }
    // srt's tmpfs over ~/.derm is the agent's to write: only a policy srt
    // bound in is the person's.
    if set.is_none() && made_in_srts_folder(&home, &home.join(".derm").join("policy.json")) {
        return (
            derm_core::policy::PolicyFile::default(),
            Some("no policy file of yours in this sandbox".into()),
        );
    }
    // With no home the default's path would be one in the hook's own folder.
    if set.is_none() && !home.is_absolute() {
        return (
            derm_core::policy::PolicyFile::default(),
            Some("your user record names no home folder, so no policy is read".into()),
        );
    }
    let path = match &set {
        Some(p) => PathBuf::from(p),
        None => home.join(".derm").join("policy.json"),
    };
    // One in `~/.derm` is guarded there, wherever the chat started.
    let elsewhere = path.parent() != Some(home.join(".derm").as_path());
    let (mut policy, problem) = load_checked_by(
        &path.to_string_lossy(),
        elsewhere,
        &cwd.to_string_lossy(),
        &|uid| derm_core::owner::owned_by_trusted(uid),
    );
    policy.ask_fallback = if super::daemon::account_chat() {
        // Never "no policy file" here: a bridge with no policy copy may be a
        // policy `derm run` did not copy (a link). Only the person's opt-in,
        // beside a policy that loaded.
        #[cfg(unix)]
        let choice = match &problem {
            None => bridge_fallback(env, cwd, &path, Path::new(derm_core::owner::BRIDGES)),
            Some(_) => derm_core::policy::AskFallback::Refuse,
        };
        #[cfg(not(unix))]
        let choice = derm_core::policy::AskFallback::Refuse;
        choice
    } else {
        unanswered(
            problem.as_deref(),
            set.is_some(),
            &home,
            env.get(super::given::NO_POLICY).is_some(),
            &|uid| derm_core::owner::owned_by_trusted(uid),
        )
    };
    policy.own_paths = own_paths(&path, &home);
    let linked = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
    policy.open = set.is_none()
        && problem.is_none()
        && !linked
        && !inside_derm(&home, cwd)
        && mode_is_open(&home, &|uid| derm_core::owner::owned_by_trusted(uid));
    ask_inside(&mut policy, &home, cwd);
    (policy, problem)
}

/// The open mode's file in `~/.derm`.
pub(crate) fn mode_file(home: &Path) -> PathBuf {
    home.join(".derm").join("mode.json")
}

/// Whether `~/.derm/mode.json` turns the open mode on, by `asks.json`'s
/// checks: a regular file and no link, the person's, which no one else can
/// write, in a folder no one else can, holding exactly its two keys. Never as
/// an agent account or the agents' user, nor in derm's sbx VM; under srt only
/// a file bound in is the person's.
fn mode_is_open(home: &Path, owner_ok: &dyn Fn(u32) -> bool) -> bool {
    let file = mode_file(home);
    // No file, the usual case for the other presets, costs one lookup.
    if !std::fs::symlink_metadata(&file).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    #[cfg(unix)]
    let agent = derm_core::owner::trusted_owners().is_some_and(|o| o.agent || o.problem.is_some());
    #[cfg(not(unix))]
    let agent = false;
    !agent
        && !super::daemon::account_chat()
        && !here_the_agent_can_write(home, &file)
        && read_checked(&file, owner_ok)
            .ok()
            .and_then(|t| derm_core::policy::ModeFile::parse(&t))
            .is_some()
}

/// The `asks.json` derm writes with the open mode, byte for byte.
const OWN_ASKS: &str = "{\"version\":1,\"askFallback\":\"harness\"}\n";

/// Whether `~/.derm/asks.json` is the one derm wrote with the open mode, and
/// no choice of the person's own.
pub(crate) fn asks_are_derms(home: &Path) -> bool {
    let asks = home.join(".derm").join("asks.json");
    std::fs::symlink_metadata(&asks)
        .is_ok_and(|m| m.file_type().is_file() && m.len() == OWN_ASKS.len() as u64)
        && std::fs::read(&asks).is_ok_and(|t| t == OWN_ASKS.as_bytes())
}

/// Whether an agent account's chat hands an unanswered ask to the agent's own
/// prompt: the person's own choice in `asks.json`, beside a policy that is
/// there. Not "no policy file" (C39 (b)), nor the file that came with the open
/// mode, which no account has.
pub(crate) fn account_own_prompt(
    no_policy: bool,
    fallback: derm_core::policy::AskFallback,
    home: &Path,
) -> bool {
    !no_policy && fallback == derm_core::policy::AskFallback::Harness && !asks_are_derms(home)
}

/// Ends the open mode before another preset's policy is written: the policy
/// file cannot show which preset it came from. derm's own `asks.json` goes
/// first, so no other preset is ever read with it; the line that says so. An
/// error when a file is still there, and then no policy may be written.
pub(crate) fn leave_open_mode(home: &Path) -> Result<Option<String>, String> {
    let mut said = None;
    if asks_are_derms(home) {
        let asks = home.join(".derm").join("asks.json");
        std::fs::remove_file(&asks).map_err(|e| format!("{}: {e}", asks.display()))?;
        said = Some(format!(
            "{}: removed, as it came with the open mode: an ask with no approver open is refused again",
            asks.display()
        ));
    }
    end_open_mode(home).map(|()| said)
}

/// Removes the mode file, so that the policy written next is not read with it.
pub(crate) fn end_open_mode(home: &Path) -> Result<(), String> {
    let file = mode_file(home);
    match std::fs::remove_file(&file) {
        Ok(()) => Ok(()),
        // A link or a folder of that name never turned it on.
        Err(e) => match std::fs::symlink_metadata(&file) {
            Ok(m) if m.file_type().is_file() => Err(format!("{}: {e}", file.display())),
            _ => Ok(()),
        },
    }
}

/// Turns the open mode on, after its preset's policy is written. What it
/// wrote, as one line.
pub(crate) fn begin_open_mode(home: &Path) -> Result<String, String> {
    let mode = mode_file(home);
    put_new(&mode, "{\"version\":1,\"mode\":\"open\"}\n")?;
    Ok(format!("{}: the open mode", mode.display()))
}

/// The `asks.json` that hands an unanswered ask to the agent's own prompt
/// (`gate::open` says which prompts, in the open mode), unless one is there
/// already. What it wrote, as one line.
pub(crate) fn begin_own_prompts(home: &Path) -> Result<Option<String>, String> {
    let asks = home.join(".derm").join("asks.json");
    if !no_asks_file(home) {
        return Ok(None);
    }
    put_new(&asks, OWN_ASKS)?;
    Ok(Some(format!(
        "{}: an ask with no approver open goes to the agent's own prompt, where a person sees it",
        asks.display()
    )))
}

/// A new file of the person's alone, never over one or through a link.
fn put_new(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
        .and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Nothing at `~/.derm/asks.json`.
pub(crate) fn no_asks_file(home: &Path) -> bool {
    gone(&home.join(".derm").join("asks.json"))
}

/// Whether a gate started here for the person at `home` is in the open mode.
pub(crate) fn is_open(home: &Path) -> bool {
    let env = crate::gate::daemon::Env::process()
        .with(derm_core::runtime::HOME_VAR, &home.to_string_lossy());
    load_for_hook(&env, &std::env::current_dir().unwrap_or_default())
        .0
        .open
}

/// Whether `cwd` is `~/.derm` or a folder in it.
fn inside_derm(home: &Path, cwd: &Path) -> bool {
    std::fs::canonicalize(home.join(".derm"))
        .is_ok_and(|derm| std::fs::canonicalize(cwd).is_ok_and(|c| c.starts_with(derm)))
}

/// In a chat whose folder is `~/.derm`, what a rule allows asks: a bare file
/// name there is nothing a rule can be held to.
pub(crate) fn ask_inside(policy: &mut derm_core::policy::PolicyFile, home: &Path, cwd: &Path) {
    use derm_core::policy::Action::{Allow, Ask};
    if inside_derm(home, cwd) {
        let allowed = policy.rules.iter_mut().filter(|r| r.action == Allow);
        allowed.for_each(|r| r.action = Ask);
    }
}

/// The paths `policy` is reached by outside `~/.derm`, whose own name is a
/// control file already: the file as named, every link on the way and where
/// they end; its folders below the home folder or below a top folder; and
/// the folder a linked `~/.derm` leads to.
pub(crate) fn own_paths(policy: &Path, home: &Path) -> derm_core::policy::OwnPaths {
    let derm = home.join(".derm");
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let mut files: Vec<PathBuf> = Vec::new();
    let mut at = policy.to_path_buf();
    for _ in 0..40 {
        files.push(at.clone());
        // The same file by its folder's real path.
        if let (Some(dir), Some(name)) = (at.parent(), at.file_name()) {
            files.extend(std::fs::canonicalize(dir).ok().map(|d| d.join(name)));
        }
        match std::fs::read_link(&at) {
            Ok(to) => at = at.parent().unwrap_or(Path::new("/")).join(to),
            Err(_) => break,
        }
    }
    files.extend(std::fs::canonicalize(policy));
    files.retain(|f| !f.starts_with(&derm));
    let mut folders: Vec<PathBuf> = files
        .iter()
        .flat_map(|f| f.ancestors().skip(1))
        .filter(|d| !home.starts_with(d) && d.components().count() > 2)
        .map(Path::to_path_buf)
        .collect();
    folders.extend(std::fs::canonicalize(&derm).ok().filter(|d| *d != derm));
    let all = |v: Vec<PathBuf>| v.iter().map(|p| text(p)).collect::<Vec<_>>();
    derm_core::policy::OwnPaths::new(&all(files), &all(folders), &text(home))
}

/// Nothing at `p`, not even a link. Any other error is not an answer.
fn gone(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// C39 (b): the person has no policy file: nothing at `~/.derm/policy.json`
/// or `~/.derm/gate.json`, in a home that is there and a `~/.derm` that is a
/// folder or not there at all.
pub(crate) fn no_policy_file(home: &Path) -> bool {
    let derm = home.join(".derm");
    let folder = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.is_dir());
    home.is_absolute()
        && folder(home)
        && gone(&derm.join("policy.json"))
        && gone(&derm.join("gate.json"))
        && (gone(&derm) || folder(&derm))
}

/// What becomes of an ask no approver answered. Beside a policy that loaded,
/// `asks.json` decides ([`ask_fallback`]). With no policy file at all it is
/// the harness's own prompt, unless an `asks.json` is there and does not say
/// so (C39 (b)). A policy that is `named` and gone, or there and cannot be
/// used, may hold a deny, so it is refused; an agents' user is always
/// refused, whose home is the agent's. Where a sandbox hides `~/.derm`, only
/// `derm run` can tell: `told` is its word, from the chat's file.
pub(crate) fn unanswered(
    problem: Option<&str>,
    named: bool,
    home: &Path,
    told: bool,
    owner_ok: &dyn Fn(u32) -> bool,
) -> derm_core::policy::AskFallback {
    use super::{daemon, locallog};
    use derm_core::policy::AskFallback::{Harness, Refuse};
    if problem.is_none() {
        return ask_fallback(home, owner_ok);
    }
    #[cfg(unix)]
    let agent = derm_core::owner::trusted_owners().is_some_and(|o| o.agent || o.problem.is_some());
    #[cfg(not(unix))]
    let agent = false;
    if named || agent || Path::new(daemon::VM_MARKER).exists() {
        return Refuse;
    }
    let policy = home.join(".derm").join("policy.json");
    // Seatbelt gives EPERM where a file it hides is looked up.
    let hidden = locallog::kept_away(home, &locallog::System::real()).is_some()
        || std::fs::symlink_metadata(policy)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    let asks = home.join(".derm").join("asks.json");
    match (hidden, told) {
        (true, true) => Harness,
        (true, false) => Refuse,
        _ if !no_policy_file(home) => Refuse,
        _ if gone(&asks) => Harness,
        _ => read_asks(&asks, owner_ok),
    }
}

/// The person's choice in `~/.derm/asks.json`, a control file like the rest
/// of `~/.derm`. Refuse for a file that is missing, a link, not the person's
/// alone or not valid. Nothing else is read for it: not the policy, whatever
/// file that is, and no variable.
pub(crate) fn ask_fallback(
    home: &Path,
    owner_ok: &dyn Fn(u32) -> bool,
) -> derm_core::policy::AskFallback {
    let file = home.join(".derm").join("asks.json");
    if here_the_agent_can_write(home, &file) {
        return derm_core::policy::AskFallback::Refuse;
    }
    read_asks(&file, owner_ok)
}

fn read_asks(file: &Path, owner_ok: &dyn Fn(u32) -> bool) -> derm_core::policy::AskFallback {
    let plain = std::fs::symlink_metadata(file).is_ok_and(|m| m.file_type().is_file());
    plain
        .then(|| read_checked(file, owner_ok).ok())
        .flatten()
        .and_then(|t| derm_core::policy::AsksFile::parse(&t))
        .map_or(derm_core::policy::AskFallback::Refuse, |f| f.ask_fallback)
}

/// Whether `~/.derm` here is the agent's to write: derm's sbx VM, and srt on
/// Linux, where it is a tmpfs of the sandbox and only a file srt bound in
/// (`run/plan.rs`) is the person's.
fn here_the_agent_can_write(home: &Path, file: &Path) -> bool {
    use super::{daemon, locallog};
    if Path::new(daemon::VM_MARKER).exists() {
        return true;
    }
    let sys = locallog::System::real();
    locallog::kept_away(home, &sys).is_some() && !bound_in(file, sys.mountinfo.as_deref())
}

/// Whether `file` is in a tmpfs over `~/.derm` and no mount of its own.
fn made_in_srts_folder(home: &Path, file: &Path) -> bool {
    use super::locallog;
    let sys = locallog::System {
        netdev: None,
        ..locallog::System::real()
    };
    file.exists()
        && locallog::kept_away(home, &sys).is_some()
        && !bound_in(file, sys.mountinfo.as_deref())
}

/// Whether `file`'s real path is itself a mount point.
fn bound_in(file: &Path, mountinfo: Option<&str>) -> bool {
    #[cfg(unix)]
    {
        let real = std::fs::canonicalize(file);
        real.is_ok_and(|r| {
            super::locallog::mount_points(mountinfo.unwrap_or(""))
                .contains(&r.to_string_lossy().into_owned())
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mountinfo);
        false
    }
}

/// The same choice for a chat that runs as an agent account or the agents'
/// user: `asks.json` in this chat's own bridge folder, which `derm run`
/// writes there when the person's own file counts. The folder is the
/// person's, and it is this chat's when it holds this chat's token.
#[cfg(unix)]
fn bridge_fallback(
    env: &super::daemon::Env,
    cwd: &Path,
    policy: &Path,
    bridges: &Path,
) -> derm_core::policy::AskFallback {
    let refuse = derm_core::policy::AskFallback::Refuse;
    let real = |p: &Path| std::fs::canonicalize(p).ok();
    let Some(dir) = policy.parent().and_then(real) else {
        return refuse;
    };
    let placed = real(bridges).is_some_and(|b| {
        dir.strip_prefix(b)
            .is_ok_and(|r| r.components().count() == 2)
    });
    let trusted = |uid: u32| derm_core::owner::owned_by_trusted(uid);
    let kept = read_checked(&dir.join("chat.token"), &trusted).ok();
    let ours = super::daemon::chat_token(env, cwd);
    if !placed || ours.is_none() || kept.as_deref().map(str::trim) != ours.as_deref() {
        return refuse;
    }
    read_asks(&dir.join("asks.json"), &trusted)
}

/// What becomes of an ask no approver answered, as `derm status`, `derm
/// init` and `derm doctor` say it. `none`: there is no policy file.
pub(crate) fn ask_fallback_line(on: bool, none: bool) -> &'static str {
    if on && none {
        "an ask derm's approver does not answer: the agent's own prompt, where it has one (you have no policy file; once ~/.derm/policy.json exists such an ask is refused, unless ~/.derm/asks.json says otherwise)"
    } else if none {
        "an ask derm's approver does not answer: refused (you have no policy file, and ~/.derm/asks.json or this machine keeps the agent's own prompt off)"
    } else if on {
        "an ask derm's approver does not answer: the agent's own prompt, where it has one (askFallback \"harness\" in ~/.derm/asks.json; safe only where nothing but a person can answer that prompt)"
    } else {
        "an ask derm's approver does not answer: refused (the default; askFallback in ~/.derm/asks.json)"
    }
}

/// Which policy file a gate reads, as `derm status` and `derm init` say it.
pub(crate) fn policy_line(home: Option<&Path>) -> String {
    let Some(home) = home else {
        return "policy a gate reads: none (your user record names no home folder)".into();
    };
    let mut out = match super::given::policy_path(home) {
        Err(why) => format!("policy a gate reads: none, so every call asks ({why})"),
        Ok(_) => format!(
            "policy a gate reads: {}",
            super::given::policy_in_use(home).display()
        ),
    };
    if let Some(w) = unused_policy_warning(Some(home)) {
        out.push_str(&format!("\nWARNING: {w}"));
    }
    out
}

/// A `DERM_POLICY` in this shell that gates outside `derm run` refuse on.
pub(crate) fn unused_policy_warning(home: Option<&Path>) -> Option<String> {
    let named = std::env::var_os("DERM_POLICY").filter(|p| !p.is_empty())?;
    super::given::unused_policy(Path::new(&named), home?)
}

/// [`ask_fallback_line`] for the person at `home`.
pub(crate) fn ask_line(home: Option<&Path>) -> &'static str {
    ask_fallback_line(
        asks_go_to_the_harness(home),
        home.is_some_and(no_policy_file),
    )
}

/// Whether such an ask goes to the agent's prompt, as a gate started here
/// reads it.
pub(crate) fn asks_go_to_the_harness(home: Option<&Path>) -> bool {
    let mut env = crate::gate::daemon::Env::process();
    if let Some(h) = home {
        env = env.with(derm_core::runtime::HOME_VAR, &h.to_string_lossy());
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    let (policy, problem) = load_for_hook(&env, &cwd);
    crate::gate::core::LoadedPolicy { policy, problem }.asks_go_to_the_harness()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    /// Inside srt only a file srt bound in is the person's: one the chat
    /// makes in the sandbox's `~/.derm`, or reaches by a link, is not.
    #[test]
    fn derms_own_asks_file_is_no_choice_for_an_account() {
        use crate::gate::policy::{account_own_prompt, begin_own_prompts};
        use derm_core::policy::AskFallback::{Harness, Refuse};
        let home = std::env::temp_dir().join(format!("derm-own-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(home.join(".derm")).unwrap();
        let asks = home.join(".derm/asks.json");
        std::fs::write(&asks, r#"{"version": 1, "askFallback": "harness"}"#).unwrap();
        assert!(account_own_prompt(false, Harness, &home));
        assert!(!account_own_prompt(false, Refuse, &home));
        assert!(!account_own_prompt(true, Harness, &home));
        std::fs::remove_file(&asks).unwrap();
        begin_own_prompts(&home).unwrap();
        assert!(!account_own_prompt(false, Harness, &home));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn c25_only_a_mount_point_is_bound_in() {
        let proc_ = std::path::Path::new("/proc");
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(super::bound_in(proc_, Some(&info)));
        assert!(!super::bound_in(&proc_.join("self/stat"), Some(&info)));
        assert!(!super::bound_in(proc_, None));
    }

    /// An account's chat takes the choice from its own bridge folder: not
    /// from another chat's, and not from a folder that is no bridge.
    #[test]
    fn c25_an_accounts_chat_reads_its_own_bridge_alone() {
        use crate::gate::daemon::Env;
        use derm_core::policy::AskFallback;
        use std::os::unix::fs::PermissionsExt;
        let t = std::env::temp_dir().join(format!("derm-c25-{}", uuid::Uuid::new_v4().simple()));
        let bridges = t.join("derm-agent");
        let (own, other) = (bridges.join("1000/c1-x"), bridges.join("1000/c2-y"));
        let outside = t.join("a/b");
        let put = |p: std::path::PathBuf, text: &str| {
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        };
        let token = "a".repeat(64);
        for (dir, held) in [(&own, "a"), (&other, "b"), (&outside, "a")] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711)).unwrap();
            put(dir.join("chat.token"), &format!("{}\n", held.repeat(64)));
            put(
                dir.join("asks.json"),
                r#"{"version":1,"askFallback":"harness"}"#,
            );
        }
        let env = Env::of(&[("DERM_CHAT_TOKEN", &token)]);
        let says = |env: &Env, dir: &std::path::Path| {
            super::bridge_fallback(env, &t, &dir.join("policy.json"), &bridges)
        };
        assert_eq!(says(&env, &own), AskFallback::Harness);
        assert_eq!(says(&env, &other), AskFallback::Refuse, "another chat's");
        assert_eq!(says(&env, &outside), AskFallback::Refuse, "no bridge");
        assert_eq!(says(&Env::default(), &own), AskFallback::Refuse, "no token");
        std::fs::remove_file(own.join("asks.json")).unwrap();
        assert_eq!(says(&env, &own), AskFallback::Refuse, "none written");
        std::fs::remove_dir_all(&t).unwrap();
    }
}
