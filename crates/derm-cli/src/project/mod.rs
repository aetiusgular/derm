//! `derm project add|list|remove` and the rule that puts a chat in a
//! project (lane PA's; `contracts/projects.md` section 1; plan step P1,
//! Tony's call 16).
//!
//! A project is a folder the person names. Its id is the first 16 hex
//! characters of the SHA-256 of the folder's real path
//! (`derm_core::project::ProjectId`). The registry is
//! `~/.derm/projects.json`, the person's own, which no agent account can
//! reach (every account chat's probe checks `~/.derm` is hidden before it
//! starts, `run/user/chat.rs`), so no chat can name, move or remove a
//! project.
//!
//! A chat belongs to the deepest named folder that holds its working folder
//! by whole path parts. Outside every named folder, a linked git worktree
//! joins the project its common folder sits in, read from git's own link
//! files with no git process run (section 1.5; git `v2.48.0` `setup.c:976-982`
//! and `worktree.c:114-118` for relative links). An agent-account chat in no
//! project is refused (P-C2, `run/user/chat.rs`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
pub mod acl;
#[cfg(target_os = "linux")]
pub mod grant;
#[cfg(all(test, target_os = "linux"))]
mod grant_review_tests;

/// For a test that runs out of descriptors on purpose: a soft
/// RLIMIT_NOFILE that leaves exactly `free` descriptor numbers this process
/// can still open. The limit bounds the number a new descriptor gets, not
/// how many are open (the kernel's `alloc_fd` takes the lowest free number
/// and fails with `EMFILE` when it is not below the limit), so a limit of
/// "the descriptors open now and `free` more" leaves more than `free` when
/// a descriptor inherited from the parent sits high with free numbers below
/// it (A2 round 6: on CI's runner the walk then had room and reached what
/// the test needs it not to reach). Here the lowest `free` numbers not in
/// use are found and the limit is set just above the last of them. The
/// caller runs alone in a child process. Returns the limit as it was.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn nofile_leaving(free: usize) -> libc::rlimit {
    assert!(free > 0);
    let mut was = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a valid out pointer.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut was) }, 0);
    let (mut fd, mut found): (libc::c_int, usize) = (0, 0);
    loop {
        // SAFETY: F_GETFD only reads; -1 with EBADF means the number is free.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EBADF)
            );
            found += 1;
            if found == free {
                break;
            }
        }
        fd += 1;
    }
    let soft = (fd + 1) as libc::rlim_t;
    assert!(soft <= was.rlim_max, "hard limit {} too low", was.rlim_max);
    let low = libc::rlimit {
        rlim_cur: soft,
        rlim_max: was.rlim_max,
    };
    // SAFETY: a valid pointer; lowering the soft limit only.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &low) }, 0);
    was
}

pub use derm_core::project::ProjectId;

/// The registry's file name inside `~/.derm` (0600 in a 0700 folder).
pub const FILE: &str = "projects.json";
/// The registry is read up to this size (contracts/projects.md 1.1).
pub(crate) const MAX_BYTES: u64 = 1024 * 1024;
/// A git link file is read up to this size (section 1.5).
const MAX_GIT_LINK: u64 = 4 * 1024;
/// A project's label (section 1.2).
const MAX_NAME: usize = 120;

/// One named project (contracts/projects.md section 1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    pub id: ProjectId,
    /// The folder's real path, as `add` resolved it.
    pub folder: PathBuf,
    /// The person's label, shown back, never parsed.
    pub name: String,
    /// When it was added, milliseconds since the epoch.
    pub added: i64,
}

/// `~/.derm/projects.json`, parsed whole.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registry {
    pub projects: Vec<Project>,
}

/// How a chat's working folder found its project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// The deepest named folder that holds the working folder, by whole
    /// path parts.
    Folder(Project),
    /// A linked git worktree whose common folder sits in a named project,
    /// read from git's own link files with no git process run (section 1.5).
    Worktree(Project),
    /// No named folder holds it and no worktree rule applies: the start is
    /// refused, naming `derm project add` (P-C2).
    None,
}

impl Found {
    /// The project, when one was found.
    pub fn project(&self) -> Option<&Project> {
        match self {
            Found::Folder(p) | Found::Worktree(p) => Some(p),
            Found::None => None,
        }
    }

    /// `folder`, `worktree` or `none`, for records.
    pub fn how(&self) -> &'static str {
        match self {
            Found::Folder(_) => "folder",
            Found::Worktree(_) => "worktree",
            Found::None => "none",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileShape {
    version: u32,
    projects: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    folder: String,
    name: String,
    added: i64,
    /// Step A4: what derm granted agent accounts for this project
    /// (section 1.6), by number. Absent when nothing was granted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acl: Vec<AclRecord>,
}

#[cfg(target_os = "linux")]
pub use grant::Record as AclRecord;

/// Off Linux no grant is made; the record is still read whole and kept.
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRecord(serde_json::Value);

/// The grant records of each project, by id (kept beside [`Registry`] so its
/// shape, which the contracts' tests build, is unchanged).
pub type Acls = std::collections::BTreeMap<String, Vec<AclRecord>>;

/// The registry's path for a person's home.
pub fn path_in(home: &Path) -> PathBuf {
    home.join(".derm").join(FILE)
}

/// Reads the registry at `path`: the file and every folder above it the
/// person's or root's, not links, the file and its own folder not group or
/// world writable, parsed whole with unknown fields refused (section 1.1).
/// A missing file is an empty registry.
///
/// Folders above the registry's own folder may be root's sticky folders
/// (`/tmp`'s 1777): in a sticky folder only an entry's owner, the folder's
/// owner or root may rename or remove the entry (chmod(1), "restricted
/// deletion flag"; inode(7), `S_ISVTX`), so no other user can swap the
/// person's folder under it. The contract's text says no folder may be
/// group or world writable; that would refuse the base's own red test,
/// whose registry sits under `/tmp`, so this is the lane's reading and a
/// request for P integration (`plans/parallel/acctP_PA.md`).
pub fn load(path: &Path) -> Result<Registry, String> {
    load_full(path).map(|(r, _)| r)
}

/// [`load`], with each project's grant records.
pub fn load_full(path: &Path) -> Result<(Registry, Acls), String> {
    #[cfg(unix)]
    {
        load_unix(path, derm_core::platform::effective_user())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err("derm project: Linux and macOS only for now (agent accounts are Linux only)".into())
    }
}

#[cfg(unix)]
fn load_unix(path: &Path, me: u32) -> Result<(Registry, Acls), String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Registry::default(), Acls::new()))
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
        Ok(_) => {}
    }
    check_folders(path, me)?;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("{}: {e} (a link is refused)", path.display()))?;
    // The checks on the handle that is read, not on the path again (case 226).
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if m.uid() != me && m.uid() != 0 {
        return Err(format!(
            "{} is not yours (uid {}); only you or root may own the project registry",
            path.display(),
            m.uid()
        ));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} can be written by group or others (mode {:o}); make it 0600: chmod 600 {}",
            path.display(),
            m.mode() & 0o7777,
            path.display()
        ));
    }
    if m.len() > MAX_BYTES {
        return Err(format!("{} is over {MAX_BYTES} bytes", path.display()));
    }
    let mut text = String::new();
    f.by_ref()
        .take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    parse_full(&text).map_err(|why| format!("{}: {why}", path.display()))
}

/// Every folder from `/` to the file's own folder: the person's or root's,
/// not a link; the file's own folder not group or world writable; a folder
/// above it group or world writable only when it is root's and sticky.
#[cfg(unix)]
fn check_folders(file: &Path, me: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !file.is_absolute() {
        return Err(format!("{} is not an absolute path", file.display()));
    }
    let own = file
        .parent()
        .ok_or_else(|| format!("{} has no folder", file.display()))?;
    let mut at = PathBuf::new();
    for c in own.components() {
        at.push(c);
        let m = std::fs::symlink_metadata(&at).map_err(|e| format!("{}: {e}", at.display()))?;
        if m.file_type().is_symlink() {
            return Err(format!(
                "{} is a link; the project registry is read only through real folders",
                at.display()
            ));
        }
        if !m.is_dir() {
            return Err(format!("{} is not a folder", at.display()));
        }
        if m.uid() != me && m.uid() != 0 {
            return Err(format!(
                "{} belongs to uid {}, not to you or root",
                at.display(),
                m.uid()
            ));
        }
        let open = m.mode() & 0o022 != 0;
        let sticky_root = m.uid() == 0 && m.mode() & 0o1000 != 0;
        if open && (at == own || !sticky_root) {
            return Err(format!(
                "{} can be written by group or others (mode {:o}), so someone else could replace the project registry",
                at.display(),
                m.mode() & 0o7777
            ));
        }
    }
    Ok(())
}

/// The registry's text, whole or not at all (section 1.2), with each
/// project's grant records (section 1.6): each path a real absolute path as
/// a folder's is, each entry one derm writes.
pub fn parse_full(text: &str) -> Result<(Registry, Acls), String> {
    let f: FileShape =
        serde_json::from_str(text).map_err(|e| format!("is not the expected JSON ({e})"))?;
    if f.version != 1 {
        return Err(format!("version {} is not 1", f.version));
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut folders = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(f.projects.len());
    let mut acls = Acls::new();
    for e in f.projects {
        check_folder_text(&e.folder)?;
        check_name(&e.name)?;
        let want = ProjectId::of_real_path(&e.folder);
        let id = ProjectId::parse(&e.id)
            .ok_or_else(|| format!("{:?} is not a project id (16 of 0-9a-f)", e.id))?;
        if id != want {
            return Err(format!(
                "project {} names {}, whose id is {want}",
                e.id, e.folder
            ));
        }
        if !ids.insert(e.id.clone()) || !folders.insert(e.folder.clone()) {
            return Err(format!("{} or {} is named twice", e.id, e.folder));
        }
        check_acl(&e.acl)?;
        if !e.acl.is_empty() {
            acls.insert(e.id.clone(), e.acl);
        }
        out.push(Project {
            id,
            folder: PathBuf::from(e.folder),
            name: e.name,
            added: e.added,
        });
    }
    Ok((Registry { projects: out }, acls))
}

#[cfg(target_os = "linux")]
fn check_acl(records: &[AclRecord]) -> Result<(), String> {
    for r in records {
        check_folder_text(&r.path).or_else(|e| if r.path == "/" { Ok(()) } else { Err(e) })?;
        let kept_paths = r.kept.iter().map(|k| &k.path);
        let kept_entries = r.kept.iter().flat_map(|k| k.entries.iter());
        for e in r
            .entries
            .iter()
            .chain(&r.listed_before)
            .chain(r.default_before.iter().flatten())
            .chain(kept_paths)
            .chain(kept_entries.clone())
        {
            if e.chars().any(char::is_control) {
                return Err(format!("acl record {e:?} holds a control character"));
            }
        }
        if let Some(bad) = r
            .entries
            .iter()
            .chain(kept_entries)
            .find(|e| acl::parse_entry(e).is_none())
        {
            return Err(format!(
                "acl entry {bad:?} is not user:<uid>:<rwx> or group:<gid>:<rwx>"
            ));
        }
        // Review RA4b-5: a file's identity, `<major>:<minor>:<ino>:<s>.<ns>`.
        let ident = |f: &String| {
            let p: Vec<&str> = f.split([':', '.']).collect();
            p.len() == 5
                && p.iter().enumerate().all(|(i, x)| {
                    let x = if i == 3 {
                        x.strip_prefix('-').unwrap_or(x)
                    } else {
                        x
                    };
                    !x.is_empty() && x.len() <= 20 && x.bytes().all(|b| b.is_ascii_digit())
                })
        };
        if let Some(bad) = r
            .kept
            .iter()
            .filter_map(|k| k.file.as_ref())
            .chain(r.mask_before.iter().filter_map(|w| w.file.as_ref()))
            .find(|f| !ident(f))
        {
            return Err(format!(
                "acl file {bad:?} is not <major>:<minor>:<inode>:<seconds>.<nanoseconds>"
            ));
        }
        // Tony's call C6 (b): each list's mask before the grant, and the
        // entries it cut.
        for w in &r.mask_before {
            check_folder_text(&w.path).or_else(|e| if w.path == "/" { Ok(()) } else { Err(e) })?;
            if w.was().is_none() {
                return Err(format!(
                    "acl maskBefore {:?} is not a mask (rwx) and entries user:<uid>:<rwx>, group:<gid>:<rwx> or group::<rwx>",
                    w.mask.iter().chain(&w.cut).collect::<Vec<_>>()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn check_acl(_: &[AclRecord]) -> Result<(), String> {
    Ok(())
}

/// Absolute, no trailing `/` (but `/` itself is never a project), no `.` or
/// `..` part, no empty part, no NUL or control character (section 1.2).
fn check_folder_text(folder: &str) -> Result<(), String> {
    let bad = !folder.starts_with('/')
        || folder.len() < 2
        || folder.ends_with('/')
        || folder.len() > 4096
        || folder.chars().any(char::is_control)
        || folder[1..]
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..");
    if bad {
        return Err(format!(
            "folder {folder:?} is not an absolute real path with no `.`, `..`, empty part or control character"
        ));
    }
    Ok(())
}

/// 1 to 120 characters, none a control or format character (section 1.2).
fn check_name(name: &str) -> Result<(), String> {
    let n = name.chars().count();
    if n == 0 || n > MAX_NAME || name.chars().any(crate::watch::text::hidden) {
        return Err(format!(
            "name {name:?} must be 1 to {MAX_NAME} characters with no control or format character"
        ));
    }
    Ok(())
}

fn to_text(reg: &Registry, acls: &Acls) -> String {
    let shape = FileShape {
        version: 1,
        projects: reg
            .projects
            .iter()
            .map(|p| Entry {
                id: p.id.as_str().to_string(),
                folder: p.folder.to_string_lossy().into_owned(),
                name: p.name.clone(),
                added: p.added,
                acl: acls.get(p.id.as_str()).cloned().unwrap_or_default(),
            })
            .collect(),
    };
    let mut s = serde_json::to_string_pretty(&shape).unwrap_or_default();
    s.push('\n');
    s
}

/// Whether `outer` holds `inner` by whole path parts (`/a/b` holds `/a/b`
/// and `/a/b/c`, not `/a/bc`).
pub fn holds(outer: &Path, inner: &Path) -> bool {
    inner.starts_with(outer)
}

/// The project a chat started in `cwd` belongs to (section 1.4 and 1.5).
/// `cwd` is taken by its real path.
pub fn find(registry: &Registry, cwd: &Path) -> Found {
    let real = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    if let Some(p) = deepest(registry, &real) {
        return Found::Folder(p.clone());
    }
    match worktree_common(&real).and_then(|common| deepest(registry, &common).cloned()) {
        Some(p) => Found::Worktree(p),
        None => Found::None,
    }
}

fn deepest<'a>(registry: &'a Registry, real: &Path) -> Option<&'a Project> {
    registry
        .projects
        .iter()
        .filter(|p| holds(&p.folder, real))
        .max_by_key(|p| p.folder.components().count())
}

/// The real path of the git common folder of the linked worktree that holds
/// `real`, when git's own links hold both ways (section 1.5). Runs no git.
pub(crate) fn worktree_common(real: &Path) -> Option<PathBuf> {
    // 1. The first folder upwards that holds `.git`.
    let mut dot_git = None;
    for dir in real.ancestors() {
        let cand = dir.join(".git");
        match std::fs::symlink_metadata(&cand) {
            Ok(m) if m.is_dir() => return None,
            Ok(m) if m.file_type().is_file() => {
                dot_git = Some(cand);
                break;
            }
            // A link, a device or anything else is no worktree of git's.
            Ok(_) => return None,
            Err(_) => continue,
        }
    }
    let dot_git = dot_git?;
    let holder = dot_git.parent()?;
    // 2. `gitdir: <path>`, relative to the `.git` file's folder.
    let line = read_link_file(&dot_git)?;
    let gd_text = line.strip_prefix("gitdir:")?.trim();
    let gd = std::fs::canonicalize(join_git(holder, gd_text)?).ok()?;
    let parent = gd.parent()?;
    if parent.file_name()? != "worktrees" || gd.file_name().is_none() {
        return None;
    }
    // 3. The back-link names this `.git` file, relative to `<gd>/`.
    let back = read_link_file(&gd.join("gitdir"))?;
    let back = std::fs::canonicalize(join_git(&gd, back.trim())?).ok()?;
    if back != std::fs::canonicalize(&dot_git).ok()? {
        return None;
    }
    // 4. `commondir`, relative to `<gd>`.
    let common = read_link_file(&gd.join("commondir"))?;
    std::fs::canonicalize(join_git(&gd, common.trim())?).ok()
}

/// `text` joined to `base` when relative, as git joins its links; `None`
/// for an empty value or one holding a NUL.
fn join_git(base: &Path, text: &str) -> Option<PathBuf> {
    if text.is_empty() || text.contains('\0') {
        return None;
    }
    let p = Path::new(text);
    Some(if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    })
}

/// A git link file: a regular file, not a link, at most 4 KiB, its first
/// line.
fn read_link_file(p: &Path) -> Option<String> {
    use std::io::Read;
    let m = std::fs::symlink_metadata(p).ok()?;
    if !m.file_type().is_file() || m.len() > MAX_GIT_LINK {
        return None;
    }
    let mut f = open_nofollow(p)?;
    let mut text = String::new();
    f.by_ref()
        .take(MAX_GIT_LINK + 1)
        .read_to_string(&mut text)
        .ok()?;
    Some(text.lines().next().unwrap_or("").to_string())
}

#[cfg(unix)]
fn open_nofollow(p: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .ok()
}

#[cfg(not(unix))]
fn open_nofollow(p: &Path) -> Option<std::fs::File> {
    std::fs::File::open(p).ok()
}

const USAGE: &str = "usage: derm project add <folder> [--name <label>] [--nested]
       derm project list [--json]
       derm project remove <id|folder>

A project is a folder you name; it can hold repositories and local files.
Every chat on an agent account belongs to the deepest named folder that
holds its working folder; chats in one project share it, chats in different
projects share nothing unless you allow it.";

/// `derm project <add|list|remove> ...`.
pub fn main(args: &[String]) -> u8 {
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let Some(home) = derm_core::runtime::home_dir() else {
        eprintln!("derm project: your home folder could not be found");
        return 1;
    };
    run(
        args,
        &home,
        inside_a_chat(),
        &installed_accounts,
        &mut out,
        &mut err,
    )
}

/// The agent accounts a grant is for: every account in
/// `/etc/derm/agents.json`, read by the one trusted reader. None off Linux.
/// The file not being there is no account; a file the reader refuses is
/// named, and no grant is made (a grant is never made from a file derm does
/// not trust).
pub type Accounts<'a> = &'a dyn Fn() -> Result<Vec<(String, u32)>, String>;

fn installed_accounts() -> Result<Vec<(String, u32)>, String> {
    #[cfg(target_os = "linux")]
    {
        crate::agents::registry::load(Path::new(crate::agents::registry::PATH), Path::new("/"), 0)
            .map(|a| a.into_iter().map(|a| (a.name, a.uid)).collect())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }
}

/// A chat token in the environment, or a `derm run` among the ancestors
/// (case 147's best effort, as `derm setup` and `derm agents` do).
fn inside_a_chat() -> Option<String> {
    for v in ["DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"] {
        if std::env::var_os(v).is_some_and(|x| !x.is_empty()) {
            return Some(format!("{v} is set, so this runs inside a derm run chat"));
        }
    }
    #[cfg(unix)]
    {
        let me = std::process::id();
        if let Some(p) = derm_core::peer::derm_run_ancestor(me) {
            return Some(format!("a derm run (pid {p}) started this"));
        }
    }
    None
}

fn run(
    args: &[String],
    home: &Path,
    in_chat: Option<String>,
    accounts: Accounts,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    let verb = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or(&[]);
    let file = path_in(home);
    match verb {
        Some("list") => list(&file, rest, out, err),
        Some(v @ ("add" | "remove")) => {
            if let Some(why) = in_chat {
                let _ = writeln!(
                    err,
                    "derm project {v}: refused inside a chat ({why}); an agent does not name or remove projects. Run it in your own terminal"
                );
                return 1;
            }
            if v == "add" {
                add(&file, home, rest, accounts, out, err)
            } else {
                remove(&file, rest, accounts, out, err)
            }
        }
        Some("-h" | "--help" | "help") => {
            let _ = writeln!(out, "{USAGE}");
            0
        }
        _ => {
            let _ = writeln!(err, "{USAGE}");
            2
        }
    }
}

fn list(
    file: &Path,
    rest: &[String],
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    let json = match rest {
        [] => false,
        [f] if f == "--json" => true,
        _ => {
            let _ = writeln!(err, "{USAGE}");
            return 2;
        }
    };
    let reg = match load(file) {
        Ok(r) => r,
        Err(why) => {
            let _ = writeln!(err, "derm project list: {why}");
            return 1;
        }
    };
    if json {
        let v: serde_json::Value =
            serde_json::from_str(&to_text(&reg, &Acls::new())).unwrap_or(serde_json::Value::Null);
        let _ = writeln!(out, "{}", v["projects"]);
        return 0;
    }
    if reg.projects.is_empty() {
        let _ = writeln!(out, "no projects; name one with: derm project add <folder>");
    }
    for p in &reg.projects {
        let _ = writeln!(
            out,
            "{}\t{}\t{}",
            p.id,
            p.folder.display(),
            crate::watch::text::clean(&p.name, MAX_NAME)
        );
    }
    0
}

fn add(
    file: &Path,
    home: &Path,
    rest: &[String],
    accounts: Accounts,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    let mut folder: Option<&str> = None;
    let mut name: Option<String> = None;
    let mut nested = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--name" if i + 1 < rest.len() => {
                name = Some(rest[i + 1].clone());
                i += 1;
            }
            "--nested" => nested = true,
            a if !a.starts_with('-') && folder.is_none() => folder = Some(a),
            _ => {
                let _ = writeln!(err, "{USAGE}");
                return 2;
            }
        }
        i += 1;
    }
    let Some(folder) = folder else {
        let _ = writeln!(err, "{USAGE}");
        return 2;
    };
    let fail = |err: &mut dyn std::io::Write, why: String| -> u8 {
        let _ = writeln!(err, "derm project add: {why}");
        1
    };
    let real = match std::fs::canonicalize(folder) {
        Ok(r) => r,
        Err(e) => return fail(err, format!("{folder}: {e}")),
    };
    if !real.is_dir() {
        return fail(err, format!("{} is not a folder", real.display()));
    }
    let real_text = real.to_string_lossy().into_owned();
    if let Err(why) = check_folder_text(&real_text) {
        return fail(err, why);
    }
    let real_home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if real == real_home {
        return fail(
            err,
            "your home folder itself is not a project: name a folder inside it".into(),
        );
    }
    if holds(&real_home.join(".derm"), &real) {
        return fail(err, "a folder inside ~/.derm is not a project".into());
    }
    let name = name.unwrap_or_else(|| {
        real.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| real_text.clone())
    });
    if let Err(why) = check_name(&name) {
        return fail(err, why);
    }
    let (mut reg, mut acls) = match load_full(file) {
        Ok(r) => r,
        Err(why) => return fail(err, why),
    };
    if let Some(p) = reg.projects.iter().find(|p| p.folder == real) {
        return fail(
            err,
            format!("{} is already project {}", real.display(), p.id),
        );
    }
    if !nested {
        if let Some(p) = reg
            .projects
            .iter()
            .find(|p| holds(&p.folder, &real) || holds(&real, &p.folder))
        {
            return fail(
                err,
                format!(
                    "{} is inside or above project {} ({}); chats there would move to the deepest one. Add --nested if that is what you want",
                    real.display(),
                    p.id,
                    p.folder.display()
                ),
            );
        }
    }
    let added = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let id = ProjectId::of_real_path(&real_text);
    // Step A4: each agent account gets the project by access list; a
    // refusal writes nothing. Review F3: the registry names the project,
    // with a provisional record of the grant, before the grant writes
    // anything, so a grant that stops part way leaves a record that `derm
    // project remove` and the uninstaller find, and its entries are never
    // read later as the person's own; the grant's records replace it.
    let (who, mut notes) = grantees(accounts);
    let mut partial = false;
    let others: Vec<AclRecord> = acls.values().flatten().cloned().collect();
    reg.projects.push(Project {
        id: id.clone(),
        folder: real.clone(),
        name,
        added,
    });
    let ahead = provisional_for(&real, &who);
    if !ahead.is_empty() {
        acls.insert(id.as_str().to_string(), ahead);
    }
    if let Err(why) = save(file, &reg, &acls) {
        return fail(err, why);
    }
    if !who.is_empty() {
        let room = room_left(&reg, &acls, acls.get(id.as_str()).map_or(0, Vec::len));
        match grant_with(&real, &who, &others, room) {
            Ok((records, n, part)) => {
                partial = part;
                notes.extend(n);
                if records.is_empty() {
                    acls.remove(id.as_str());
                } else {
                    acls.insert(id.as_str().to_string(), records);
                }
            }
            Err(why) => {
                // Nothing of the grant stays (it refuses before it writes,
                // and puts back what it wrote); the project goes too. Were
                // this save to fail, the provisional record stays for
                // `derm project remove`.
                reg.projects.pop();
                acls.remove(id.as_str());
                let _ = save(file, &reg, &acls);
                return fail(err, why);
            }
        }
        if stop_here("add") {
            return 99;
        }
        if let Err(why) = save(file, &reg, &acls) {
            return fail(
                err,
                format!(
                    "{why}; the project stays named with its grant recorded as unfinished: derm project remove {} takes it back",
                    real.display()
                ),
            );
        }
    }
    for n in &notes {
        let _ = writeln!(err, "derm project add: {n}");
    }
    let _ = writeln!(out, "{id}\t{}", real.display());
    // Review D3 (A2 round 4): a grant given in part is added, and says so
    // in its exit code too.
    if partial {
        PARTIAL
    } else {
        0
    }
}

/// `derm project add`'s and `derm agents add`'s exit code when the project
/// is added (or the account set up) but an account was given a project only
/// in part (review D3, A2 round 4; `contracts/projects.md` 1.4).
pub const PARTIAL: u8 = 3;

#[cfg(test)]
thread_local! {
    /// Review F3's tests: stop `add` or `remove` where a crash would.
    static TEST_STOP: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Whether a test stops the run here, as a crash would.
fn stop_here(at: &str) -> bool {
    #[cfg(test)]
    if TEST_STOP.with(|s| s.get()) == Some(at) {
        return true;
    }
    let _ = at;
    false
}

/// The accounts a grant is for, and a line when they cannot be read (no
/// grant then).
fn grantees(accounts: Accounts) -> (Vec<(String, u32)>, Vec<String>) {
    if !cfg!(target_os = "linux") {
        return (vec![], vec![]);
    }
    match accounts() {
        Ok(a) => (a, vec![]),
        Err(why) => (
            vec![],
            vec![format!("no agent account was given this project: {why}")],
        ),
    }
}

/// The provisional record a grant leaves before it writes (review F3).
#[cfg(target_os = "linux")]
fn provisional_for(real: &Path, who: &[(String, u32)]) -> Vec<AclRecord> {
    if who.is_empty() {
        return vec![];
    }
    grant::provisional(
        real,
        derm_core::platform::effective_user(),
        &grantees_of(who),
    )
}

#[cfg(not(target_os = "linux"))]
fn provisional_for(_: &Path, _: &[(String, u32)]) -> Vec<AclRecord> {
    vec![]
}

#[cfg(target_os = "linux")]
fn grantees_of(who: &[(String, u32)]) -> Vec<grant::Grantee> {
    who.iter()
        .map(|(name, uid)| grant::Grantee {
            name: name.clone(),
            uid: *uid,
        })
        .collect()
}

/// The grant for `real` to `who`, as records and lines for the person;
/// `others` are the other projects' records.
#[cfg(target_os = "linux")]
fn grant_with(
    real: &Path,
    who: &[(String, u32)],
    others: &[AclRecord],
    room: usize,
) -> Result<(Vec<AclRecord>, Vec<String>, bool), String> {
    let who = grantees_of(who);
    let g = grant::grant_in(
        real,
        derm_core::platform::effective_user(),
        &who,
        grant::group_id(),
        others,
        room,
    )?;
    let mut notes = g.notes;
    let names: Vec<&str> = who.iter().map(|w| w.name.as_str()).collect();
    notes.push(if g.partial {
        format!(
            "gave {} this project by access list only in part: what is named above was not given. derm project remove takes back what was given; then derm project add gives it again",
            names.join(", ")
        )
    } else {
        format!(
            "gave {} this project by access list (and search on the folders above it that needed it); derm project remove takes it back",
            names.join(", ")
        )
    });
    Ok((g.records, notes, g.partial))
}

#[cfg(not(target_os = "linux"))]
fn grant_with(
    _: &Path,
    _: &[(String, u32)],
    _: &[AclRecord],
    _: usize,
) -> Result<(Vec<AclRecord>, Vec<String>, bool), String> {
    Ok((vec![], vec![], false))
}

/// Step A4 (`derm agents add` and `derm init`, after the installer): gives
/// `accounts` every project the person registered, as `derm project add`
/// would, and records the grants. Lines for the person: what each project
/// got, or why not (a refusal for one project does not stop the others),
/// and whether a project was given only in part (review D3).
#[cfg(target_os = "linux")]
pub fn grant_registered(
    home: &Path,
    accounts: &[(String, u32)],
) -> Result<(Vec<String>, bool), String> {
    let file = path_in(home);
    let (reg, mut acls) = load_full(&file)?;
    let who: Vec<grant::Grantee> = accounts
        .iter()
        .map(|(name, uid)| grant::Grantee {
            name: name.clone(),
            uid: *uid,
        })
        .collect();
    let mut notes = Vec::new();
    let mut partial = false;
    if who.is_empty() || reg.projects.is_empty() {
        return Ok((notes, partial));
    }
    let me = derm_core::platform::effective_user();
    let gid = grant::group_id();
    for p in &reg.projects {
        let others: Vec<AclRecord> = acls.values().flatten().cloned().collect();
        // Review F3: the grant's provisional record is saved before it
        // writes, and replaced by its own records after.
        let key = p.id.as_str().to_string();
        let had = acls.get(&key).map_or(0, Vec::len);
        let ahead = grant::provisional(&p.folder, me, &who);
        let n = ahead.len();
        acls.entry(key.clone()).or_default().extend(ahead);
        save(&file, &reg, &acls)?;
        let room = room_left(&reg, &acls, n);
        let mine = acls.entry(key.clone()).or_default();
        mine.truncate(had);
        match grant::grant_in(&p.folder, me, &who, gid, &others, room) {
            Ok(g) => {
                notes.extend(g.notes);
                partial |= g.partial;
                notes.push(if g.partial {
                    format!(
                        "{}: given by access list only in part (what is named above was not given)",
                        p.folder.display()
                    )
                } else {
                    format!("{}: given by access list", p.folder.display())
                });
                mine.extend(g.records);
            }
            Err(why) => notes.push(format!("{}: not given: {why}", p.folder.display())),
        }
        if mine.is_empty() {
            acls.remove(&key);
        }
        save(&file, &reg, &acls)?;
    }
    Ok((notes, partial))
}

/// The projects `grant_registered` would give a new account, for the plan
/// shown before the yes.
pub fn registered_folders(home: &Path) -> Vec<PathBuf> {
    load(&path_in(home))
        .map(|r| r.projects.into_iter().map(|p| p.folder).collect())
        .unwrap_or_default()
}

/// Takes back `records` (project `id`'s), keeping what the other projects'
/// records still name; lines for the person, and how many paths it did not
/// walk or could not take back that a later run may (review D1).
#[cfg(target_os = "linux")]
fn undo_for(
    records: &[AclRecord],
    acls: &Acls,
    id: &str,
    accounts: Accounts,
) -> (Vec<String>, usize) {
    let others: Vec<AclRecord> = acls
        .iter()
        .filter(|(k, _)| k.as_str() != id)
        .flat_map(|(_, v)| v.iter().cloned())
        .collect();
    let known = accounts().unwrap_or_default();
    let u = grant::undo_all(
        records,
        &others,
        derm_core::platform::effective_user(),
        &|uid| {
            known
                .iter()
                .find(|(_, u)| *u == uid)
                .map(|(n, _)| n.clone())
        },
    );
    (u.notes, u.left)
}

#[cfg(not(target_os = "linux"))]
fn undo_for(_: &[AclRecord], _: &Acls, _: &str, _: Accounts) -> (Vec<String>, usize) {
    (vec![], 0)
}

fn remove(
    file: &Path,
    rest: &[String],
    accounts: Accounts,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    let [which] = rest else {
        let _ = writeln!(err, "{USAGE}");
        return 2;
    };
    let (mut reg, mut acls) = match load_full(file) {
        Ok(r) => r,
        Err(why) => {
            let _ = writeln!(err, "derm project remove: {why}");
            return 1;
        }
    };
    let real = std::fs::canonicalize(which).ok();
    let Some(i) = reg.projects.iter().position(|p| {
        p.id.as_str() == which.as_str()
            || p.folder == Path::new(which)
            || real.as_deref() == Some(p.folder.as_path())
    }) else {
        let _ = writeln!(
            err,
            "derm project remove: {which} is no project (derm project list)"
        );
        return 1;
    };
    // Step A4 (Tony's call C-1 (a)): the grant is taken back here, exactly
    // the recorded entries; what only the account or root can change is
    // named with its line. Review F3: taken back before the registry drops
    // the project and its records, so a remove that stops part way leaves
    // them for the next one (each step of the undo can run twice).
    let id = reg.projects[i].id.clone();
    let records = acls.get(id.as_str()).cloned().unwrap_or_default();
    let (notes, left) = undo_for(&records, &acls, id.as_str(), accounts);
    for n in notes {
        let _ = writeln!(out, "derm project remove: {n}");
    }
    if stop_here("remove") {
        return 99;
    }
    // Review D1 (A2 round 4): what the undo did not walk or could not take
    // back keeps the project and its record, so a later remove finishes it;
    // dropping them left the account's entries with nothing to find them.
    if left > 0 {
        let _ = writeln!(
            err,
            "derm project remove: not finished: {left} {} not walked or not taken back (named above), so {} and derm's record of its grant stay. When each can be reached, or its entries are taken off with the line given, run derm project remove {} again to finish",
            if left == 1 { "path was" } else { "paths were" },
            id,
            id
        );
        return 1;
    }
    let p = reg.projects.remove(i);
    acls.remove(p.id.as_str());
    if let Err(why) = save(file, &reg, &acls) {
        let _ = writeln!(
            err,
            "derm project remove: {why}; the grant was taken back, and the project is still named: run it again"
        );
        return 1;
    }
    let _ = writeln!(
        out,
        "removed {} ({}); its folders under each agent account (/var/lib/derm/agents/<slug>/projects/{}) stay until derm agents cleans them",
        p.id,
        p.folder.display(),
        p.id
    );
    0
}

/// What a grant's tree record may take of the registry (review N1, A2 round
/// 3): the reader's limit, less the registry as saved with the grant's `n`
/// provisional records, less room for what the grant's own records on the
/// project and the folders above it hold besides (its stored masks).
#[cfg(target_os = "linux")]
fn room_left(reg: &Registry, acls: &Acls, n: usize) -> usize {
    let now = to_text(reg, acls).len();
    (MAX_BYTES as usize).saturating_sub(now + 4096 + 512 * n)
}

#[cfg(not(target_os = "linux"))]
fn room_left(_: &Registry, _: &Acls, _: usize) -> usize {
    0
}

/// A new 0600 file beside the registry, renamed over it; `~/.derm` made 0700
/// when it is not there. A registry over the reader's limit is refused and
/// nothing is written (review N1, A2 round 3: one was written, and `derm
/// project remove` could then not read it to take a grant back).
fn save(file: &Path, reg: &Registry, acls: &Acls) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let text = to_text(reg, acls);
        if text.len() as u64 > MAX_BYTES {
            return Err(format!(
                "{} would be {} bytes, over the {MAX_BYTES} it is read up to; not written",
                file.display(),
                text.len()
            ));
        }
        let dir = file
            .parent()
            .ok_or_else(|| format!("{} has no folder", file.display()))?;
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        check_folders(file, derm_core::platform::effective_user())?;
        let tmp = dir.join(format!(
            ".{FILE}.{}.{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        let done = f
            .write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .and_then(|()| std::fs::rename(&tmp, file));
        if let Err(e) = done {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{}: {e}", file.display()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, reg, acls);
        Err("derm project: Linux and macOS only for now".into())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(n: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!(
            "dpa-{n}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Tmp(std::fs::canonicalize(&p).unwrap())
    }
    fn mode(p: &Path, m: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }
    fn cli(home: &Path, args: &[&str], chat: Option<&str>) -> (u8, String, String) {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = run(
            &a,
            home,
            chat.map(str::to_string),
            &|| Ok(vec![]),
            &mut o,
            &mut e,
        );
        (
            code,
            String::from_utf8(o).unwrap(),
            String::from_utf8(e).unwrap(),
        )
    }

    #[test]
    fn add_list_remove_round_trip_and_the_file_is_private() {
        let t = tmp("cli");
        let home = t.0.join("home");
        let work = home.join("work");
        std::fs::create_dir_all(work.join("sub")).unwrap();
        mode(&home, 0o700);
        let (c, o, e) = cli(&home, &["add", work.to_str().unwrap()], None);
        assert_eq!(c, 0, "{e}");
        let id = ProjectId::of_real_path(work.to_str().unwrap());
        assert!(o.starts_with(id.as_str()), "{o}");
        let file = path_in(&home);
        let m = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600);
        let dm = std::fs::metadata(home.join(".derm"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dm, 0o700);
        // Twice, a nested one, home, ~/.derm, `/`: refused.
        assert_eq!(cli(&home, &["add", work.to_str().unwrap()], None).0, 1);
        let (c, _, e) = cli(&home, &["add", work.join("sub").to_str().unwrap()], None);
        assert!(c == 1 && e.contains("--nested"), "{e}");
        assert_eq!(
            cli(
                &home,
                &[
                    "add",
                    work.join("sub").to_str().unwrap(),
                    "--nested",
                    "--name",
                    "s"
                ],
                None
            )
            .0,
            0
        );
        assert!(cli(&home, &["add", home.to_str().unwrap()], None)
            .2
            .contains("home folder"));
        assert!(
            cli(&home, &["add", home.join(".derm").to_str().unwrap()], None)
                .2
                .contains("~/.derm")
        );
        assert!(cli(&home, &["add", "/"], None)
            .2
            .contains("not an absolute real path"));
        // A label with a format character is refused.
        let other = home.join("other");
        std::fs::create_dir_all(&other).unwrap();
        assert!(cli(
            &home,
            &["add", other.to_str().unwrap(), "--name", "a\u{202e}b"],
            None
        )
        .2
        .contains("format character"));
        let (c, o, _) = cli(&home, &["list"], None);
        assert_eq!(c, 0);
        assert_eq!(o.lines().count(), 2, "{o}");
        let (_, j, _) = cli(&home, &["list", "--json"], None);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 2);
        let (c, o, _) = cli(&home, &["remove", id.as_str()], None);
        assert!(
            c == 0 && o.contains("stay until derm agents cleans them"),
            "{o}"
        );
        assert_eq!(load(&file).unwrap().projects.len(), 1);
        assert_eq!(cli(&home, &["remove", id.as_str()], None).0, 1);
    }

    #[test]
    fn add_and_remove_are_refused_inside_a_chat_and_list_is_not() {
        let t = tmp("chat");
        let w = t.0.join("w");
        std::fs::create_dir_all(&w).unwrap();
        let (c, _, e) = cli(
            &t.0,
            &["add", w.to_str().unwrap()],
            Some("DERM_CHAT_TOKEN is set"),
        );
        assert!(c == 1 && e.contains("inside a chat"), "{e}");
        assert!(!path_in(&t.0).exists());
        assert_eq!(cli(&t.0, &["remove", "x"], Some("x")).0, 1);
        assert_eq!(cli(&t.0, &["list"], Some("x")).0, 0);
    }

    #[test]
    fn the_registry_is_refused_through_a_link_or_an_open_folder_or_a_wrong_id() {
        let t = tmp("reg");
        let dir = t.0.join(".derm");
        std::fs::create_dir_all(&dir).unwrap();
        mode(&dir, 0o700);
        let file = dir.join(FILE);
        let good = r#"{"version":1,"projects":[{"id":"6853732bf2a99f2b","folder":"/home/u/work","name":"work","added":1}]}"#;
        std::fs::write(&file, good).unwrap();
        mode(&file, 0o600);
        assert_eq!(load(&file).unwrap().projects.len(), 1);
        // A link to it.
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(load(&link).is_err());
        // Its own folder open to others, sticky or not.
        for m in [0o777, 0o1777, 0o770] {
            mode(&dir, m);
            assert!(
                load(&file).unwrap_err().contains("group or others"),
                "{m:o}"
            );
        }
        mode(&dir, 0o700);
        // An id that is not its folder's, a folder with `..`, a duplicate,
        // a version 2, a missing file.
        for bad in [
            r#"{"version":1,"projects":[{"id":"0000000000000000","folder":"/home/u/work","name":"w","added":1}]}"#,
            r#"{"version":1,"projects":[{"id":"6853732bf2a99f2b","folder":"/home/u/../work","name":"w","added":1}]}"#,
            r#"{"version":2,"projects":[]}"#,
            r#"{"version":1,"projects":[{"id":"6853732bf2a99f2b","folder":"/home/u/work","name":"w","added":1,"x":1}]}"#,
        ] {
            std::fs::write(&file, bad).unwrap();
            assert!(load(&file).is_err(), "{bad}");
        }
        let two = format!(
            r#"{{"version":1,"projects":[{e},{e}]}}"#,
            e = r#"{"id":"6853732bf2a99f2b","folder":"/home/u/work","name":"w","added":1}"#
        );
        std::fs::write(&file, two).unwrap();
        assert!(load(&file).unwrap_err().contains("twice"));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(load(&file).unwrap(), Registry::default());
    }

    #[test]
    fn whole_parts_only_and_the_deepest_wins() {
        let reg = Registry {
            projects: vec![
                Project {
                    id: ProjectId::of_real_path("/nonexistent-dpa/a"),
                    folder: "/nonexistent-dpa/a".into(),
                    name: "a".into(),
                    added: 0,
                },
                Project {
                    id: ProjectId::of_real_path("/nonexistent-dpa/a/b"),
                    folder: "/nonexistent-dpa/a/b".into(),
                    name: "b".into(),
                    added: 0,
                },
            ],
        };
        let name = |p: &str| find(&reg, Path::new(p)).project().map(|x| x.name.clone());
        assert_eq!(name("/nonexistent-dpa/a/b/c").as_deref(), Some("b"));
        assert_eq!(name("/nonexistent-dpa/a/bc").as_deref(), Some("a"));
        assert_eq!(name("/nonexistent-dpa/a").as_deref(), Some("a"));
        assert_eq!(name("/nonexistent-dpa/ab"), None);
    }

    /// The base's red test (`pa_the_nearest_named_folder_and_a_relative_
    /// worktree_find_their_project`) with the back-link git 2.48 writes:
    /// `write_worktree_linking_files` writes `relative_path(<worktree>,
    /// <gitdir>)` + `/.git` (git `v2.48.0` `worktree.c:1040-1042`), and the
    /// reader strips `/.git` and joins it to `worktrees/<id>/`
    /// (`worktree.c:107-117`). From `work/repo/.git/worktrees/wt` to `wt`
    /// that is five `..`; the base test writes four, which names
    /// `work/wt/.git` (request PA-1).
    #[test]
    fn a_relative_worktree_as_git_2_48_writes_it_joins_its_project() {
        let t = tmp("rwt");
        for d in ["work/repo/.git/worktrees/wt", "wt", "evil"] {
            std::fs::create_dir_all(t.0.join(d)).unwrap();
        }
        std::fs::write(
            t.0.join("wt/.git"),
            "gitdir: ../work/repo/.git/worktrees/wt\n",
        )
        .unwrap();
        let gd = t.0.join("work/repo/.git/worktrees/wt");
        std::fs::write(gd.join("gitdir"), "../../../../../wt/.git\n").unwrap();
        std::fs::write(gd.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            t.0.join("evil/.git"),
            "gitdir: ../work/repo/.git/worktrees/wt\n",
        )
        .unwrap();
        let work = t.0.join("work");
        let reg = Registry {
            projects: vec![Project {
                id: ProjectId::of_real_path(work.to_str().unwrap()),
                folder: work.clone(),
                name: "work".into(),
                added: 0,
            }],
        };
        assert_eq!(find(&reg, &t.0.join("wt")).how(), "worktree");
        assert_eq!(find(&reg, &t.0.join("evil")).how(), "none");
        // The base test's four `..` name `work/wt/.git`: not this worktree.
        std::fs::write(gd.join("gitdir"), "../../../../wt/.git\n").unwrap();
        assert_eq!(find(&reg, &t.0.join("wt")).how(), "none");
    }

    #[test]
    fn an_absolute_worktree_link_as_git_2_43_writes_it_joins_its_project() {
        // git 2.43.0 run here: `.git` holds `gitdir: <abs>/.git/worktrees/<n>`,
        // the back-link is absolute, `commondir` is `../..`.
        let t = tmp("wt");
        let repo = t.0.join("repo");
        let wt = t.0.join("wt");
        let gd = repo.join(".git/worktrees/wt");
        std::fs::create_dir_all(&gd).unwrap();
        std::fs::create_dir_all(wt.join("deep")).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", gd.display())).unwrap();
        std::fs::write(
            gd.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        std::fs::write(gd.join("commondir"), "../..\n").unwrap();
        let reg = Registry {
            projects: vec![Project {
                id: ProjectId::of_real_path(repo.to_str().unwrap()),
                folder: repo.clone(),
                name: "repo".into(),
                added: 0,
            }],
        };
        assert_eq!(find(&reg, &wt.join("deep")).how(), "worktree");
        // A `.git` that is a link is not git's worktree file.
        std::fs::remove_file(wt.join(".git")).unwrap();
        std::os::unix::fs::symlink(repo.join("x"), wt.join(".git")).unwrap();
        assert_eq!(find(&reg, &wt).how(), "none");
    }

    /// Fix round 1 (reviews RA4-1, RA4-3): the record's new fields are read
    /// and written back whole; an entry in `kept` that is not one derm
    /// writes, or a path with a control character, refuses the file.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_acl_records_new_fields_round_trip_and_are_checked() {
        let id = ProjectId::of_real_path("/home/p/proj");
        let text = serde_json::json!({"version": 1, "projects": [{
        "id": id.as_str(), "folder": "/home/p/proj", "name": "proj", "added": 0,
        "acl": [
            {"path": "/home/p/proj", "hadAcl": true, "hadDefault": false,
             "entries": ["user:996:rwx", "default:user:996:rwx"]},
            {"path": "/home/p/proj", "hadAcl": false, "hadDefault": false,
             "entries": ["user:996:rwx"], "tree": true,
             "listedBefore": ["/home/p/proj/a"], "defaultBefore": [],
             "kept": [{"path": "/home/p/proj/a", "entries": ["user:996:r--"]}]}
        ]}]})
        .to_string();
        let (reg, acls) = parse_full(&text).unwrap();
        let back: serde_json::Value = serde_json::from_str(&to_text(&reg, &acls)).unwrap();
        let want: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, want);
        let bad = text.replace("user:996:r--", "mask::r--");
        assert!(parse_full(&bad).unwrap_err().contains("mask::r--"));
        let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
        v["projects"][0]["acl"][1]["kept"][0]["path"] = "/home/p/proj/a\u{7}".into();
        assert!(parse_full(&v.to_string()).unwrap_err().contains("control"));
    }

    /// A2 (Tony's call C6 (b), review RA4b-5): `maskBefore` and the files'
    /// identities are read and written back whole; a mask or a cut entry
    /// that is not one derm writes, or an identity of another shape,
    /// refuses the file.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_stored_masks_and_file_identities_round_trip_and_are_checked() {
        let id = ProjectId::of_real_path("/home/p/proj");
        let text = serde_json::json!({"version": 1, "projects": [{
        "id": id.as_str(), "folder": "/home/p/proj", "name": "proj", "added": 0,
        "acl": [
            {"path": "/home/p/proj", "hadAcl": true, "hadDefault": true,
             "entries": ["user:996:rwx", "default:user:996:rwx"],
             "maskBefore": [
                {"path": "/home/p/proj", "mask": "r-x",
                 "cut": ["user:54400:rwx", "group::rwx"]},
                {"path": "/home/p/proj", "default": true}]},
            {"path": "/home/p/proj", "hadAcl": false, "hadDefault": false,
             "entries": ["user:996:rwx"], "tree": true, "defaultBefore": [],
             "kept": [{"path": "/home/p/proj/a", "entries": ["user:996:r--"],
                       "file": "254:0:1237730:1796494872.123"}],
             "maskBefore": [{"path": "/home/p/proj/b", "mask": "---",
                             "cut": ["group:7:r--"],
                             "file": "254:0:1237731:1796494872.5"}]}
        ]}]})
        .to_string();
        let (reg, acls) = parse_full(&text).unwrap();
        let back: serde_json::Value = serde_json::from_str(&to_text(&reg, &acls)).unwrap();
        let want: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, want);
        for (from, to) in [
            ("\"r-x\"", "\"r-y\""),
            ("group::rwx", "mask::rwx"),
            ("group::rwx", "default:user:1:rwx"),
            ("254:0:1237730:1796494872.123", "254:0:1237730"),
            ("254:0:1237731:1796494872.5", "254:0:x:1796494872.5"),
        ] {
            let bad = text.replace(from, to);
            assert_ne!(bad, text, "{from}");
            assert!(parse_full(&bad).is_err(), "{to} was taken");
        }
    }

    /// `derm project` with one agent account (uid 54322).
    #[cfg(target_os = "linux")]
    fn as_acct(home: &Path, args: &[&str]) -> (u8, String, String) {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = run(
            &a,
            home,
            None,
            &|| Ok(vec![("derm-t".to_string(), 54322)]),
            &mut o,
            &mut e,
        );
        (
            code,
            String::from_utf8(o).unwrap(),
            String::from_utf8(e).unwrap(),
        )
    }

    /// Whether any list on `paths` names the account.
    #[cfg(target_os = "linux")]
    fn any_acct(paths: &[PathBuf]) -> Option<PathBuf> {
        paths
            .iter()
            .find(|p| {
                let h = acl::open_from_root(p, |_| Ok(())).unwrap();
                [acl::ACCESS, acl::DEFAULT].iter().any(|n| {
                    h.get(n)
                        .unwrap()
                        .is_some_and(|l| l.iter().any(|e| e.tag == acl::USER && e.id == 54322))
                })
            })
            .cloned()
    }

    /// Review F3 (A2 round 2): an add that stops between the grant and the
    /// registry's save (a crash) leaves a record, so `derm project remove`
    /// takes the grant back. Before, the project was not named: the person
    /// had to add it again, and that grant read the leftover entries as
    /// their own (decision D-4), so no remove took them back.
    #[cfg(target_os = "linux")]
    #[test]
    fn f3_an_add_that_stops_after_the_grant_leaves_a_record_remove_takes_back() {
        let t = tmp("f3add");
        let home = t.0.join("home");
        let proj = home.join("proj");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/a.rs"), "x").unwrap();
        mode(&home, 0o750);
        let p = proj.to_str().unwrap();
        TEST_STOP.with(|s| s.set(Some("add")));
        let (c, _, e) = as_acct(&home, &["add", p]);
        TEST_STOP.with(|s| s.set(None));
        assert_ne!(c, 0, "{e}");
        let all = [
            home.clone(),
            proj.clone(),
            proj.join("src"),
            proj.join("src/a.rs"),
        ];
        assert!(any_acct(&all).is_some(), "the grant was written");
        let (c, _, _) = as_acct(&home, &["remove", p]);
        if c != 0 {
            let (c, _, e) = as_acct(&home, &["add", p]);
            assert_eq!(c, 0, "{e}");
            let (c, _, e) = as_acct(&home, &["remove", p]);
            assert_eq!(c, 0, "{e}");
        }
        assert_eq!(any_acct(&all), None);
    }

    /// Review F3: a remove that stops part way (here before the registry is
    /// saved) leaves the project and its records named, so running it again
    /// finishes; nothing of the grant is left after.
    #[cfg(target_os = "linux")]
    #[test]
    fn f3_a_remove_that_stops_part_way_is_finished_by_the_next() {
        let t = tmp("f3rm");
        let home = t.0.join("home");
        let proj = home.join("proj");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/a.rs"), "x").unwrap();
        mode(&home, 0o750);
        let p = proj.to_str().unwrap();
        let (c, _, e) = as_acct(&home, &["add", p]);
        assert_eq!(c, 0, "{e}");
        TEST_STOP.with(|s| s.set(Some("remove")));
        let (c, _, _) = as_acct(&home, &["remove", p]);
        TEST_STOP.with(|s| s.set(None));
        assert_ne!(c, 0);
        let (c, _, e) = as_acct(&home, &["remove", p]);
        assert_eq!(c, 0, "the second remove finds the project: {e}");
        let all = [
            home.clone(),
            proj.clone(),
            proj.join("src"),
            proj.join("src/a.rs"),
        ];
        assert_eq!(any_acct(&all), None);
        let (_, o, _) = cli(&home, &["list"], None);
        assert!(!o.contains(p), "{o}");
    }

    /// Every file below `dir`, depth first (the tests' own trees).
    #[cfg(target_os = "linux")]
    fn files_below(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                files_below(&e.path(), out);
            } else {
                out.push(e.path());
            }
        }
    }

    /// The named user ids on `p`'s access list.
    #[cfg(target_os = "linux")]
    fn users_on(p: &Path) -> Vec<u32> {
        acl::open_from_root(p, |_| Ok(()))
            .unwrap()
            .get(acl::ACCESS)
            .unwrap()
            .unwrap_or_default()
            .iter()
            .filter(|e| e.tag == acl::USER)
            .map(|e| e.id)
            .collect()
    }

    /// Review N1 (A2 round 3): a second account given a project of many
    /// files (`derm agents add`, through `grant_registered`) stored the old
    /// mask of every list it found, each one derm's own from the first
    /// grant, about 130 bytes a file; past about 8,000 files the registry
    /// went over the 1 MiB its reader takes, and `derm project remove`
    /// could not take the grant back. At 9,000 and at 50,000 files (a
    /// `node_modules`) the registry stays readable, remove takes both
    /// accounts back, and no list is left.
    #[cfg(target_os = "linux")]
    #[test]
    fn n1_a_second_grant_on_50000_listed_files_is_taken_back_by_remove() {
        for n in [9_000usize, 50_000] {
            let t = tmp(&format!("n1-{n}"));
            let home = t.0.join("home");
            let proj = home.join("proj");
            std::fs::create_dir_all(&proj).unwrap();
            mode(&home, 0o750);
            for d in 0..n.div_ceil(1000) {
                let dir = proj.join(format!("d{d:03}"));
                std::fs::create_dir(&dir).unwrap();
                for i in 0..1000.min(n - d * 1000) {
                    std::fs::write(dir.join(format!("f{i:04}.js")), "").unwrap();
                }
            }
            let p = proj.to_str().unwrap();
            let (c, _, e) = as_acct(&home, &["add", p]);
            assert_eq!(c, 0, "{e}");
            let (notes, _) = grant_registered(&home, &[("derm-b".to_string(), 54323)]).unwrap();
            let size = std::fs::metadata(path_in(&home)).unwrap().len();
            eprintln!("N1: {n} listed files, the registry is {size} bytes after the second grant");
            let mut files = Vec::new();
            files_below(&proj, &mut files);
            assert_eq!(files.len(), n);
            let last = files.iter().max().unwrap();
            assert_eq!(users_on(last), vec![54322, 54323], "{notes:?}");
            let (c, o, e) = as_acct(&home, &["remove", p]);
            assert_eq!(c, 0, "{n} files, {size} bytes: {e}");
            assert!(!o.contains("not taken back"), "{o}");
            for f in &files {
                let h = acl::open_from_root(f, |_| Ok(())).unwrap();
                assert_eq!(h.get(acl::ACCESS).unwrap(), None, "{}", f.display());
            }
        }
    }

    /// Review N1: a grant whose record would not fit the registry (every
    /// file already has a list of the person's, so each is named in
    /// `listedBefore`) stops before it writes the file that would not fit,
    /// says so, and saves a registry the reader takes; remove takes back
    /// all it gave and leaves the person's own entries.
    #[cfg(target_os = "linux")]
    #[test]
    fn n1_a_grant_whose_record_would_not_fit_stops_before_it_writes() {
        let t = tmp("n1-big");
        let home = t.0.join("home");
        let proj = home.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        mode(&home, 0o750);
        let long = "x".repeat(150);
        for d in 0..12 {
            let dir = proj.join(format!("d{d:02}"));
            std::fs::create_dir(&dir).unwrap();
            for i in 0..1000 {
                let f = dir.join(format!("{long}{i:04}"));
                std::fs::write(&f, "").unwrap();
                let h = acl::open_from_root(&f, |_| Ok(())).unwrap();
                let l = acl::with(
                    acl::from_mode(h.st.st_mode),
                    &[acl::Entry {
                        tag: acl::USER,
                        perm: 4,
                        id: 54400,
                    }],
                );
                h.set(acl::ACCESS, Some(&l)).unwrap();
            }
        }
        let p = proj.to_str().unwrap();
        let (c, _, e) = as_acct(&home, &["add", p]);
        // Review D3 (A2 round 4): a grant given in part says so in its code.
        assert_eq!(c, PARTIAL, "{e}");
        let size = std::fs::metadata(path_in(&home)).unwrap().len();
        assert!(size <= MAX_BYTES, "{size} bytes");
        load_full(&path_in(&home)).unwrap();
        assert!(e.contains("not given"), "{e}");
        let mut files = Vec::new();
        files_below(&proj, &mut files);
        let given = files
            .iter()
            .filter(|f| users_on(f).contains(&54322))
            .count();
        eprintln!(
            "N1: {} files with lists of the person's, {given} given, the registry is {size} bytes",
            files.len()
        );
        assert!(
            given > 0 && given < files.len(),
            "{given} of {}",
            files.len()
        );
        let (c, _, e) = as_acct(&home, &["remove", p]);
        assert_eq!(c, 0, "{size} bytes: {e}");
        for f in &files {
            assert_eq!(users_on(f), vec![54400], "{}", f.display());
        }
    }

    /// Review N1: `save` never writes a registry its own reader refuses; the
    /// file on disk stays as it was.
    #[cfg(target_os = "linux")]
    #[test]
    fn n1_save_refuses_a_registry_over_the_readers_limit() {
        let t = tmp("n1-save");
        let file = t.0.join(".derm").join(FILE);
        let proj = t.0.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let real = proj.to_string_lossy().into_owned();
        let reg = Registry {
            projects: vec![Project {
                id: ProjectId::of_real_path(&real),
                folder: proj.clone(),
                name: "p".into(),
                added: 1,
            }],
        };
        save(&file, &reg, &Acls::new()).unwrap();
        let before = std::fs::read(&file).unwrap();
        let big = AclRecord {
            path: real.clone(),
            had_acl: false,
            had_default: Some(false),
            entries: vec!["user:54322:rwx".into()],
            tree: true,
            listed_before: (0..10_000)
                .map(|i| format!("{real}/{}{i:05}", "y".repeat(120)))
                .collect(),
            default_before: Some(vec![]),
            kept: vec![],
            mask_before: vec![],
            provisional: false,
        };
        let mut acls = Acls::new();
        acls.insert(reg.projects[0].id.as_str().to_string(), vec![big]);
        let e = save(&file, &reg, &acls).unwrap_err();
        assert!(e.contains("bytes"), "{e}");
        assert_eq!(std::fs::read(&file).unwrap(), before);
        load_full(&file).unwrap();
    }

    /// Review D1 (A2 round 4): what the undo did not walk (here a folder it
    /// could not read, as no descriptor was left under a low soft
    /// RLIMIT_NOFILE, in a child process) left the account's entry there
    /// while `remove` exited 0 and dropped the record, so nothing could
    /// finish it. Now remove keeps the project and its record, exits 1 and
    /// says to run it again; the run again finishes it.
    #[cfg(target_os = "linux")]
    #[test]
    fn d1_remove_keeps_the_record_when_the_undo_did_not_walk_everything() {
        const KEY: &str = "DERM_TEST_D1_REMOVE_CHILD";
        if std::env::var_os(KEY).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "project::tests::d1_remove_keeps_the_record_when_the_undo_did_not_walk_everything",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(KEY, "1")
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "{text}");
            assert!(text.contains("1 passed"), "{text}");
            return;
        }
        let t = tmp("d1rm");
        let home = t.0.join("home");
        let proj = home.join("proj");
        std::fs::create_dir_all(proj.join("sub")).unwrap();
        std::fs::write(proj.join("sub/f"), "x").unwrap();
        mode(&home, 0o750);
        let p = proj.to_str().unwrap();
        let (c, _, e) = as_acct(&home, &["add", p]);
        assert_eq!(c, 0, "{e}");
        let f = proj.join("sub/f");
        assert_eq!(users_on(&f), vec![54322]);
        // Two descriptor numbers left, whatever the parent passed down
        // (A2 round 6).
        let was = super::nofile_leaving(2);
        let (c, o, e) = as_acct(&home, &["remove", p]);
        // SAFETY: a valid pointer; the limit as it was.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &was) }, 0);
        assert_eq!(
            users_on(&f),
            vec![54322],
            "the test's undo reached sub after all: {o}"
        );
        assert!(o.contains("not walked"), "{o}");
        assert_eq!(c, 1, "{o}{e}");
        assert!(
            e.contains("not finished")
                && e.contains(&format!(
                    "run derm project remove {} again",
                    ProjectId::of_real_path(p)
                )),
            "{e}"
        );
        let (_, listed, _) = as_acct(&home, &["list"]);
        assert!(listed.contains(p), "the project was dropped: {listed}");
        let (c, o, e) = as_acct(&home, &["remove", p]);
        assert_eq!(c, 0, "{o}{e}");
        assert!(users_on(&f).is_empty(), "{o}");
        let (_, listed, _) = as_acct(&home, &["list"]);
        assert!(!listed.contains(p), "{listed}");
    }

    /// Review D3 (A2 round 4): after a grant given in part ("more than N
    /// entries; ... not given", here past a test's cap of 2), `derm project
    /// add` still ended with an unqualified "gave ... this project by
    /// access list" and exit 0, and `grant_registered` (`derm agents add`)
    /// with "<folder>: given by access list". Both now say "only in part",
    /// and add exits PARTIAL (3).
    #[cfg(target_os = "linux")]
    #[test]
    fn d3_a_grant_given_in_part_says_so_and_exits_partial() {
        let t = tmp("d3");
        let home = t.0.join("home");
        let proj = home.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        for i in 0..5 {
            std::fs::write(proj.join(format!("f{i}")), "x").unwrap();
        }
        mode(&home, 0o750);
        let p = proj.to_str().unwrap();
        grant::TEST_WALK_CAP.with(|c| c.set(Some(2)));
        let (c, _, e) = as_acct(&home, &["add", p]);
        let (lines, partial) = grant_registered(&home, &[("derm-b".to_string(), 54323)]).unwrap();
        grant::TEST_WALK_CAP.with(|c| c.set(None));
        assert!(e.contains("not given to the accounts"), "{e}");
        assert_eq!(
            e.lines().last().unwrap(),
            "derm project add: gave derm-t this project by access list only in part: what is named above was not given. derm project remove takes back what was given; then derm project add gives it again",
            "{e}"
        );
        assert_eq!(c, PARTIAL, "{e}");
        assert!(partial, "{lines:?}");
        assert_eq!(
            lines.last().unwrap(),
            &format!(
                "{}: given by access list only in part (what is named above was not given)",
                proj.display()
            ),
            "{lines:?}"
        );
        let (c, o, e) = as_acct(&home, &["remove", p]);
        assert_eq!(c, 0, "{o}{e}");
    }
}
