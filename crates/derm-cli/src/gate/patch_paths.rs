//! N-1 fix round 1, review R-1 (wave A3): the paths a patch names, resolved
//! the way Codex will follow them, so derm's step 7a and its secret-path
//! check read where a write lands and not only what the text says.
//!
//! Codex 0.167.2's `apply_patch` reads each `*** Add File: `, `*** Update
//! File: `, `*** Delete File: ` and `*** Move to: ` header from a trimmed line
//! (`apply-patch/src/streaming_parser.rs:107-135, 228, 255`), joins a
//! relative path to the turn's cwd lexically, a `..` dropping a segment
//! (`parser.rs:85-91`, `utils/path-uri/src/lib.rs:448-534`), and, with no
//! platform sandbox required, which derm's `danger-full-access` pin gives,
//! writes through every link on the way (`core/src/tools/runtimes/
//! apply_patch.rs:183-192`; `apply-patch/src/lib.rs:469-489, 650-664`). The
//! hook's `cwd` is the same folder (`hooks/src/events/pre_tool_use.rs:189`,
//! `core/src/hook_runtime.rs:210, 264-269`). So a link a tool command plants
//! in a folder it writes (`x -> <project>/.codex`) turned `Update File:
//! x/config.toml` into a write to Codex's own config with no `.codex` in the
//! text (review R-1, V by run).
//!
//! Where it runs: in `derm hook codex pre`, which Codex runs with the turn's
//! shell, derm's tool shell, so in the tool domain, where the Codex home and
//! the store are hidden. Landlock governs opening a file, not `lstat` or
//! `readlink` on the way (V by run, `mount::tests::
//! n1_a_tool_command_cannot_write_codexs_own_home`, `toolResolve`); a path
//! the hook cannot resolve asks.
//!
//! A tool command running beside the call can swap a link between this
//! check and Codex's write (open, low).

use std::path::{Path, PathBuf};

/// The headers whose path is a file a patch writes, deletes or moves to.
pub const MARKERS: [&str; 4] = [
    "*** Add File: ",
    "*** Update File: ",
    "*** Delete File: ",
    "*** Move to: ",
];

/// How many links one path may pass through (Linux's `MAXSYMLINKS`).
const MAX_LINKS: usize = 40;

/// The paths `text`'s header lines name, as written.
pub fn named(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim();
            MARKERS.iter().find_map(|m| t.strip_prefix(m))
        })
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// `p` joined to `cwd` as Codex joins it: an absolute `p` stands alone,
/// `.` and empty parts go, and `..` drops the last part.
pub fn lexical(cwd: &Path, p: &str) -> PathBuf {
    let mut parts: Vec<String> = Vec::new();
    if !p.starts_with('/') {
        for c in cwd.to_string_lossy().split('/') {
            push(&mut parts, c);
        }
    }
    for c in p.split('/') {
        push(&mut parts, c);
    }
    PathBuf::from(format!("/{}", parts.join("/")))
}

fn push(parts: &mut Vec<String>, c: &str) {
    match c {
        "" | "." => {}
        ".." => {
            parts.pop();
        }
        c => parts.push(c.to_string()),
    }
}

/// Where a write to `path` (absolute, lexical) lands: each link on the way
/// followed by `lstat` and `readlink`, as the kernel follows it (a `..` in
/// a link's target leaves the folder the link resolved to); a missing part
/// and what follows it kept as written; a dangling last link resolved to its
/// target. `Err` when a part cannot be looked at, after 40 links, or when
/// the walk passes through a folder that names the process opening it
/// ([`names_a_process`]).
pub fn resolve(path: &Path) -> Result<PathBuf, String> {
    resolve_with(path, false)
}

/// [`resolve`], with a part the caller may not look at (`EACCES`) taken as
/// missing: what follows it is kept as written. For a check run as the
/// harness's own uid (M-6, `account_store`): a folder the check cannot
/// search, the harness cannot open through either.
pub fn resolve_past_unsearchable(path: &Path) -> Result<PathBuf, String> {
    resolve_with(path, true)
}

/// `/proc/self`, `/proc/thread-self`, `/proc/<pid>` and `/dev/fd`, or a
/// path under one: each names the process (or thread) that opens it, so
/// derm, in its own process, cannot resolve it as the harness's process
/// will (separate review 2, RV2-2). `/dev/fd` is a link to `/proc/self/fd`
/// on Linux and a file system of its own on macOS, so it is named too.
pub fn names_a_process(p: &Path) -> bool {
    let mut parts = p.iter().filter(|c| *c != "/");
    match (parts.next(), parts.next()) {
        (Some(a), Some(b)) if a == "proc" => {
            b == "self"
                || b == "thread-self"
                || b.to_str()
                    .is_some_and(|b| !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()))
        }
        (Some(a), Some(b)) => a == "dev" && b == "fd",
        _ => false,
    }
}

fn resolve_with(path: &Path, unsearchable_as_missing: bool) -> Result<PathBuf, String> {
    let done = resolve_walk(path, unsearchable_as_missing)?;
    if names_a_process(&done) {
        return Err(format!(
            "{}: names the process that opens it (/proc/self, /dev/fd)",
            path.display()
        ));
    }
    Ok(done)
}

fn resolve_walk(path: &Path, unsearchable_as_missing: bool) -> Result<PathBuf, String> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    let parts = |p: &Path| -> Vec<OsString> {
        p.iter()
            .filter(|c| *c != "/")
            .map(|c| c.to_os_string())
            .collect()
    };
    let mut todo: VecDeque<OsString> = parts(path).into();
    let mut done = PathBuf::from("/");
    let mut links = 0;
    while let Some(c) = todo.pop_front() {
        if c == ".." {
            done.pop();
            continue;
        }
        if c == "." || c.is_empty() {
            continue;
        }
        let next = done.join(&c);
        if names_a_process(&next) {
            return Err(format!(
                "{}: passes through {}, which names the process that opens it",
                path.display(),
                next.display()
            ));
        }
        let Some(found) = super::work::at(&next) else {
            return Err(super::work::over().unwrap_or(super::work::MANY).into());
        };
        match found {
            Ok(super::work::At::Link(target)) => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(format!("{}: more than {MAX_LINKS} links", path.display()));
                }
                if target.is_absolute() {
                    done = PathBuf::from("/");
                }
                for t in parts(&target).into_iter().rev() {
                    todo.push_front(t);
                }
            }
            Ok(_) => done = next,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR)
                    || (unsearchable_as_missing
                        && e.kind() == std::io::ErrorKind::PermissionDenied) =>
            {
                // Missing: what follows is made as written (`..` still
                // drops a part, as the kernel would once it exists).
                done = next;
                while let Some(c) = todo.pop_front() {
                    if c == ".." {
                        done.pop();
                    } else if c != "." && !c.is_empty() {
                        done.push(c);
                    }
                }
            }
            Err(e) => return Err(format!("{}: {e}", next.display())),
        }
    }
    Ok(done)
}

/// What a write tool's input names, resolved (N-1 fix round 1, review
/// R-1): `Ok(None)` when there is nothing to resolve (no `cwd` from the
/// dialect, or not a patch tool), `Ok(Some(paths))` with each named path
/// as Codex joins it and where it lands, `Err` naming a path that cannot be
/// resolved.
pub fn of_call(
    normalized_tool: &str,
    input: &serde_json::Value,
    cwd: Option<&Path>,
) -> Result<Option<Vec<PathBuf>>, String> {
    let Some(cwd) = cwd.filter(|c| c.is_absolute()) else {
        return Ok(None);
    };
    if !matches!(normalized_tool, "apply_patch" | "patch") {
        return Ok(None);
    }
    super::work::start();
    let mut texts = Vec::new();
    strings(input, &mut texts, 0);
    let mut out = Vec::new();
    for t in texts {
        for p in named(t) {
            let lex = lexical(cwd, &p);
            let real = resolve(&lex).map_err(|why| {
                format!("cannot resolve the path {p:?} the patch names ({why}), so derm cannot tell where it writes")
            })?;
            out.push(lex);
            out.push(real);
        }
    }
    Ok(Some(out))
}

fn strings<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>, depth: usize) {
    if depth > 16 {
        return;
    }
    match v {
        serde_json::Value::String(s) => out.push(s),
        serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out, depth + 1)),
        serde_json::Value::Object(o) => o.values().for_each(|x| strings(x, out, depth + 1)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp() -> Tmp {
        let p = std::env::temp_dir().join(format!(
            "dpp-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(std::fs::canonicalize(&p).unwrap())
    }

    /// Review R-1 (red first): the four headers, trimmed as Codex's parser
    /// reads them; other lines and empty paths are not paths.
    #[test]
    fn r1_the_headers_a_patch_writes_by_are_read_as_codex_reads_them() {
        let text = "*** Begin Patch\n  *** Add File: a/b.txt\n+x\n*** Update File: /abs/c.toml  \n*** Move to: d/e\n@@\n-x\n+y\n*** Delete File: f\n*** Add File: \n+*** Add File: not/a/header\n*** End Patch";
        assert_eq!(named(text), vec!["a/b.txt", "/abs/c.toml", "d/e", "f"]);
    }

    /// Review R-1 (red first): a link to a folder and a dangling link to a
    /// file resolve to their targets; `..` in a link's target leaves the
    /// target's folder; a missing tail is kept; a loop is an error.
    #[test]
    fn r1_a_path_resolves_through_each_link_on_the_way() {
        let t = tmp();
        let b = &t.0;
        let home = b.join("proj/.codex");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(b.join("chat")).unwrap();
        std::os::unix::fs::symlink(&home, b.join("chat/x")).unwrap();
        std::os::unix::fs::symlink(home.join(".env"), b.join("chat/y")).unwrap();
        std::os::unix::fs::symlink("../proj/.codex", b.join("chat/rel")).unwrap();
        std::os::unix::fs::symlink("x/../../proj", b.join("chat/up")).unwrap();
        std::os::unix::fs::symlink(b.join("chat/loop"), b.join("chat/loop")).unwrap();
        let chat = b.join("chat");
        let r = |p: &str| resolve(&lexical(&chat, p));
        assert_eq!(r("x/config.toml"), Ok(home.join("config.toml")));
        assert_eq!(r("y"), Ok(home.join(".env")));
        assert_eq!(r("rel/hooks.json"), Ok(home.join("hooks.json")));
        // `x/..` is the link target's parent, `proj`, not `chat`.
        assert_eq!(r("up/.codex/a"), Ok(home.join("a")));
        assert_eq!(r("new/dir/f.rs"), Ok(chat.join("new/dir/f.rs")));
        assert_eq!(r("x/sub/../config.toml"), Ok(home.join("config.toml")));
        assert!(r("loop/a").is_err());
        assert_eq!(
            lexical(Path::new("/srv/a"), "../b/./c"),
            PathBuf::from("/srv/b/c")
        );
        assert_eq!(lexical(Path::new("/srv/a"), "/x/../y"), PathBuf::from("/y"));
    }
}
