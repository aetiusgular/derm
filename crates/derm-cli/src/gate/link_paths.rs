//! A folder a shell command deletes in or extracts into, resolved on disk
//! (research note CP item 2). The program-text step reads paths as text and
//! cannot see a link: `find link/sub -delete` and `tar -xf a.tar -C link`
//! write wherever `link` leads. Claude Code checks a path and the file it
//! resolves to (its permissions page, "Symlinks"). Here: tar's `-C` folder
//! and the parent of each `find -delete` start path, against the harness's
//! cwd; one a link takes outside the chat's folders and `/tmp` asks. The
//! link can change between this check and the run; the sandbox holds then.
//! Only adds asks.

use std::fs;
use std::path::{Path, PathBuf};

pub fn check(
    normalized: &str,
    text: &str,
    cwd: Option<&Path>,
    folders: &[PathBuf],
) -> Option<String> {
    if !derm_core::policy::SHELL_TOOLS.contains(&normalized) {
        return None;
    }
    let mut roots: Vec<PathBuf> = folders
        .iter()
        .map(PathBuf::as_path)
        .chain(cwd)
        .filter_map(|f| fs::canonicalize(f).ok())
        .collect();
    roots.extend(fs::canonicalize("/tmp").ok());
    for wp in derm_core::program_text::write_paths(text) {
        if wp.path.starts_with('~') {
            continue; // asks in the program-text step already
        }
        let base = match cwd {
            Some(c) => c,
            None if wp.path.starts_with('/') => Path::new("/"),
            None => continue, // a relative path with no cwd: nothing to resolve against
        };
        let lexical = super::patch_paths::lexical(base, &wp.path);
        let (followed, name) = if wp.whole {
            (lexical.clone(), None)
        } else {
            match (lexical.parent(), lexical.file_name()) {
                (Some(p), Some(n)) => (p.to_path_buf(), Some(n.to_owned())),
                _ => continue,
            }
        };
        let mut resolved = resolve(&followed);
        if let Some(n) = name {
            resolved.push(n);
        }
        if resolved == lexical {
            continue; // no link on the way: the program-text step read it as it is
        }
        if !roots.iter().any(|r| resolved.starts_with(r)) {
            return Some(
                "command writes through a link that leads outside the folder: `find` or `tar`"
                    .to_string(),
            );
        }
    }
    None
}

/// `p` with every link on the way followed: the nearest part that exists,
/// canonicalized, with the parts that do not exist yet put back.
fn resolve(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut cur = p.to_path_buf();
    loop {
        if let Ok(c) = fs::canonicalize(&cur) {
            let mut out = c;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (
            cur.file_name().map(|n| n.to_owned()),
            cur.parent().map(Path::to_path_buf),
        ) {
            (Some(n), Some(parent)) => {
                rest.push(n);
                cur = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// Not under `/tmp`, which counts as inside.
    fn scratch(name: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("link-paths-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_link_that_leads_out_of_the_folder_asks() {
        let d = scratch("out");
        let proj = d.join("proj");
        let outside = d.join("outside");
        fs::create_dir_all(proj.join("real/sub")).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        symlink(&outside, proj.join("link")).unwrap();
        let f = [proj.clone()];
        let asks = |t: &str| check("bash", t, Some(&proj), &f).is_some();
        let results = [
            asks("find link/sub -delete"),
            asks("tar -xf a.tar -C link"),
            asks("tar -xf a.tar --directory=link/sub"),
            asks("true; tar -xzf a.tgz -Clink"),
            !asks("find link -delete"),
            !asks("find real/sub -delete"),
            !asks("tar -xf a.tar -C real"),
            !asks("tar -xf a.tar -C new/dir"),
            !asks("ls link/sub"),
            check("read", "find link/sub -delete", Some(&proj), &f).is_none(),
        ];
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(results, [true; 10]);
    }

    #[test]
    fn a_second_c_and_a_cd_through_a_link_ask() {
        let d = scratch("chain");
        let proj = d.join("proj");
        let outside = d.join("outside");
        fs::create_dir_all(proj.join("a")).unwrap();
        fs::create_dir_all(proj.join("real")).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        symlink(&outside, proj.join("a/l")).unwrap();
        symlink(&outside, proj.join("link")).unwrap();
        let f = [proj.clone()];
        let asks = |t: &str| check("bash", t, Some(&proj), &f).is_some();
        let results = [
            asks("tar -xf a.tar -C a -C l"),
            asks("cd link && find sub -delete"),
            asks("cd link && tar -xf x.tar"),
            !asks("cd real && tar -xf x.tar"),
            !asks("cd link && ls"),
        ];
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(results, [true; 5]);
    }

    #[test]
    fn an_old_style_c_and_paths_after_a_cd_are_resolved() {
        let d = scratch("cdrel");
        let proj = d.join("proj");
        let outside = d.join("outside");
        fs::create_dir_all(proj.join("a")).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        symlink(&outside, proj.join("a/l")).unwrap();
        symlink(&outside, proj.join("link")).unwrap();
        let f = [proj.clone()];
        let asks = |t: &str| check("bash", t, Some(&proj), &f).is_some();
        let results = [
            asks("tar xCf link a.tar"),
            asks("cd a && tar -xf x.tar -C l"),
            asks("cd a && find l/sub -delete"),
            asks("cd a; cd l; tar -xf x.tar"),
            !asks("cd link && tar -cf /tmp/o.tar ."),
        ];
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(results, [true; 5]);
    }

    #[test]
    fn the_tenth_review_s_link_cases() {
        // G6R10-a2: a cd that does not run, or runs in a subshell, still
        // leaves the path as written. (G6R10-a3, an archive written through
        // a link, is a known limit: contract section 4, tenth review.)
        let d = scratch("r10");
        let proj = d.join("proj");
        let outside = d.join("outside");
        fs::create_dir_all(proj.join("a")).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        symlink(&outside, proj.join("link")).unwrap();
        let f = [proj.clone()];
        let asks = |t: &str| check("bash", t, Some(&proj), &f).is_some();
        let results = [
            asks("cd nope; tar -xf x.tar -C link"),
            asks("(cd a) && find link/sub -delete"),
            !asks("cd a && tar -cf o.tar ."),
        ];
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(results, [true; 3]);
    }

    #[test]
    fn a_link_under_tmp_is_followed() {
        let d = scratch("tmp");
        let victim = d.join("victim");
        let proj = d.join("proj");
        fs::create_dir_all(&victim).unwrap();
        fs::create_dir_all(&proj).unwrap();
        let link = PathBuf::from(format!("/tmp/derm-link-paths-{}", std::process::id()));
        let _ = fs::remove_file(&link);
        symlink(&victim, &link).unwrap();
        let text = format!("tar -xf a.tar -C {}", link.display());
        let asked = check("bash", &text, Some(&proj), std::slice::from_ref(&proj)).is_some();
        let plain = check(
            "bash",
            "tar -xf a.tar -C /tmp",
            Some(&proj),
            std::slice::from_ref(&proj),
        )
        .is_none();
        fs::remove_file(&link).unwrap();
        fs::remove_dir_all(&d).unwrap();
        assert!(asked && plain);
    }
}
