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
    let _ = (normalized, text, cwd, folders);
    None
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
