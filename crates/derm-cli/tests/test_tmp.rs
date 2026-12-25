//! A test makes its short folder with `support/tmp.rs`, not in `/tmp` or `/var/tmp` by name: on a
//! person's own Mac derm's tests run where they may not write there. This looks at the text
//! of every Rust file, so it sees the usual ways to write such a path and no others.

use std::collections::BTreeMap;
use std::path::Path;

/// Where a file names `/tmp` that way on purpose, and how often.
const MEANT: &[(&str, usize, &str)] = &[
    (
        "crates/derm-cli/src/gate/link_paths.rs",
        2,
        "derm itself looks at links in /tmp",
    ),
    (
        "crates/derm-cli/src/gate/taint/tests.rs",
        3,
        "a call's folder; nothing is written",
    ),
    (
        "crates/derm-cli/src/run/boundary/io_uring.rs",
        1,
        "Linux: an srt put there by hand",
    ),
    (
        "crates/derm-cli/src/run/boundary/probe.rs",
        1,
        "/var/tmp, where nothing else is named: derm refuses a tool in /tmp",
    ),
    (
        "crates/derm-cli/src/run/landlock/setup.rs",
        1,
        "Linux: a link to /tmp",
    ),
    (
        "crates/derm-cli/src/run/landlock/tests.rs",
        2,
        "Linux: what a chat may write",
    ),
    (
        "crates/derm-cli/src/run/mod.rs",
        1,
        "derm itself, for an account's chat on Linux",
    ),
    (
        "crates/derm-cli/src/run/mount/tests.rs",
        1,
        "Linux: the host's /tmp is hidden",
    ),
    (
        "crates/derm-cli/src/run/user/codex_home.rs",
        1,
        "a link to nothing",
    ),
    (
        "crates/derm-cli/src/run/user/macos/helper_tests.rs",
        2,
        "a link to /tmp, and that nothing came there",
    ),
    (
        "crates/derm-core/src/owner_tests.rs",
        1,
        "a name; nothing is written",
    ),
    (
        "macos/computer-use-helper/src/main.rs",
        1,
        "a name; nothing is written",
    ),
];

/// The lines of `text` that make a path in `/tmp` or `/var/tmp` to use: by a call that takes
/// a path, or with this process's number or a random name in it. A call may go on over
/// lines, as `cargo fmt` writes a long one.
fn made(text: &str) -> Vec<usize> {
    const TAKES: &[&str] = &[
        "Path::new(",
        "PathBuf::from(",
        "canonicalize(",
        "create_dir(",
        "create_dir_all(",
        "write(",
        "File::create(",
        "symlink(",
        "bind(",
        "unwrap_or_else(||",
    ];
    let mut lines = Vec::new();
    for tmp in [
        "\"/tmp",
        "\"/var/tmp",
        "\"/private/tmp",
        "\"/private/var/tmp",
    ] {
        for (at, _) in text.match_indices(tmp) {
            let (above, line) = text[..at].rsplit_once('\n').unwrap_or(("", &text[..at]));
            if line.trim_start().starts_with("//") {
                continue;
            }
            let mut before = text[..at].trim_end();
            for part in ["[", "&", "format!(", "&"] {
                before = before.strip_suffix(part).unwrap_or(before).trim_end();
            }
            let rest = text[at..].split(';').next().unwrap();
            let own = ["process::id()", "Uuid::new"];
            if TAKES.iter().any(|t| before.ends_with(t))
                || rest.contains(".map(PathBuf::from)")
                || (rest.contains('{') && own.iter().any(|o| rest.contains(o)))
            {
                lines.push(above.lines().count() + 1);
            }
        }
    }
    lines.sort_unstable();
    lines
}

fn look(dir: &Path, root: &Path, found: &mut BTreeMap<String, Vec<usize>>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if !path.ends_with("target") {
                look(&path, root, found);
            }
        } else if path.extension().is_some_and(|e| e == "rs")
            && !path.ends_with(file!())
            && !path.ends_with("tests/support/tmp.rs")
        {
            let name = path.strip_prefix(root).unwrap().to_str().unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            let lines = made(&text);
            if !lines.is_empty() {
                found.insert(name.replace('\\', "/"), lines);
            }
        }
    }
}

#[test]
fn no_test_makes_its_folder_in_tmp_by_name() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    let mut found = BTreeMap::new();
    for dir in ["crates", "macos"] {
        look(&root.join(dir), root, &mut found);
    }
    let meant = |name: &str| MEANT.iter().find(|m| m.0 == name).map_or(0, |m| m.1);
    let new: Vec<_> = found.iter().filter(|(n, l)| l.len() != meant(n)).collect();
    assert!(
        new.is_empty(),
        "these lines name /tmp: use `tmp::dir()` of `tests/support/tmp.rs`, or say in MEANT why not: {new:?}"
    );
    for (name, _, why) in MEANT {
        assert!(
            found.contains_key(*name),
            "{name} no longer names /tmp ({why}): take it out of MEANT"
        );
    }
}

#[test]
fn the_usual_ways_are_seen() {
    for text in [
        r#"let d = PathBuf::from(format!("/tmp/x-{}", std::process::id()));"#,
        "let d = PathBuf::from(format!(\n    \"/tmp/x-{}\",\n    &random()[..10]\n));",
        "let d = [\"/var/tmp\"]\n    .iter()\n    .map(PathBuf::from)\n    .find(|b| b.is_dir());",
        r#"let d = Path::new("/tmp").join("x");"#,
        r#"let d = format!("/private/tmp/x-{}", Uuid::new_v4());"#,
        "let d = format!(\n    \"/tmp/x-{}\",\n    std::process::id()\n);",
        r#"std::fs::create_dir_all("/tmp/x").unwrap();"#,
        r#".unwrap_or_else(|| "/tmp".into());"#,
    ] {
        assert_eq!(made(text).len(), 1, "{text}");
    }
    for text in [
        r#"// Path::new("/tmp")"#,
        r#"json!({"cwd": "/tmp"})"#,
        r#"("TMPDIR", "/tmp"),"#,
    ] {
        assert!(made(text).is_empty(), "{text}");
    }
    assert_eq!(made("a\nb\nPath::new(\"/tmp\")"), [3]);
}
