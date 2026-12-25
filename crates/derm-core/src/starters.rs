//! Package managers that start a program by its name, as `pnpm vercel` and `uv run pytest`
//! do. What they start is read as if it stood alone, by the rules and by derm's own checks.
//!
//! A closed list. npm 10.9.9, pnpm 10.28.0, Yarn 1.22.22, Bun 1.4.5 and Deno 2.9.10 were run
//! on 24 Dec 2026, the others are by their own help. More read than a manager starts only
//! asks more.

use std::cell::Cell;

/// A package manager that starts a program by its name, from the project's own or from
/// `PATH`, or that fetches it.
struct Starter {
    names: &'static [&'static str],
    /// Behind one of these words the program comes.
    verbs: &'static [&'static str],
    /// What the first word is when it is none of `verbs`: a program, but for these, the
    /// manager's own. None: never a program.
    own: Option<&'static [&'static str]>,
    /// The options, folded, whose next word is their value. Behind any other the next
    /// word is read as the program, and the one after it too. So a short one stands here
    /// only where it takes a value in capitals too, as the fold keeps none.
    valued: &'static [&'static str],
}

const STARTERS: &[Starter] = &[
    Starter {
        names: &["npm"],
        verbs: &["exec", "exe", "x"],
        own: None,
        valued: &["--package", "-w", "--workspace", "--prefix", "-c", "--call"],
    },
    Starter {
        names: &["npx"],
        verbs: &[],
        own: Some(&[]),
        valued: &["--package", "-w", "--workspace", "--prefix", "-c", "--call"],
    },
    Starter {
        names: &["pnpx", "bunx"],
        verbs: &[],
        own: Some(&[]),
        valued: &["--package"],
    },
    Starter {
        names: &["pnpm"],
        verbs: &["exec", "dlx"],
        own: Some(PNPM),
        valued: &[
            "--filter",
            "--filter-prod",
            "--dir",
            "--loglevel",
            "--reporter",
        ],
    },
    Starter {
        names: &["yarn"],
        verbs: &["exec", "run", "dlx"],
        own: Some(YARN),
        valued: &["--cwd"],
    },
    Starter {
        names: &["bun"],
        verbs: &["run", "x"],
        own: Some(BUN),
        valued: &["--cwd", "--filter"],
    },
    Starter {
        names: &["deno"],
        verbs: &["x"],
        own: None,
        valued: &[],
    },
    // The rest by their own help.
    Starter {
        names: &["uv"],
        verbs: &["run"],
        own: None,
        valued: &[
            "--with",
            "--with-editable",
            "--with-requirements",
            "-p",
            "--python",
            "--extra",
            "--group",
            "--only-group",
            "--no-group",
            "--package",
            "--env-file",
            "--directory",
            "--project",
        ],
    },
    Starter {
        names: &["poetry", "pipenv", "pdm", "rye", "hatch"],
        verbs: &["run"],
        own: None,
        valued: &["--directory", "--project", "--python", "--env"],
    },
    Starter {
        names: &["bundle"],
        verbs: &["exec", "e"],
        own: None,
        valued: &["--gemfile"],
    },
    Starter {
        names: &["composer"],
        verbs: &["exec"],
        own: None,
        valued: &["-d", "--working-dir"],
    },
];

/// pnpm's own commands (10.28.0), with those it hands to npm.
#[rustfmt::skip]
const PNPM: &[&str] = &[
    "access", "add", "adduser", "approve-builds", "audit", "bin", "bugs", "c", "cache", "cat-file",
    "cat-index", "ci", "clean-install", "completion", "config", "create", "dedupe", "deploy",
    "deprecate", "dislink", "dist-tag", "dlx", "docs", "doctor", "edit", "env", "exec", "fetch",
    "find", "find-hash", "get", "help", "home", "i", "ic", "ignored-builds", "import", "info", "init",
    "install", "install-clean", "install-test", "issues", "it", "la", "licenses", "link", "list",
    "ll", "ln", "login", "logout", "ls", "m", "multi", "outdated", "owner", "pack", "patch",
    "patch-commit", "patch-remove", "ping", "pkg", "prefix", "profile", "prune", "publish", "rb",
    "rebuild", "recursive", "remove", "repo", "restart", "rm", "root", "run", "run-script", "s", "se",
    "search", "self-update", "server", "set", "set-script", "setup", "show", "star", "stars", "start",
    "stop", "store", "t", "team", "test", "token", "tst", "un", "uni", "uninstall", "unlink",
    "unpublish", "unstar", "up", "update", "upgrade", "v", "version", "view", "whoami", "why", "xmas",
];

/// Yarn's own commands (1.22.22).
#[rustfmt::skip]
const YARN: &[&str] = &[
    "access", "add", "audit", "autoclean", "bin", "cache", "check", "config", "create",
    "generate-lock-entry", "global", "help", "import", "info", "init", "install", "licenses", "link",
    "list", "login", "logout", "node", "outdated", "owner", "pack", "policies", "publish", "remove",
    "tag", "team", "unlink", "unplug", "upgrade", "upgrade-interactive", "version", "versions", "why",
    "workspace", "workspaces",
];

/// Bun's own commands (1.4.5).
#[rustfmt::skip]
const BUN: &[&str] = &[
    "a", "add", "audit", "build", "c", "create", "exec", "help", "i", "info", "init", "install",
    "link", "outdated", "patch", "patch-commit", "pm", "publish", "remove", "repl", "rm", "test",
    "unlink", "update", "upgrade", "why",
];

/// npx's options without a value: npm's own, by its `bin/npx-cli.js` (10.9.9).
const NPX_SWITCHES: &[&str] = &[
    "-y",
    "--yes",
    "--no-install",
    "-q",
    "--quiet",
    "-s",
    "--silent",
    "--offline",
    "--prefer-offline",
];

/// More words than this that may be an option's value, one after the other, before the
/// program: the call asks.
const MAX_VALUES: usize = 16;

/// The other names that some managers have.
fn full_name(head: &str) -> &str {
    match head {
        "pn" => "pnpm",
        "pnx" => "pnpx",
        "yarnpkg" => "yarn",
        _ => head,
    }
}

/// Whether `head` starts programs by their name.
pub fn is_one(head: &str) -> bool {
    let head = full_name(head);
    STARTERS.iter().any(|s| s.names.contains(&head))
}

thread_local! {
    /// The words that a reading may still be given.
    static LEFT: Cell<usize> = const { Cell::new(0) };
    static STOPPED: Cell<bool> = const { Cell::new(false) };
    /// Whether each `-c` of the folded text was a `-C`.
    static CAPITAL: Cell<bool> = const { Cell::new(false) };
}

/// While it lives, the folded texts read are those of one text.
pub(crate) struct Folded(());

impl Folded {
    /// The fold makes pnpm's `-C <folder>` its `-c`, which takes no value. `text` is as it
    /// was before.
    pub(crate) fn of(text: &str) -> Folded {
        let mut option = false;
        let mut small = false;
        for c in text.chars() {
            match c {
                '-' => option = true,
                // A quote or a backslash may stand between the two.
                'c' if option => small = true,
                c if c.is_alphanumeric() || c.is_whitespace() => option = false,
                _ => {}
            }
        }
        CAPITAL.set(!small);
        Folded(())
    }
}

impl Drop for Folded {
    fn drop(&mut self) {
        CAPITAL.set(false);
    }
}

/// A reading of a text of `len` bytes starts. Where the program's place is not sure the
/// words are read more than once: together that may come to some times the length.
pub fn start(len: usize) {
    LEFT.set(4096 + 4 * len);
}

/// Whether a reading was given all that it may be: [`started`] says nothing more.
pub fn spent() -> bool {
    LEFT.get() == 0
}

/// Whether a reading may be given `words` more words. If not, it ends there.
pub fn room(words: usize) -> bool {
    let left = LEFT.get();
    LEFT.set(left.saturating_sub(words));
    if words > left {
        stop();
    }
    words <= left
}

/// Notes that a reader leaves out a part of the text.
pub fn stop() {
    STOPPED.set(true);
}

/// Whether a reader left something out since [`clear`]. Then the call asks: what the
/// policy looks for may stand there.
pub fn stopped() -> bool {
    STOPPED.get()
}

pub fn clear() {
    STOPPED.set(false);
}

/// The commands that the manager `head` starts, by the words after its name.
pub fn started(head: &str, rest: &[String]) -> Vec<Vec<String>> {
    let head = full_name(head);
    let mut out: Vec<Vec<String>> = Vec::new();
    // `first`, if any, and the words behind it: copied only where there is room.
    let mut add = |first: Option<&str>, behind: &[String]| {
        if room(behind.len() + 1) {
            let first = first.map(String::from).into_iter();
            out.push(first.chain(behind.iter().cloned()).collect());
        }
    };
    for s in STARTERS.iter().filter(|s| s.names.contains(&head)) {
        for i in first_words(s, rest) {
            let word = rest[i].as_str();
            let behind = &rest[i + 1..];
            if s.verbs.contains(&word) {
                for command in first_words(s, behind).into_iter().map(|j| &behind[j..]) {
                    // `hatch run <environment>:<program>`.
                    let named = command[0].split_once(':').filter(|_| head == "hatch");
                    if let Some((_, program)) = named {
                        add(Some(program), &command[1..]);
                    }
                    add(None, command);
                }
            } else if head == "yarn" && word == "workspace" && behind.len() > 1 {
                // `yarn workspace <name>` is yarn again.
                add(Some(head), &behind[1..]);
            } else if s.own.is_some_and(|own| !own.contains(&word)) {
                add(None, &rest[i..]);
            }
        }
    }
    out
}

/// Where the first plain word of `words` may stand: behind an option that is not known
/// the word may be its value.
fn first_words(s: &Starter, words: &[String]) -> Vec<usize> {
    let npx = s.names == ["npx"];
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(w) = words.get(i) {
        if w == "--" {
            out.extend((i + 1 < words.len()).then_some(i + 1));
            break;
        }
        if !w.starts_with('-') {
            out.push(i);
            let sure = i.checked_sub(1).is_none_or(|b| {
                let before = words[b].as_str();
                !before.starts_with('-')
                    || before.contains('=')
                    || npx && NPX_SWITCHES.contains(&before)
            });
            if sure {
                break;
            }
            if out.len() > MAX_VALUES {
                stop();
                break;
            }
            i += 1;
            continue;
        }
        let folder = s.names == ["pnpm"] && (w == "-C" || w == "-c" && CAPITAL.get());
        let known = folder || s.valued.contains(&w.as_str());
        i += if known { 2 } else { 1 };
        // What stands behind a known option's value is no value.
        if known && words.get(i).is_some_and(|w| !w.starts_with('-')) {
            out.push(i);
            break;
        }
    }
    out
}
