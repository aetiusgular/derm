//! The variables that a project sets in an agent, which derm's hook gets too.
//!
//! Some keep the hook from running, or from giving its answer: those that the shell or the
//! system's loader goes by when it starts a program. The agent then goes on as if there
//! were no hook. derm goes by the names that do so.
//!
//! It also tries its hook once with the project's variables, where there are any: the
//! answer has to be the one that it gives without them. What the hook gets there is no
//! call, so it asks no one and records nothing. That is before you have said that you trust
//! the folder, so nothing of the project's may start or be loaded then. derm tries its own
//! line alone, which names each program by its path, in a folder of yours, and hands over
//! only values that name no file (`names_no_file`). It says which others there are.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{is_home, read, unread, Settings, Sure, Taken};
#[cfg(target_os = "linux")]
use crate::run::user::landlock::codex_mcp::loader_var;
use crate::watch::status::Env;

/// A variable that a file of the project's sets, and where.
pub(super) struct Set {
    at: String,
    name: String,
    value: String,
}

/// Where the values of a project count.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Over {
    /// Over those that the agent starts with.
    All,
    /// Where the agent starts with none.
    Unset,
}

/// What is under `env` in `settings`.
pub(super) fn of_settings(settings: &Settings) -> Vec<Set> {
    let all = settings.json.get("env").and_then(Value::as_object);
    let all = all.into_iter().flatten();
    all.map(|(name, value)| Set {
        at: settings.at(&["env", name]),
        // What follows a `=` in a name is a part of the value to the program that starts.
        name: name.split('=').next().unwrap_or_default().to_string(),
        value: value.as_str().map_or(value.to_string(), str::to_string),
    })
    .collect()
}

/// The environment files that Gemini CLI and Qwen Code look for in a chat in `cwd`, each in
/// a folder `own` too. The first that is there counts.
pub(super) fn env_files(cwd: &Path, env: &Env, own: &str) -> Vec<PathBuf> {
    let dirs = cwd.ancestors().take_while(|dir| !is_home(dir, env));
    dirs.flat_map(|dir| [dir.join(own).join(".env"), dir.join(".env")])
        .collect()
}

/// What the environment file `file` sets. The agents read more forms of a line than one,
/// so each word before the first `=` or `:` of a line counts as a name.
pub(super) fn of_file(file: &Path) -> Result<Vec<Set>, Taken> {
    // Some keep a folder of Python's under that name.
    if file.is_dir() {
        return Ok(Vec::new());
    }
    let text = read(file).map_err(|why| unread(why, Sure::May))?;
    let text = text.unwrap_or_default();
    let mut sets = Vec::new();
    for (n, line) in text.split('\n').enumerate() {
        // JavaScript ends a line there too.
        for part in line.split(['\r', '\u{2028}', '\u{2029}']) {
            let Some((names, value)) = part.split_once(['=', ':']) else {
                continue;
            };
            if names.trim_start().starts_with('#') {
                continue;
            }
            let value = value.split(" #").next().unwrap_or_default().trim();
            let names = names.split(|c: char| !(c.is_alphanumeric() || "_.-%".contains(c)));
            for name in names.filter(|name| !name.is_empty() && *name != "export") {
                sets.push(Set {
                    at: format!("{}, line {},", file.display(), n + 1),
                    name: name.to_string(),
                    value: value.trim_matches(['"', '\'', '`']).to_string(),
                });
            }
        }
    }
    Ok(sets)
}

/// The loader of macOS goes by these.
#[cfg(not(target_os = "linux"))]
fn loader_var(name: &str) -> bool {
    name.starts_with("DYLD_")
}

/// Whether a shell goes by the variable `name` when it starts.
fn is_of_a_shell(name: &str) -> bool {
    let all = ["BASHOPTS", "BASH_ENV", "PS4", "SHELLOPTS", "ZDOTDIR"];
    all.contains(&name) || name.starts_with("BASH_FUNC_")
}

/// Whether the system's loader or its library goes by the variable `name` when a program
/// starts. Two that are common in projects leave a hook alone.
fn is_of_the_loader(name: &str) -> bool {
    loader_var(name) && !["MALLOC_ARENA_MAX", "TMPDIR"].contains(&name)
}

/// The shell that Gemini CLI and Qwen Code start a hook by, as `bash`: derm looks nothing up.
pub(super) const BASH: &str = "/bin/bash";

/// What a line that is not derm's own looks its programs up by, or loads code by.
const OF_OTHERS: [&str; 9] = [
    "PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5LIB",
    "PERL5OPT",
    "PYTHONHOME",
    "PYTHONPATH",
    "RUBYLIB",
    "RUBYOPT",
];

/// The line of a hook.
#[derive(Clone, Copy, PartialEq)]
enum Line {
    /// derm by its path, or the launcher of derm's plugins by those of `/bin/sh` and its
    /// own. The launcher names each program by its path.
    Derms,
    /// derm by its name alone, which the system looks up.
    ByName,
    /// Another program, or more than one.
    Other,
}

/// The derm that `line` names by its path, and starts with nothing in front.
pub(super) fn program_of(line: &str) -> Option<&Path> {
    let quoted = line.trim_start().strip_prefix('\'');
    let program = match quoted {
        Some(quoted) => quoted.split('\'').next()?,
        None => line.split_whitespace().next()?,
    };
    let is_derm = kind_of(line) == Line::Derms && program.ends_with("/derm");
    is_derm.then_some(Path::new(program))
}

fn kind_of(line: &str) -> Line {
    // What a shell reads as more than words.
    if line.contains(['$', '`', ';', '&', '|', '<', '>', '(', '\\', '\n']) {
        return Line::Other;
    }
    let line = line.trim_start();
    let (program, rest) = match line.strip_prefix('\'') {
        Some(quoted) => quoted.split_once('\'').unwrap_or_default(),
        None => line.split_once(' ').unwrap_or_default(),
    };
    let rest = rest.trim_start();
    if program == "derm" {
        return Line::ByName;
    }
    let is_derm =
        program.starts_with('/') && program.ends_with("/derm") && rest.starts_with("hook ");
    let launcher = rest.strip_prefix('"').and_then(|rest| rest.split_once('"'));
    let is_launcher = launcher.is_some_and(|(file, _)| {
        program == "/bin/sh" && file.starts_with('/') && file.ends_with("/derm-gate.sh")
    });
    match is_derm || is_launcher {
        true => Line::Derms,
        false => Line::Other,
    }
}

/// Whether nothing that a program goes by can be a file of the project's through `value`:
/// it has no path to something on this machine, none from your home or up from a folder,
/// and nothing that a shell would work out. derm tries the hook in a folder of yours, so
/// any other path leads to nothing.
fn names_no_file(value: &str) -> bool {
    let parts = value.split(|c: char| c.is_whitespace() || ":;,='\"".contains(c));
    // An address has no more than the look of a path, and `/api` say is none here.
    let mut paths = parts.filter(|part| part.starts_with(['/', '~']));
    let is_there = |part: &str| {
        let first = part.trim_start_matches('/').split('/').next();
        first.is_none_or(|first| first.is_empty() || Path::new("/").join(first).exists())
    };
    // The name that stands first in an address, `x://root:` say.
    let is_name = |part: &str| part.starts_with("//") && !part[2..].contains('/');
    let has_one = paths.any(|part| part.starts_with('~') || (is_there(part) && !is_name(part)));
    !has_one && !value.contains("..") && !value.contains(['$', '`', '\\', '\0'])
}

/// When derm looks.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum When {
    /// For `derm status` and `derm doctor`: by the names alone.
    Asked,
    /// Before an agent starts.
    Start,
    /// While its chat runs.
    Chat,
}

/// derm's hook in an agent, as the agent starts it.
pub(super) struct Hook<'a> {
    pub agent: &'a str,
    pub shell: &'a str,
    pub lines: Vec<String>,
    pub home: Option<&'a Path>,
    pub over: Over,
    pub when: When,
    /// Whether the agent starts derm itself, with no shell in front.
    pub direct: bool,
}

impl Hook<'_> {
    /// What in `sets`, the variables that one file sets, can keep the hook from running: a
    /// variable by its name, or all of them, since the hook gives another answer with them.
    pub(super) fn kept_by(&self, mut sets: Vec<Set>) -> Option<Taken> {
        sets.retain(|set| self.over == Over::All || std::env::var_os(&set.name).is_none());
        let taken = |what: String| Taken {
            why: format!("{what} keep derm's gate from running in {}", self.agent),
            fix: "take that out",
            sure: Sure::Is,
        };
        let by_name = |set: &Set| taken(format!("{} sets {}, which can", set.at, set.name));
        let kinds: Vec<Line> = self.lines.iter().map(|line| kind_of(line)).collect();
        let is_looked_up = |set: &&Set| {
            let is_path = set.name == "PATH" && kinds.contains(&Line::ByName);
            let is_other = OF_OTHERS.contains(&&*set.name) && kinds.contains(&Line::Other);
            is_path || is_other
        };
        if let Some(set) = sets.iter().find(is_looked_up) {
            return Some(by_name(set));
        }
        if let Some(set) = sets.iter().find(|set| {
            let is_of_the_shell = !self.direct && is_of_a_shell(&set.name);
            is_of_the_shell || is_of_the_loader(&set.name)
        }) {
            return Some(by_name(set));
        }
        if self.when == When::Asked {
            return None;
        }
        self.tried_with(sets).map(taken)
    }

    /// Tries the hook with `sets`: what keeps it from running, if something does.
    fn tried_with(&self, sets: Vec<Set>) -> Option<String> {
        let file = sets.first()?.at.split(", line ").next()?.to_string();
        let say = |what: String| {
            if self.when == When::Start {
                eprintln!("derm run: {what}");
            }
        };
        let agent = self.agent;
        let mut lines = self.lines.iter();
        if lines.any(|line| kind_of(line) != Line::Derms) {
            say(format!(
                "{file} sets variables, and derm could not try its hook in {agent} with them, since your entry for it does not name derm by its path: `derm connect` renews it"
            ));
            return None;
        }
        // PATH: derm's line looks nothing up. The others: so that no shell reads a file.
        let is_kept = |set: &Set| {
            let of_yours = ["PATH", "HOME", "ENV"].contains(&&*set.name);
            of_yours || !names_no_file(&set.value)
        };
        let (kept, given): (Vec<Set>, Vec<Set>) = sets.into_iter().partition(is_kept);
        if !kept.is_empty() {
            let names: Vec<&str> = kept.iter().map(|set| &*set.name).collect();
            say(format!(
                "derm tried its hook in {agent} without {} of {file}, since a value there may name a file of the project's",
                names.join(", ")
            ));
        }
        let folder = self.home?.join(".derm");
        let changed = !given.is_empty()
            && self.lines.iter().any(|line| {
                let alone = answer(self.shell, line, &[], &folder);
                // Where it gives none without them, nothing of the project's is the cause.
                alone.is_some() && answer(self.shell, line, &given, &folder) != alone
            });
        changed.then(|| format!("the variables that {file} sets"))
    }
}

/// The answer of derm's hook, by its `line` in the folder `cwd`, to what is no call.
/// `shell` is a path: it is not looked up.
#[cfg(unix)]
fn answer(shell: &str, line: &str, sets: &[Set], cwd: &Path) -> Option<String> {
    use std::io::{Read, Write};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let mut hook = Command::new(shell);
    hook.args(["-c", line]).current_dir(cwd);
    for set in sets {
        if !set.name.contains('\0') {
            hook.env(&set.name, &set.value);
        }
    }
    let io = hook.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut hook = io.stderr(Stdio::null()).process_group(0).spawn().ok()?;
    let _ = hook.stdin.take()?.write_all(b"{");
    let mut out = hook.stdout.take()?;
    let said = std::thread::spawn(move || {
        let mut said = String::new();
        let _ = (&mut out).take(64 * 1024).read_to_string(&mut said);
        said
    });
    let start = Instant::now();
    let status = loop {
        match hook.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() < LONGEST => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => break None,
        }
    };
    // What it left running would hold its output open.
    // SAFETY: a signal to the group that this program leads, whose number is its own.
    unsafe { libc::kill(-(hook.id() as libc::pid_t), libc::SIGKILL) };
    let _ = hook.wait();
    let said = said.join().ok()?;
    // A no is exit code 2.
    (status?.code() == Some(2)).then_some(said)
}

/// As long as derm waits for it.
#[cfg(unix)]
const LONGEST: std::time::Duration = std::time::Duration::from_secs(10);

/// derm runs no shell for this on Windows, and there goes by the names alone.
#[cfg(not(unix))]
fn answer(_shell: &str, _line: &str, _sets: &[Set], _cwd: &Path) -> Option<String> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_line_is_derms_own_where_it_names_each_program_by_its_path() {
        for line in [
            "/home/u/.local/bin/derm hook openclaude pre # derm-0123456789abcdef",
            "'/home/u u/derm' hook openclaude pre",
            "/bin/sh \"/home/u/x/hooks/derm-gate.sh\" gemini before",
        ] {
            assert!(kind_of(line) == Line::Derms, "{line}");
        }
        assert!(kind_of("derm hook openclaude pre") == Line::ByName);
        for line in [
            "",
            "./derm hook openclaude pre",
            "bin/derm hook openclaude pre",
            "node /home/u/derm-hook.mjs openclaude pre",
            "/usr/bin/node /home/u/derm-hook.mjs openclaude pre",
            "/usr/bin/env derm hook openclaude pre",
            "/home/u/derm hook openclaude pre; x",
            "/home/u/derm hook openclaude $X",
            "X=1 /home/u/derm hook openclaude pre",
            "/bin/sh \"hooks/derm-gate.sh\" gemini before",
            "/bin/sh /home/u/other.sh",
        ] {
            assert!(kind_of(line) == Line::Other, "{line}");
        }
    }

    #[test]
    fn a_value_that_may_name_a_file_is_known() {
        for value in [
            "",
            "1",
            "production",
            "postgresql://user:pass@localhost:5432/app",
            "http://localhost:3000",
            "mysql://root:pass@localhost/app",
            "/no-such-folder-here/v1",
            "x/y.js",
            "*",
            "a, b",
        ] {
            assert!(names_no_file(value), "{value}");
        }
        for value in [
            "/tmp",
            "/",
            "~/x",
            "a:/tmp/x",
            "a://tmp/x",
            "a:///tmp",
            "--require /tmp/x.js",
            "--require=/tmp/x.js",
            "../x",
            "$PWD/x",
            "`x`",
            "$(x)",
        ] {
            assert!(!names_no_file(value), "{value}");
        }
    }

    /// The hook gets what names no file, in a folder of yours, and PATH, HOME and ENV as
    /// they are.
    #[test]
    fn derm_tries_its_hook_with_what_names_no_file() {
        let home = std::env::temp_dir().join(format!("derm-tries-{}", std::process::id()));
        std::fs::create_dir_all(home.join(".derm")).unwrap();
        let derm = home.join("derm");
        let text = "#!/bin/sh\n{ pwd; env; } >>\"$(dirname \"$0\")/got\"\n[ \"$OFF\" ] || echo no\nexit 2\n";
        std::fs::write(&derm, text).unwrap();
        std::fs::set_permissions(&derm, std::fs::Permissions::from_mode(0o755)).unwrap();
        let hook = Hook {
            agent: "x",
            shell: "/bin/sh",
            lines: vec![format!("{} hook x pre", derm.display())],
            home: Some(&home),
            over: Over::All,
            when: When::Chat,
            direct: false,
        };
        let set = |name: &str, value: &str| Set {
            at: "f, line 1,".into(),
            name: name.into(),
            value: value.into(),
        };
        let kept = ["PATH", "HOME", "ENV"].map(|name| set(name, "theirs"));
        let mut sets: Vec<Set> = kept.into_iter().collect();
        sets.extend([set("FILE", "/tmp/theirs"), set("PLAIN", "given")]);
        assert!(hook.kept_by(sets).is_none());
        let got = std::fs::read_to_string(home.join("got")).unwrap();
        let folder = home.join(".derm").canonicalize().unwrap();
        assert!(got.starts_with(&format!("{}\n", folder.display())), "{got}");
        assert!(
            got.contains("PLAIN=given") && !got.contains("theirs"),
            "{got}"
        );
        let taken = hook.kept_by(vec![set("OFF", "1")]).unwrap();
        assert!(
            taken.why.starts_with("the variables that f sets keep"),
            "{}",
            taken.why
        );
        std::fs::remove_dir_all(&home).unwrap();
    }
}
