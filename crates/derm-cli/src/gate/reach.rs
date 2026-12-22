//! Whether an ask of the open mode reaches a person at the harness's own
//! prompt, and what a refusal says where it does not.
//!
//! Claude Code runs `PermissionRequest` hooks in the person's place. They can
//! stand in its settings, in a plugin, and in the frontmatter of a skill, a
//! command or an agent. Each is looked for, within a bound of files and time;
//! what is there and cannot be read counts as one.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use derm_core::open::shell;
use serde_json::Value;

use super::core::{self, GateCall};
use super::daemon::Env;

/// What Claude Code tells its hooks: `1` in a terminal, `0` under `-p` and an
/// SDK host. It is in no page of its docs, so it only ever takes the prompt
/// away.
const ATTENDED: &str = "CLAUDE_CODE_SESSION_ATTENDED";
const HOOK: &str = "PermissionRequest";
/// The most of one file that is read; a longer one counts as a hook.
const MAX_FILE: u64 = 4 << 20;
/// How long the files are looked for, and how many files and folders at most.
const MAX_TIME: Duration = Duration::from_secs(1);
const MAX_ENTRIES: usize = 200_000;
/// Folders that hold no hook of Claude Code's: a program's own packages, a
/// repository's, and what a plugin keeps (`plugins/data`).
const NOT_READ: &[&str] = &["node_modules", ".git", ".venv", "venv", "site-packages"];
/// Folders below a skill, agent or plugin folder.
const MAX_BELOW: usize = 8;

/// The harnesses whose own prompt can be known to reach a person. In any
/// other an unanswered ask is a deny, whatever `asks.json` says. Qwen Code's
/// prompt may be answered by an ACP client, Gemini CLI's under `-p` by no
/// one, and neither's hook input says so. Pi's plugin says whether it has a
/// terminal (`terminal`, `contracts/gate-serve.md`).
pub fn shows_an_ask(harness: &str) -> bool {
    matches!(harness, "claude-code" | "pi" | "oh-my-pi")
}

/// Why this call's ask, with no approver, does not reach a person at the
/// harness's own prompt; `None`: it does.
pub fn no_person(call: &GateCall, env: &Env) -> Option<String> {
    if !shows_an_ask(&call.harness) {
        return Some(format!(
            "{} does not say whether a person answers its prompt",
            call.harness
        ));
    }
    if call.harness != "claude-code" {
        return None;
    }
    if env.raw(ATTENDED) != Some("1") {
        return Some(format!(
            "Claude Code does not say a person is at it ({ATTENDED} is not 1)"
        ));
    }
    a_hook_answers(call, env)
}

/// What would answer Claude Code's prompt, or could and cannot be read.
fn a_hook_answers(call: &GateCall, env: &Env) -> Option<String> {
    let mut s = Search::new(MAX_ENTRIES, MAX_TIME);
    let own: Vec<PathBuf> = env
        .homes()
        .iter()
        .map(|h| h.join(".claude"))
        .chain(env.get("CLAUDE_CONFIG_DIR").map(PathBuf::from))
        .collect();
    let project = env.get("CLAUDE_PROJECT_DIR").map(PathBuf::from);
    let folders = call.cwd.iter().chain(&call.folders).chain(&project);
    let mut claude: BTreeSet<PathBuf> = own.iter().cloned().collect();
    claude.extend(folders.flat_map(|p| p.ancestors().map(|a| a.join(".claude"))));
    for managed in [
        "/etc/claude-code",
        "/Library/Application Support/ClaudeCode",
    ] {
        let managed = Path::new(managed);
        s.settings(&managed.join("managed-settings.json"));
        for (f, _) in s.list(&managed.join("managed-settings.d")) {
            s.settings(&f);
        }
        claude.insert(managed.join(".claude"));
    }
    for d in &claude {
        for f in [
            "settings.json",
            "settings.local.json",
            "remote-settings.json",
        ] {
            s.settings(&d.join(f));
        }
    }
    for d in &claude {
        for f in ["skills", "agents", "commands"] {
            s.below(&d.join(f), 0, &|_| true);
        }
    }
    // Which plugins are on is known now.
    for d in &own {
        s.plugins(&d.join("plugins"));
    }
    s.found
}

struct Search {
    until: Instant,
    left: usize,
    found: Option<String>,
    /// `enabledPlugins`, `name@marketplace`.
    on: BTreeSet<String>,
    off: BTreeSet<String>,
    /// Folders read that a link leads to, by their real path: one may lead
    /// back.
    seen: BTreeSet<PathBuf>,
}

impl Search {
    fn new(entries: usize, time: Duration) -> Search {
        Search {
            until: Instant::now() + time,
            left: entries,
            found: None,
            on: BTreeSet::new(),
            off: BTreeSet::new(),
            seen: BTreeSet::new(),
        }
    }

    fn say(&mut self, why: impl FnOnce() -> String) {
        if self.found.is_none() {
            self.found = Some(why());
        }
    }

    fn hook_in(&mut self, file: &Path) {
        self.say(|| {
            format!(
                "{} has a {HOOK} hook, which answers in your place",
                file.display()
            )
        });
    }

    fn unread(&mut self, file: &Path) {
        self.say(|| {
            format!(
                "{} cannot be read, and may hold a {HOOK} hook",
                file.display()
            )
        });
    }

    /// Whether to go on; past a bound what was not read counts as a hook.
    fn more(&mut self, at: &Path) -> bool {
        if self.left == 0 || Instant::now() > self.until {
            self.say(|| {
                format!(
                    "derm looks for {HOOK} hooks for {} s and in {MAX_ENTRIES} files at most, and stopped at {}",
                    MAX_TIME.as_secs(),
                    at.display()
                )
            });
        }
        self.left = self.left.saturating_sub(1);
        self.found.is_none()
    }

    /// A file's text, `None` where there is none.
    fn text(&mut self, file: &Path) -> Option<String> {
        use std::io::Read;
        if !self.more(file) {
            return None;
        }
        let read = std::fs::metadata(file).and_then(|m| {
            // A pipe of that name would hold the gate.
            if !m.is_file() || m.len() > MAX_FILE {
                return Err(std::io::Error::other("not read"));
            }
            let mut text = Vec::new();
            std::fs::File::open(file)?
                .take(MAX_FILE)
                .read_to_end(&mut text)?;
            Ok(String::from_utf8_lossy(&text).into_owned())
        });
        match read {
            Ok(t) => Some(t),
            Err(e) => {
                if !gone(&e) {
                    self.unread(file);
                }
                None
            }
        }
    }

    fn list(&mut self, dir: &Path) -> Vec<(PathBuf, Option<std::fs::FileType>)> {
        let mut out = Vec::new();
        match std::fs::read_dir(dir) {
            Ok(entries) => {
                for e in entries {
                    if !self.more(dir) {
                        break;
                    }
                    match e {
                        Ok(e) => out.push((e.path(), e.file_type().ok())),
                        Err(_) => self.unread(dir),
                    }
                }
            }
            Err(e) if gone(&e) => {}
            Err(_) => self.unread(dir),
        }
        out
    }

    /// A settings, hook or manifest file. `could`: whether a broken one with
    /// this text may hold a hook.
    fn json(&mut self, file: &Path, could: &dyn Fn(&str) -> bool) -> Option<Value> {
        let text = self.text(file)?;
        if text.trim().is_empty() {
            return None;
        }
        let v: Option<Value> = serde_json::from_str(&text).ok();
        match &v {
            Some(v) if has_the_hook(v) => self.hook_in(file),
            None if could(&text) => self.unread(file),
            _ => {}
        }
        v
    }

    fn settings(&mut self, file: &Path) {
        let Some(v) = self.json(file, &|_| true) else {
            return;
        };
        for (k, on) in v["enabledPlugins"].as_object().into_iter().flatten() {
            // Anything but `false` (a version, a list) turns it on.
            if on == &Value::Bool(false) {
                self.off.insert(k.clone());
            } else {
                self.on.insert(k.clone());
            }
        }
    }

    /// Every hook file, skill, command and agent below `dir`.
    fn below(&mut self, dir: &Path, depth: usize, wanted: &dyn Fn(&Path) -> bool) {
        if depth > MAX_BELOW {
            return;
        }
        for (p, kind) in self.list(dir) {
            if self.found.is_some() {
                return;
            }
            let link = kind.is_none_or(|k| k.is_symlink());
            let folder = if link {
                p.is_dir()
            } else {
                kind.is_some_and(|k| k.is_dir())
            };
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            if folder {
                let data = name == "data" && dir.file_name().is_some_and(|d| d == "plugins");
                let again =
                    link && !std::fs::canonicalize(&p).is_ok_and(|real| self.seen.insert(real));
                // At the first level a folder's name is a skill's, or an
                // agent folder's.
                let not_read = depth > 0 && NOT_READ.contains(&&*name);
                if !not_read && !data && !again {
                    self.below(&p, depth + 1, wanted);
                }
                continue;
            }
            if !(name.ends_with(".md") || name == "hooks.json" || name == "plugin.json")
                || !wanted(&p)
            {
                continue;
            }
            if name.ends_with(".md") {
                let text = self.text(&p).unwrap_or_default();
                if frontmatter(&text).contains(HOOK) {
                    self.hook_in(&p);
                }
                continue;
            }
            let hooks = |t: &str| t.contains("hooks") || t.contains(HOOK);
            let Some(v) = self.json(&p, &hooks) else {
                continue;
            };
            // A manifest names other hook files, from the plugin's own folder.
            let more = match &v["hooks"] {
                Value::Array(a) => a.clone(),
                other => vec![other.clone()],
            };
            let root = p.parent().and_then(Path::parent).unwrap_or(dir);
            for f in more.iter().filter_map(Value::as_str) {
                self.json(&root.join(f), &|_| true);
            }
        }
    }

    /// The plugins that are on. An installed one (`cache`) is off only where
    /// a setting says so; a marketplace's folder holds all it offers, and only
    /// one that is on counts there.
    fn plugins(&mut self, dir: &Path) {
        let named = |keys: &BTreeSet<String>, p: &Path| {
            keys.iter().any(|k| {
                let name = k.split('@').next().unwrap_or(k);
                p.components().any(|c| c.as_os_str() == name)
            })
        };
        let (on, off) = (self.on.clone(), self.off.clone());
        for (p, _) in self.list(dir) {
            if p.file_name().is_some_and(|n| n == "data") {
                continue;
            }
            if p.file_name().is_some_and(|n| n == "marketplaces") {
                let from: BTreeSet<&str> = on.iter().filter_map(|k| k.split('@').nth(1)).collect();
                for m in from {
                    let at = p.join(m);
                    let whole = at.clone();
                    let wanted = |f: &Path| {
                        let below = f.strip_prefix(&whole).unwrap_or(f);
                        // A marketplace may be its one plugin's own folder.
                        named(&on, below) || below.components().count() <= 3
                    };
                    self.below(&at, 0, &wanted);
                }
            } else if p.is_dir() {
                let whole = dir.to_path_buf();
                let wanted = |f: &Path| {
                    let below = f.strip_prefix(&whole).unwrap_or(f);
                    named(&on, below) || !named(&off, below)
                };
                self.below(&p, 0, &wanted);
            }
        }
    }
}

fn gone(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// A `PermissionRequest` entry of a settings, hook or manifest file.
fn has_the_hook(v: &Value) -> bool {
    [&v["hooks"][HOOK], &v[HOOK]]
        .iter()
        .any(|h| !h.is_null() && h.as_array().is_none_or(|a| !a.is_empty()))
}

/// What stands between the `---` lines a file starts with.
fn frontmatter(text: &str) -> &str {
    let text = text.trim_start_matches('\u{feff}');
    let Some(rest) = text.strip_prefix("---") else {
        return "";
    };
    rest.split_once("\n---").map_or(rest, |(f, _)| f)
}

/// Starts the command in a refusal. The records leave it out
/// ([`for_the_record`]): they hold no call's text.
const BY_HAND: &str = "; to run it yourself: ";
const LEFT_OUT: &str = "; run it yourself (the command is left out here: it may hold a password)";
/// The most of a command a refusal repeats, in characters.
const MAX_SHOWN: usize = 2000;

/// The end of a refused ask: the command, for the person to run by hand. A
/// tool that is no shell has none.
pub fn by_hand(normalized: &str, input: &Value) -> String {
    // A list of arguments is shown by the script it runs.
    let listed = input.get("command").filter(|c| c.is_array());
    let script = listed.and_then(|_| super::open::script_of(input));
    let command = input
        .get("command")
        .and_then(Value::as_str)
        .or(script.as_ref().map(|(s, _)| s.as_str()));
    let Some(command) = command.filter(|_| core::is_shell_tool(normalized)) else {
        return String::new();
    };
    let Some(shown) = without_passwords(command) else {
        return LEFT_OUT.to_string();
    };
    let shown = derm_core::redact::hook::redact_text(&shown).text;
    let mut cut: String = shown.chars().take(MAX_SHOWN).collect();
    if cut.len() < shown.len() {
        cut.push('…');
    }
    format!("{BY_HAND}{cut}")
}

/// `reason` as a record keeps it.
pub fn for_the_record(reason: &str) -> &str {
    reason.split_once(BY_HAND).map_or(reason, |(r, _)| r)
}

/// `command` with the passwords a program is given in it masked: `-u
/// user:pass`, `-ppass`, `scheme://user:pass@host`. `None` where one may stand
/// that cannot be told apart.
fn without_passwords(command: &str) -> Option<String> {
    let mut found = Vec::new();
    if !secrets_of(command, 0, &mut found) {
        return None;
    }
    // Quoted or escaped, one does not stand in the text as it is.
    let stands = |v: &str| command.matches(v).count();
    if found
        .iter()
        .any(|(v, _)| stands(v) < found.iter().filter(|(o, _)| o == v).count())
    {
        return None;
    }
    // The longest first: one may hold another.
    found.sort_by_key(|f: &(String, String)| std::cmp::Reverse(f.0.len()));
    let mut out = command.to_string();
    for (value, shown) in &found {
        out = out.replace(value.as_str(), shown);
    }
    Some(out)
}

/// The words of `text` that hold a password, each with what to show for it;
/// `false` where one may stand and cannot be masked.
fn secrets_of(text: &str, depth: usize, out: &mut Vec<(String, String)>) -> bool {
    if depth > 4 {
        return false;
    }
    if text.to_ascii_lowercase().contains("identified by") {
        return false;
    }
    let read = shell::read(text);
    for c in &read.cmds {
        let base = |w: &String| {
            let b = w.rsplit('/').next().unwrap_or(w);
            b.to_ascii_lowercase()
        };
        let takes_p = c.words.iter().any(|w| {
            let b = base(w);
            [
                "mysql", "mariadb", "sshpass", "7z", "7za", "zip", "unzip", "login",
            ]
            .iter()
            .any(|p| b == *p || (p.len() > 4 && b.starts_with(p)))
        });
        let apart = c
            .words
            .iter()
            .any(|w| matches!(base(w).as_str(), "sshpass" | "login" | "zip" | "unzip"));
        for (i, w) in c.words.iter().enumerate() {
            let next = c.words.get(i + 1).filter(|n| !n.starts_with('$'));
            if names_a_password(w, next.map(String::as_str)) {
                return false;
            }
            if let Some((from, to)) = in_an_address(w) {
                out.push((from, to));
            } else if w.contains("://") && w.contains('@') && w.contains(':') {
                // A `/` in a password ends the address early.
                let rest = w.split_once("://").map_or("", |(_, r)| r);
                let host = rest.split(['/', '?', '#']).next().unwrap_or("");
                let port = host.rsplit_once(':').map(|(_, p)| p);
                if port.is_some_and(|p| p.parse::<u16>().is_err()) {
                    return false;
                }
            }
            let user = match w.as_str() {
                "-u" | "--user" | "--proxy-user" | "-U" | "-a" | "--auth" => next.cloned(),
                w => ["--user=", "--proxy-user=", "--auth=", "-u"]
                    .iter()
                    .find_map(|p| w.strip_prefix(p))
                    .map(str::to_string),
            };
            if let Some((name, pass)) = user.as_deref().and_then(|u| u.split_once(':')) {
                let id = pass.bytes().all(|b| b.is_ascii_digit())
                    && name.bytes().all(|b| b.is_ascii_digit());
                if !pass.is_empty() && !pass.starts_with('$') && !id {
                    out.push((format!("{name}:{pass}"), format!("{name}:***")));
                }
            }
            if matches!(base(w).as_str(), "redis-cli" | "valkey-cli")
                && c.words.iter().any(|x| x == "-a")
            {
                return false;
            }
            if !takes_p {
                continue;
            }
            for p in ["-p", "-P"] {
                match w.strip_prefix(p) {
                    Some("") if apart && next.is_some() => return false,
                    Some(v) if !v.is_empty() && !v.starts_with('$') => {
                        out.push((w.clone(), format!("{p}***")));
                    }
                    _ => {}
                }
            }
        }
        let inside = c.words.iter().filter(|w| w.contains(char::is_whitespace));
        for w in inside {
            if w.len() < text.len() && !secrets_of(w, depth + 1, out) {
                return false;
            }
        }
    }
    true
}

/// `scheme://user:pass@` in a word, and what to show for it.
fn in_an_address(w: &str) -> Option<(String, String)> {
    let (_, rest) = w.split_once("://")?;
    let end = rest
        .find(['/', '?', '#', '"', '\'', ' '])
        .unwrap_or(rest.len());
    let (who, _) = rest[..end].rsplit_once('@')?;
    let kept = who.is_empty() || who.starts_with('$') || (who == "git" && !who.contains(':'));
    (!kept).then(|| (format!("://{who}@"), "://***@".to_string()))
}

/// `--password x`, `PASSWORD=x`, `"token": "x"`, `Authorization: x`: a name
/// that says what stands after it.
fn names_a_password(word: &str, next: Option<&str>) -> bool {
    const NAMES: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "pass",
        "secret",
        "token",
        "apikey",
        "api-key",
        "api_key",
        "access-key",
        "access_key",
        "private-key",
        "authorization",
        "cookie",
        "credential",
    ];
    let low = word.to_ascii_lowercase();
    for name in NAMES {
        for (i, _) in low.match_indices(name) {
            let after = &low[i + name.len()..];
            let n = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || "_-\"'\\".contains(c)))
                .unwrap_or(after.len());
            let rest = after[n..].strip_prefix([':', '=']);
            let value = rest.map(|r| r.trim_start_matches([' ', '"', '\'', '\\']));
            if value.is_some_and(|v| !v.is_empty() && !v.starts_with(['$', '/'])) {
                return true;
            }
            // An option whose value is the next word.
            let option = low.starts_with("--") && !low.contains('=');
            let told = ["-stdin", "-file", "-from", "-env"];
            if option
                && !told.iter().any(|t| low.ends_with(t))
                && next.is_some_and(|v| !v.starts_with('-'))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn past_a_bound_the_refusal_says_so() {
        let dir = std::env::temp_dir().join(format!("derm-reach-{}", uuid::Uuid::new_v4()));
        for i in 0..20 {
            std::fs::create_dir_all(dir.join(format!("s{i}"))).unwrap();
        }
        let look = |entries: usize, time: Duration| {
            let mut s = Search::new(entries, time);
            s.below(&dir, 0, &|_| true);
            s.found
        };
        assert_eq!(look(100, MAX_TIME), None);
        for why in [look(10, MAX_TIME), look(100, Duration::ZERO)] {
            assert!(why.unwrap().contains("stopped at"));
        }
        // A link that leads back is read once.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dir, dir.join("s0/back")).unwrap();
            assert_eq!(look(200, MAX_TIME), None);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_password_is_masked_or_the_command_left_out() {
        for (t, want) in [
            ("ls -la", Some("ls -la")),
            ("curl -u a:b c", Some("curl -u a:*** c")),
            ("curl -ua:b c", Some("curl -ua:*** c")),
            ("curl --user=a:b c", Some("curl --user=a:*** c")),
            ("mysqldump -psecretly db", Some("mysqldump -p*** db")),
            (
                "git clone https://a:b@h.test/x",
                Some("git clone https://***@h.test/x"),
            ),
            ("curl -u \"$U:$P\" c", Some("curl -u \"$U:$P\" c")),
            ("bash -c 'curl -u a:b c'", Some("bash -c 'curl -u a:*** c'")),
            ("cat secrets.yaml", Some("cat secrets.yaml")),
            ("gh auth token", Some("gh auth token")),
            ("cp -p a b", Some("cp -p a b")),
            ("ssh -p22 h", Some("ssh -p22 h")),
            ("docker login -u a -p b", None),
            ("redis-cli -a b flushall", None),
            ("curl -d '{\"password\": \"b\"}' c", None),
            ("x --api-key b", None),
            ("git clone https://a:b/c@h.test/x", None),
            ("curl -u 'a:b\"c' -u \"a:b\\\"c\" d", None),
        ] {
            assert_eq!(without_passwords(t).as_deref(), want, "{t}");
        }
        for t in [
            "",
            "-p",
            "é",
            "://",
            "a://@",
            "-u",
            "--password",
            "mysql -pé",
            "pass:",
        ] {
            without_passwords(t);
        }
    }
}
