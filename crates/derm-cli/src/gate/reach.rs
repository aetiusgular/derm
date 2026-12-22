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
/// Files and folders looked at for one ask, at most, and for how long.
const MAX_ENTRIES: usize = 20_000;
const MAX_TIME: Duration = Duration::from_secs(1);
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

/// Whether this call's ask, with no approver, reaches a person at the
/// harness's own prompt.
pub fn reaches_a_person(call: &GateCall, env: &Env) -> bool {
    shows_an_ask(&call.harness)
        && (call.harness != "claude-code"
            || (env.raw(ATTENDED) == Some("1") && !a_hook_answers(call, env)))
}

fn a_hook_answers(call: &GateCall, env: &Env) -> bool {
    let mut s = Search {
        until: Instant::now() + MAX_TIME,
        looked: 0,
        found: false,
        on: BTreeSet::new(),
        off: BTreeSet::new(),
        seen: BTreeSet::new(),
    };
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
        for f in s.list(&managed.join("managed-settings.d")) {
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
    looked: usize,
    found: bool,
    /// `enabledPlugins`, `name@marketplace`.
    on: BTreeSet<String>,
    off: BTreeSet<String>,
    /// Folders read, by their real path: a link may lead back.
    seen: BTreeSet<PathBuf>,
}

impl Search {
    /// Whether to go on; past a bound what was not read counts as a hook.
    fn more(&mut self) -> bool {
        self.looked += 1;
        if self.looked > MAX_ENTRIES || Instant::now() > self.until {
            self.found = true;
        }
        !self.found
    }

    /// A file's text, `None` where there is none.
    fn text(&mut self, file: &Path) -> Option<String> {
        use std::io::Read;
        if !self.more() {
            return None;
        }
        let gone = |e: &std::io::Error| {
            matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            )
        };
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
                self.found |= !gone(&e);
                None
            }
        }
    }

    fn list(&mut self, dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        match std::fs::read_dir(dir) {
            Ok(entries) => {
                for e in entries {
                    if !self.more() {
                        break;
                    }
                    match e {
                        Ok(e) => out.push(e.path()),
                        Err(_) => self.found = true,
                    }
                }
            }
            Err(e) => {
                self.found |= !matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                );
            }
        }
        out
    }

    fn json(&mut self, file: &Path) -> Option<Value> {
        let text = self.text(file)?;
        if text.trim().is_empty() {
            return None;
        }
        let v = serde_json::from_str(&text);
        self.found |= v.is_err();
        v.ok()
    }

    fn settings(&mut self, file: &Path) {
        let Some(v) = self.json(file) else { return };
        self.found |= has_the_hook(&v);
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
        let Ok(real) = std::fs::canonicalize(dir) else {
            return;
        };
        if depth > MAX_BELOW || !self.seen.insert(real) {
            return;
        }
        for p in self.list(dir) {
            if self.found {
                return;
            }
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            if std::fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                if !matches!(&*name, "node_modules" | ".git") {
                    self.below(&p, depth + 1, wanted);
                }
            } else if !wanted(&p) {
                continue;
            } else if name.ends_with(".md") {
                let text = self.text(&p).unwrap_or_default();
                self.found |= frontmatter(&text).contains(HOOK);
            } else if name == "hooks.json" || name == "plugin.json" {
                if let Some(v) = self.json(&p) {
                    self.found |= has_the_hook(&v);
                    // A manifest names other hook files, from the plugin's
                    // own folder.
                    let more = match &v["hooks"] {
                        Value::Array(a) => a.clone(),
                        other => vec![other.clone()],
                    };
                    let root = p.parent().and_then(Path::parent).unwrap_or(dir);
                    for f in more.iter().filter_map(Value::as_str) {
                        let other = self.json(&root.join(f));
                        self.found |= other.is_some_and(|v| has_the_hook(&v));
                    }
                }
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
        for p in self.list(dir) {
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
    let command = input.get("command").and_then(Value::as_str);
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
