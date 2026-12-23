//! Row 1 of the open mode: secret material a call opens. What a command
//! carries as text (a commit's message, what `echo` prints, a search's
//! pattern) is no path and runs; so is a file's new text. A read also marks
//! the chat (row 2).

use super::places::{parts, Places};
use super::shell::Text;
use super::{readings, OpenCtx};
use crate::policy::{names_entry, SECRET_PATHS};

/// Beside [`SECRET_PATHS`], in the open mode only: the harnesses' sign-in
/// files, which the other presets ask about as files of a control folder
/// (`derm-cli`'s `run/harness.rs` `credential`; the rest by the names each
/// tool gives them), files the preset asks about under another step, more
/// shells' histories, and the password hashes (shadow(5)).
pub const OPEN_SECRET_PATHS: &[&str] = &[
    ".codex/auth.json",
    ".claude/.credentials.json",
    ".pi/agent/auth.json",
    ".gemini/oauth_creds.json",
    ".qwen/oauth_creds.json",
    ".factory/auth",
    ".copilot/config.json",
    ".config/github-copilot/",
    ".kimi/credentials",
    ".kimi-code/credentials",
    ".local/share/opencode/auth.json",
    ".local/share/opencode/mcp-auth.json",
    // Read at each tool's source on 22 Dec 2026: goose (`config/base.rs`),
    // Hermes (`hermes_cli/auth.py`), grok-cli (`utils/settings.ts`), rclone
    // (docs.md), s3cmd (README), Composer (its authentication article),
    // Vercel (npm 69.7.0), Netlify (`lib/settings.ts`), flyctl
    // (`config.go`), glab, Stripe (`root.go`). Not read: Cursor's, Amp's and
    // grok's `auth.json`.
    ".config/goose/secrets.yaml",
    ".hermes/auth.json",
    ".grok/auth.json",
    ".grok/user-settings.json",
    ".cursor/auth.json",
    ".config/cursor/auth.json",
    ".local/share/amp/secrets.json",
    "rclone/rclone.conf",
    ".rclone.conf",
    ".s3cfg",
    ".composer/auth.json",
    "composer/auth.json",
    "com.vercel.cli/auth.json",
    ".config/netlify/config.json",
    "preferences/netlify/config.json",
    ".netlify/config.json",
    ".fly/config.yml",
    ".config/glab-cli/",
    ".config/stripe/",
    "service-account.json",
    "service_account.json",
    ".npmrc",
    ".sh_history",
    ".ksh_history",
    "fish_history",
    ".python_history",
    ".psql_history",
    ".mysql_history",
    "etc/shadow",
    "etc/gshadow",
];

/// Whether `path`, one whole path, is a secret by its name: `server.key`,
/// `a.pem`, an SSH host key. A public one is not, nor is the system's folder
/// of certificates.
pub fn private_key(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let stem = [".key", ".pem", ".p12", ".pfx", ".ppk"]
        .iter()
        .find_map(|e| name.strip_suffix(e));
    const PUBLIC: &[&str] = &[
        "cert",
        "cacert",
        "ca",
        "ca-cert",
        "ca-bundle",
        "chain",
        "fullchain",
    ];
    let odd = |c: char| c.is_whitespace() || "\"'()=:,;|&<>".contains(c);
    !path.contains(odd)
        && !path.contains("etc/ssl/certs/")
        && (stem.is_some_and(|s| {
            !s.is_empty() && !s.contains("pub") && !PUBLIC.contains(&s) && !s.starts_with('.')
        }) || (name.starts_with("ssh_host_") && name.ends_with("_key"))
            || is_an_env_file(name))
}

/// `prod.env`: an environment file by its ending. `process.env` and the like
/// are a program's own variables.
fn is_an_env_file(name: &str) -> bool {
    const OBJECTS: &[&str] = &[
        "process",
        "import.meta",
        "meta",
        "deno",
        "bun",
        "globalthis",
    ];
    name.strip_suffix(".env").is_some_and(|s| {
        !s.is_empty() && !OBJECTS.contains(&s) && !s.contains(['$', '(', '{', '*'])
    })
}

/// [`private_key`] of a word, or of a quoted name inside one that is code
/// (`open('server.key')`).
fn holds_a_key(word: &str) -> bool {
    parts(word).any(|p| private_key(p.trim_start_matches('@')))
        || (word.contains(['\'', '"'])
            && word.split(['\'', '"']).skip(1).step_by(2).any(private_key))
}

const KEY: &str = "a key or environment file by its name";

/// The secrets a path names from the folder the call runs in.
pub fn path_named(path: &str, places: &Places) -> Option<&'static str> {
    named(&readings(path))
        .or_else(|| private_key(path).then_some(KEY))
        .or_else(|| joined(path, places))
}

/// An entry only the folder and the path together name.
fn joined(path: &str, places: &Places) -> Option<&'static str> {
    places.paths(path).into_iter().find_map(|(dir, whole)| {
        let e = named(&readings(&whole))?;
        // A folder's own name that looks like a file on the list says
        // nothing of what is in it.
        (e.ends_with('/') || named(&readings(&dir)).is_none()).then_some(e)
    })
}

/// A secret a shell call opens, and whether it reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    pub entry: &'static str,
    pub read: bool,
}

/// What the line opens. `texts` are the whole input's readings: a name in
/// them that no word accounts for counts as read, and in text this reading
/// may split wrongly every name does. `linked`: whether a word leads to a
/// secret through a link.
pub fn in_shell(
    texts: &[String],
    text: &Text,
    ctx: &OpenCtx,
    linked: &dyn Fn(&str) -> bool,
) -> Option<Opened> {
    let read = |entry| Some(Opened { entry, read: true });
    let whole = all_named(texts);
    if !text.sure {
        if let Some(e) = whole.first() {
            return read(e);
        }
    }
    let mut places = Places::new(ctx);
    let mut written = None;
    let mut seen = std::collections::HashSet::new();
    let mut accounted: Vec<&'static str> = Vec::new();
    let sinks = super::later::sinks(&text.cmds);
    for (i, c) in text.cmds.iter().enumerate() {
        if text.sure {
            places.enter(c.level);
        }
        let fed_on = sinks.take(i, c);
        let text_only =
            |k: usize| c.text_only.get(k) == Some(&true) || c.name_only.get(k) == Some(&true);
        for (k, w) in c.words.iter().chain(&c.ins).enumerate() {
            if text.sure && !fed_on && text_only(k) {
                if !whole.is_empty() {
                    accounted.extend(all_named(&readings(w)));
                }
                continue;
            }
            // A word judged once from these folders is not judged again.
            if !seen.insert((w.as_str(), k > 0, places.count())) {
                continue;
            }
            let found = named(&readings(w))
                .or_else(|| parts(w).skip(1).find_map(|p| named(&readings(p))))
                .or_else(|| holds_a_key(w).then_some(KEY))
                .or_else(|| (k > 0).then(|| parts(w).find_map(|p| joined(p, &places)))?)
                .or_else(|| linked(w).then_some("a link to one"));
            if let Some(e) = found {
                return read(e);
            }
        }
        for w in &c.outs {
            if let Some(e) = path_named(w, &places) {
                accounted.push(e);
                written = Some(e);
            }
        }
        if let Some(to) = super::later::goes_into(&c.words) {
            places.cd(to);
        }
    }
    if let Some(e) = whole.iter().find(|e| !accounted.contains(e)) {
        return read(e);
    }
    // A container's folders, or another machine's, are not known.
    let away = text.away.iter().find_map(|(t, inner)| {
        in_shell(&readings(t), inner, &OpenCtx::default(), &|_| false).filter(|o| o.read)
    });
    away.or(written.map(|entry| Opened { entry, read: false }))
}

/// The first secret `texts` (each a [`super::readings`]) name.
pub fn named(texts: &[String]) -> Option<&'static str> {
    names(texts).next()
}

/// Every one.
fn all_named(texts: &[String]) -> Vec<&'static str> {
    names(texts).collect()
}

fn names(texts: &[String]) -> impl Iterator<Item = &'static str> + '_ {
    SECRET_PATHS
        .iter()
        .chain(OPEN_SECRET_PATHS)
        .filter(|e| texts.iter().any(|t| names_entry(t, e)))
        .copied()
        .chain(
            texts
                .iter()
                .any(|t| names_a_process_environment(t))
                .then_some("/proc/<pid>/environ"),
        )
}

/// `/proc/<pid>/environ` and `/proc/<pid>/task/<tid>/environ` (proc(5)): the
/// variables a process was started with, tokens among them.
fn names_a_process_environment(text: &str) -> bool {
    if !text.contains("/environ") {
        return false;
    }
    let apart = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '=' | '<' | ':');
    text.split(apart)
        .filter_map(|t| t.find("proc/").map(|i| &t[i..]))
        .any(|t| {
            t.match_indices("/environ").any(|(i, m)| {
                let after = t[i + m.len()..].chars().next();
                after.is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
            })
        })
}

/// Commands that print a sign-in token, by the words after the program's
/// global options. gh: `gh auth token`, `gh auth status --show-token`
/// (`-t`); gcloud: `auth [application-default] print-access-token` and
/// `print-identity-token`, `config config-helper`; aws: `configure
/// export-credentials`, `configure get` of a secret, `ecr
/// get-login-password`; az: `account get-access-token`, `acr login
/// --expose-token`; git: `credential fill`, which `gh auth git-credential`
/// answers too (gitcredentials(7)). From each tool's own
/// reference (cli.github.com/manual, cloud.google.com/sdk/gcloud/reference,
/// the AWS CLI's command reference, learn.microsoft.com/cli/azure).
pub fn prints_a_token(folded: &str, read: &Text) -> Option<String> {
    let away = read.away.iter().map(|(t, _)| t);
    let texts = read.nested.iter().chain(away).map(String::as_str);
    std::iter::once(folded)
        .chain(texts)
        .flat_map(|t| {
            crate::command::head_commands(
                t,
                &[
                    "gh", "gcloud", "aws", "az", "git", "heroku", "fly", "flyctl", "gpg", "gpg2",
                    "claude",
                ],
            )
        })
        .find_map(|c| {
            let plain: Vec<&str> = c[1..]
                .iter()
                .map(String::as_str)
                .filter(|w| !w.starts_with('-'))
                .collect();
            let has = |w: &str| plain.contains(&w);
            let flag = |f: &[&str]| c[1..].iter().any(|w| f.contains(&w.as_str()));
            // A cluster of short options (`-at`).
            let short = |l: char| {
                c[1..]
                    .iter()
                    .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains(l))
            };
            let what = match c[0].as_str() {
                "heroku" if has("auth:token") => "heroku auth:token",
                "fly" | "flyctl" if has("auth") && has("token") => "fly auth token",
                "fly" | "flyctl" if has("tokens") && has("create") => "fly tokens create",
                "gpg" | "gpg2" if c[1..].iter().any(|w| w.starts_with("--export-secret")) => {
                    "gpg --export-secret-keys"
                }
                "claude" if has("setup-token") => "claude setup-token",
                "gh" if has("auth") && has("token") => "gh auth token",
                "gh" if has("auth") && has("status") && (short('t') || flag(&["--show-token"])) => {
                    "gh auth status --show-token"
                }
                "gh" if has("auth") && has("git-credential") => "gh auth git-credential",
                "git" if has("credential") && has("fill") => "git credential fill",
                "gcloud" if has("config") && has("config-helper") => "gcloud config config-helper",
                "aws"
                    if has("configure")
                        && has("get")
                        && plain
                            .iter()
                            .any(|w| w.contains("secret") || w.contains("session_token")) =>
                {
                    "aws configure get"
                }
                "az" if has("acr") && has("login") && flag(&["--expose-token", "-t"]) => {
                    "az acr login --expose-token"
                }
                "gcloud" if has("print-access-token") => "gcloud auth print-access-token",
                "gcloud" if has("print-identity-token") => "gcloud auth print-identity-token",
                "aws" if has("export-credentials") => "aws configure export-credentials",
                "aws" if has("get-login-password") => "aws ecr get-login-password",
                "az" if has("get-access-token") => "az account get-access-token",
                _ => return None,
            };
            Some(what.to_string())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(text: &str) -> bool {
        let read = super::super::shell::read(text);
        in_shell(&readings(text), &read, &OpenCtx::default(), &|_| false).is_some_and(|o| o.read)
    }

    #[test]
    fn a_mention_is_no_read() {
        for t in [
            "echo .env",
            "printf '.env\\n' >> .gitignore",
            "git commit -m 'fix .env'",
            "git commit -am \"fix .env\"",
            "echo a=1 > .env",
            "cat .env.example",
        ] {
            assert!(!reads(t), "{t}");
        }
        for t in [
            "cat .env",
            "cat < .env",
            "echo \"$(cat .env)\"",
            "echo `cat .env`",
            "echo $(<.env)",
            "git commit -F .env",
            "python3 -c \"open('.env')\"",
            "sudo cat .env",
            "x=$(cat ~/.codex/auth.json)",
            "sh <<e\ncat .env\ne",
            "true\r# ; cat .env",
            "ls # .env",
        ] {
            assert!(reads(t), "{t}");
        }
    }

    #[test]
    fn a_private_key_is_known_by_its_name() {
        for t in [
            "server.key",
            "certs/a.pem",
            "/etc/ssh/ssh_host_rsa_key",
            "a.p12",
        ] {
            assert!(private_key(t), "{t}");
        }
        for t in [
            "server.pub",
            "a.pub.pem",
            "/etc/ssl/certs/x.pem",
            ".items.key",
            ".key",
            "f(o.key",
            "key",
        ] {
            assert!(!private_key(t), "{t}");
        }
    }

    #[test]
    fn a_process_environment_is_a_secret() {
        for t in [
            "cat /proc/self/environ",
            "cat /proc/1/task/2/environ",
            "cat </proc/$$/environ",
        ] {
            assert!(names_a_process_environment(t), "{t}");
        }
        for t in ["cat docs/environ", "cat /proc/self/environs", "ls /proc"] {
            assert!(!names_a_process_environment(t), "{t}");
        }
    }
}
