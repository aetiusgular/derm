//! Row 1 of the open mode: secret material a call names, and whether naming
//! it is a read (row 2's mark). A name anywhere in the input asks, as in
//! every preset; only a read marks the chat.

use super::shell::Text;
use crate::policy::{names_entry, SECRET_PATHS};

/// Beside [`SECRET_PATHS`], in the open mode only: the harnesses' sign-in
/// files, which the other presets ask about as files of a control folder
/// (`derm-cli`'s `run/harness.rs` `credential`), files the preset asks about
/// under another step, more shells' histories, and the password hashes
/// (shadow(5)).
pub const OPEN_SECRET_PATHS: &[&str] = &[
    ".codex/auth.json",
    ".claude/.credentials.json",
    ".pi/agent/auth.json",
    ".gemini/oauth_creds.json",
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

/// The first secret `texts` (each a [`super::readings`]) name.
pub fn named(texts: &[String]) -> Option<&'static str> {
    SECRET_PATHS
        .iter()
        .chain(OPEN_SECRET_PATHS)
        .find(|e| texts.iter().any(|t| names_entry(t, e)))
        .copied()
        .or_else(|| {
            texts
                .iter()
                .any(|t| names_a_process_environment(t))
                .then_some("/proc/<pid>/environ")
        })
}

/// `/proc/<pid>/environ` and `/proc/<pid>/task/<tid>/environ` (proc(5)): the
/// variables a process was started with, tokens among them.
fn names_a_process_environment(text: &str) -> bool {
    text.match_indices("/environ").any(|(i, m)| {
        let after = text[i + m.len()..].chars().next();
        let ends = after.is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')));
        let start = text[..i]
            .rfind(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '=' | '<' | ':'))
            .map_or(0, |at| at + 1);
        ends && text[start..i].contains("proc/")
    })
}

/// Commands that print a sign-in token, by the words after the program's
/// global options. gh: `gh auth token`, `gh auth status --show-token`
/// (`-t`); gcloud: `auth [application-default] print-access-token` and
/// `print-identity-token`; aws: `configure export-credentials`, `ecr
/// get-login-password`; az: `account get-access-token`. From each tool's own
/// reference (cli.github.com/manual, cloud.google.com/sdk/gcloud/reference,
/// the AWS CLI's command reference, learn.microsoft.com/cli/azure).
pub fn prints_a_token(folded: &str, nested: &[String]) -> Option<String> {
    let texts = std::iter::once(folded).chain(nested.iter().map(String::as_str));
    texts
        .flat_map(|t| crate::command::head_commands(t, &["gh", "gcloud", "aws", "az"]))
        .find_map(|c| {
            let plain: Vec<&str> = c[1..]
                .iter()
                .map(String::as_str)
                .filter(|w| !w.starts_with('-'))
                .collect();
            let has = |w: &str| plain.contains(&w);
            let flag = |f: &[&str]| c[1..].iter().any(|w| f.contains(&w.as_str()));
            let what = match c[0].as_str() {
                "gh" if has("auth") && has("token") => "gh auth token",
                "gh" if has("auth") && has("status") && flag(&["-t", "--show-token"]) => {
                    "gh auth status --show-token"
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

/// Whether the shell text reads a secret it names: any command that names
/// one, unless it only carries the name as text (`echo`, `printf`, the
/// message of `git commit`) or writes it. `is_secret` says so of one word,
/// so that the caller can also follow links. In text this reading may split
/// wrongly every word counts, whatever its command.
pub fn read_by(text: &Text, is_secret: &dyn Fn(&str) -> bool) -> bool {
    text.cmds.iter().any(|c| {
        if !text.sure && c.words.iter().chain(&c.outs).any(|w| is_secret(w)) {
            return true;
        }
        if c.ins.iter().any(|w| is_secret(w)) {
            return true;
        }
        let head = c.words.first().map(String::as_str).unwrap_or("");
        match head {
            // A substitution in its words is a command of its own.
            "echo" | "printf" => false,
            "git" if c.words.get(1).is_some_and(|w| w == "commit") => {
                c.words.iter().enumerate().skip(2).any(|(i, w)| {
                    let message = w.starts_with("--message=")
                        || (w.starts_with("-m") && w.len() > 2)
                        || is_message_flag(&c.words[i - 1]);
                    !message && is_secret(w)
                })
            }
            _ => c.words.iter().any(|w| is_secret(w)),
        }
    })
}

/// `-m`, `--message`, or short flags that end in `m` (`-am`).
fn is_message_flag(w: &str) -> bool {
    w == "--message" || (w.starts_with('-') && !w.starts_with("--") && w.ends_with('m'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(text: &str) -> bool {
        read_by(&super::super::shell::read(text), &|w| {
            named(&super::super::readings(w)).is_some()
        })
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
