//! Row 1 of the open mode: secret material a call opens. What a command
//! carries as text (a commit's message, what `echo` prints, a search's
//! pattern) is no path and runs; so is a file's new text. So does reading
//! ssh's settings, the hosts it knows and public keys ([`public`]), and
//! creating or adding to an environment file ([`env_file`]). A read also
//! marks the chat (row 2).

use std::borrow::Cow;

use super::places::{parts, Places};
use super::shell::{self, Joined, Simple, Text};
use super::{later, readings, OpenCtx};
use crate::command::{command_base, is_assignment};
use crate::policy::{names_entry, SECRET_PATHS};

/// Beside [`SECRET_PATHS`], in the open mode only: the harnesses' sign-in
/// files, which the other presets ask about as files of a control folder
/// (`derm-cli`'s `run/harness.rs` `credential`; the rest by the names each
/// tool gives them), files the preset asks about under another step, more
/// shells' histories, the password hashes (shadow(5)), and the names projects
/// give their own ([`PROJECTS_OWN`]).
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
    "credentials.json",
    "secrets.yaml",
    "secrets.yml",
];

/// Of [`OPEN_SECRET_PATHS`]: with a template's ending (`secrets.yaml.example`)
/// such a file holds no values.
const PROJECTS_OWN: &[&str] = &["credentials.json", "secrets.yaml", "secrets.yml"];

fn names_one(text: &str, entry: &str) -> bool {
    const ENDINGS: &[&str] = &[".example", ".sample", ".template", ".dist"];
    if !names_entry(text, entry) {
        return false;
    }
    !PROJECTS_OWN.contains(&entry) || {
        let without = |t: String, e: &&str| t.replace(&format!("{entry}{e}"), "");
        names_entry(&ENDINGS.iter().fold(text.to_string(), without), entry)
    }
}

/// What [`SECRET_PATHS`] names a public file of ssh's by.
const SSH: &[&str] = &[".ssh/", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

/// Whether `path`, one whole path, is a file of ssh's that holds no secret:
/// its settings, the hosts it knows (`~/.ssh/config`, `known_hosts`) or a
/// public key (`*.pub`; ssh(1), FILES). Only reading one runs.
pub fn public(path: &str) -> bool {
    let home = ["$home/", "${home}/"].iter();
    let path = home
        .filter_map(|h| path.strip_prefix(h))
        .next()
        .unwrap_or(path);
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let odd = |c: char| c.is_whitespace() || "\"'`$(){}[]?=,:;|&<>\\".contains(c);
    let of_ssh = dir.rsplit('/').next() == Some(".ssh") && matches!(name, "config" | "known_hosts");
    let key = name.strip_suffix(".pub").is_some_and(|n| !n.is_empty());
    (of_ssh || key)
        && !path.contains(odd)
        && !path.split('/').any(|p| p == "..")
        && all_named(&readings(path)).iter().all(|e| SSH.contains(e))
}

/// Whether `path`, one whole path, is an environment file: `.env`,
/// `.env.local`, `prod.env`. A template holds no values, and direnv runs
/// `.envrc`. Creating one and adding to one runs, whatever folder it is in.
pub fn env_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let odd = |c: char| c.is_whitespace() || "\"'`$(){}[]*?=,:;|&<>\\".contains(c);
    !name.contains(odd)
        && (names_entry(name, ".env") || is_an_env_file(name))
        && all_named(&readings(path)).iter().all(|e| *e == ".env")
}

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

/// Substitutions that print a public file taken out of the words that hold
/// them, at most; any other is a name in its word.
const MAX_SHOWN: usize = 64;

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
    let sinks = later::sinks(&text.cmds);
    // `$(cat ~/.ssh/id_ed25519.pub)` gives its word what the file holds, and
    // no name.
    let mut shown: Vec<&str> = text.nested.iter().map(String::as_str).collect();
    shown.sort_unstable();
    shown.dedup();
    shown.retain(|t| shows_public(t));
    shown.truncate(MAX_SHOWN);
    for (i, c) in text.cmds.iter().enumerate() {
        if text.sure {
            places.enter(c.level);
        }
        let fed_on = sinks.take(i, c);
        let text_only =
            |k: usize| c.text_only.get(k) == Some(&true) || c.name_only.get(k) == Some(&true);
        for (k, w) in c.words.iter().chain(&c.ins).enumerate() {
            let runs = || {
                let left = left_to_run(&text.cmds, i, k, fed_on, ctx);
                left.is_some_and(|f| places.paths(w).iter().all(|(_, p)| f(p))) && !linked(w)
            };
            if text.sure && ((!fed_on && text_only(k)) || runs()) {
                if !whole.is_empty() {
                    accounted.extend(all_named(&readings(w)));
                }
                continue;
            }
            let w: Cow<str> = match shown.iter().any(|t| w.contains(t)) {
                true => Cow::Owned(shown.iter().fold(w.clone(), |w, t| w.replace(t, ""))),
                false => Cow::Borrowed(w),
            };
            // A word judged once from these folders is not judged again.
            if !seen.insert((w.clone(), k > 0, places.count())) {
                continue;
            }
            let found = named(&readings(&w))
                .or_else(|| parts(&w).skip(1).find_map(|p| named(&readings(p))))
                .or_else(|| holds_a_key(&w).then_some(KEY))
                .or_else(|| (k > 0).then(|| parts(&w).find_map(|p| joined(p, &places)))?)
                .or_else(|| linked(&w).then_some("a link to one"));
            if let Some(e) = found {
                return read(e);
            }
        }
        for (n, w) in c.outs.iter().enumerate() {
            if let Some(e) = path_named(w, &places) {
                accounted.push(e);
                accounted.extend(all_named(&readings(w)));
                let adds = c.adds.contains(&n) || creates(&text.cmds, i, w, ctx);
                let own = places.paths(w).iter().all(|(_, p)| env_file(p));
                if !(text.sure && adds && own && env_file(w)) {
                    written = Some(e);
                }
            }
        }
        if let Some(to) = later::goes_into(&c.words) {
            places.cd(to);
        }
    }
    if let Some(e) = whole.iter().find(|e| !accounted.contains(e)) {
        return read(e);
    }
    // A container's folders, or another machine's, are not known.
    let away = text.away.iter().find_map(|a| {
        let texts = readings(&a.text);
        in_shell(&texts, &a.read, &OpenCtx::default(), &|_| false).filter(|o| o.read)
    });
    away.or(written.map(|entry| Opened { entry, read: false }))
}

/// Whether the word `k` of the command at `i`, words and then `<` counted, is
/// a file of ssh's that the command only reads ([`public`]), or an
/// environment file it creates or adds to ([`env_file`]): the kind it is held
/// to where a link leads.
pub fn left_to_run(
    cmds: &[Simple],
    i: usize,
    k: usize,
    fed_on: bool,
    ctx: &OpenCtx,
) -> Option<fn(&str) -> bool> {
    let c = &cmds[i];
    let w = c.words.get(k).or_else(|| c.ins.get(k - c.words.len()))?;
    if public(w) {
        return reads(c, k, fed_on).then_some(public);
    }
    (env_file(w) && only_adds(cmds, i, k, ctx)).then_some(env_file)
}

/// The words of a command from its program on, and how many stand before.
fn from_program(c: &Simple) -> (&[String], usize) {
    let w = shell::from_program(&c.words);
    (w, c.words.len() - w.len())
}

/// Whether the command only reads the file its word `k` names, words and then
/// `<` counted, or copies it elsewhere. One that prints the name is none when
/// that is `fed_on` to what acts on it.
fn reads(c: &Simple, k: usize, fed_on: bool) -> bool {
    /// Beside the readers of row 5: pagers, clipboards, and ssh's own.
    const SHOWS: &[&str] = &[
        "less",
        "more",
        "bat",
        "batcat",
        "base64",
        "pbcopy",
        "xclip",
        "xsel",
        "wl-copy",
        "ssh",
        "ssh-copy-id",
    ];
    const NAMES: &[&str] = &[
        "echo", "printf", "ls", "find", "stat", "realpath", "readlink", "basename", "dirname",
        "file", "tree",
    ];
    if k >= c.words.len() {
        return true;
    }
    let (w, from) = from_program(c);
    let (Some(head), true) = (w.first().map(|h| command_base(h)), k > from) else {
        return false;
    };
    let at = |i: usize| w.get(i).map(String::as_str).unwrap_or("");
    let options = || w[1..].iter().filter(|a| a.starts_with('-'));
    match head {
        // The last operand is where it goes.
        "cp" | "scp" | "rsync" => {
            let last = w.iter().rposition(|a| !a.starts_with('-'));
            let other = |a: &String| a.contains('t') && !a.starts_with("--") || a.contains("--t");
            !options().any(|a| other(a) || a.starts_with("--rem"))
                && last.is_some_and(|l| k - from < l)
        }
        // `-l` shows a key, `-F` finds a host (`-f` here, as is the file's
        // own option); the others change the file (ssh-keygen(1)).
        "ssh-keygen" => {
            let letters: String = options().map(|a| &a[1..]).collect();
            letters.chars().all(|l| "lfveq".contains(l))
                && (letters.contains('l') || letters.matches('f').count() > 1)
        }
        "gh" | "glab" if at(1) == "ssh-key" => at(2) == "add",
        "git" if at(1) == "config" => at(w.len() - 1).ends_with(".pub"),
        h if SHOWS.contains(&h) => true,
        h => !(fed_on && NAMES.contains(&h)) && later::reads_only(&Simple::of(w), false),
    }
}

/// Whether the text of a substitution names secrets only as [`public`] files
/// whose content it prints.
fn shows_public(text: &str) -> bool {
    if !(text.contains(".ssh/") || text.contains(".pub")) {
        return false;
    }
    let read = shell::read(text);
    let names = |w: &String| {
        parts(w).any(|p| named(&readings(p)).is_some() || private_key(p)) || holds_a_key(w)
    };
    read.sure
        && read.cmds.iter().all(|c| {
            let words = c.words.iter().chain(&c.ins).enumerate();
            !c.outs.iter().any(names)
                && words
                    .filter(|(_, w)| names(w))
                    .all(|(k, w)| public(w) && reads(c, k, true))
        })
}

/// Whether the command at `i` only creates the environment file its word `k`
/// names, or adds to it: `tee -a`, and what `tee`, `cp`, `mv` or `install`
/// puts where there is none.
fn only_adds(cmds: &[Simple], i: usize, k: usize, ctx: &OpenCtx) -> bool {
    let c = &cmds[i];
    let (w, from) = from_program(c);
    let (Some(head), true) = (w.first().map(|h| command_base(h)), k > from) else {
        return false;
    };
    let options = || w[1..].iter().filter(|a| a.starts_with('-'));
    let short = |l: char| options().any(|a| !a.starts_with("--") && a.contains(l));
    let long = |n: &[&str]| options().any(|a| n.contains(&a.as_str()));
    let fresh = |w: &str| creates(cmds, i, w, ctx);
    match (head, c.words.get(k)) {
        ("tee", Some(w)) => short('a') || long(&["--append"]) || fresh(w),
        ("cp" | "mv" | "install", Some(w)) => {
            k + 1 == c.words.len()
                && !short('t')
                && !options().any(|a| a.starts_with("--t"))
                && (short('n') || long(&["--no-clobber", "--update=none"]) || fresh(w))
        }
        _ => false,
    }
}

/// Whether there is no file `w` names when the command at `i` runs: the gate
/// looked ([`OpenCtx::fresh`]), or the line did just before
/// (`[ -f .env ] ||`, `if [ ! -f .env ]; then`).
fn creates(cmds: &[Simple], i: usize, w: &str, ctx: &OpenCtx) -> bool {
    if ctx.fresh.contains(w) {
        return true;
    }
    let Some(before) = i.checked_sub(1).map(|n| &cmds[n]) else {
        return false;
    };
    let test: Vec<&str> = before
        .words
        .iter()
        .map(String::as_str)
        .filter(|x| !matches!(*x, "if" | "test" | "[" | "]" | "[[" | "]]"))
        .collect();
    let looks = |t: &[&str]| matches!(t, ["-f" | "-e" | "-s", f] if *f == w);
    let then = cmds[i].words.first().is_some_and(|x| x == "then");
    // What stands before the test may skip it: `a && [ -f .env ] || cp`.
    match (before.joined, cmds[i].joined, test.as_slice()) {
        (Joined::Free, Joined::Or, t) => looks(t),
        (Joined::Free | Joined::And, Joined::And, ["!", t @ ..]) => looks(t),
        (Joined::Free | Joined::And, Joined::Free, ["!", t @ ..]) => then && looks(t),
        _ => false,
    }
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
        .filter(|e| texts.iter().any(|t| names_one(t, e)))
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

/// Commands that print a sign-in token, a keychain's password, a cluster's
/// secrets or the variables a program is started with, by the words after the
/// program's global options. gh: `gh auth token`, `gh auth status --show-token`
/// (`-t`); gcloud: `auth [application-default] print-access-token` and
/// `print-identity-token`, `config config-helper`; aws: `configure
/// export-credentials`, `configure get` of a secret, `ecr
/// get-login-password`; az: `account get-access-token`, `acr login
/// --expose-token`; git: `credential fill`, which `gh auth git-credential`
/// answers too (gitcredentials(7)); macOS's security: `find-*-password` with
/// `-w` or `-g`, `dump-keychain -d` (security(1)); `secret-tool lookup` and
/// `search` (libsecret's `secret-tool.c`), `kwallet-query -r`, `keyring get`
/// (their sources); `kubectl get secret`, and OpenShift's `oc`; `env` that
/// runs nothing and `printenv` (env(1), printenv(1)). From each tool's own
/// reference (cli.github.com/manual, cloud.google.com/sdk/gcloud/reference,
/// the AWS CLI's command reference, learn.microsoft.com/cli/azure).
pub fn prints_a_token(folded: &str, read: &Text) -> Option<String> {
    let away = read.away.iter().map(|a| &a.text);
    let texts = read.nested.iter().chain(away).map(String::as_str);
    let texts: Vec<&str> = std::iter::once(folded).chain(texts).collect();
    if let Some(program) = texts.iter().find_map(|t| prints_variables(t)) {
        return Some(program);
    }
    texts
        .into_iter()
        .flat_map(|t| {
            crate::command::head_commands(
                t,
                &[
                    "gh",
                    "gcloud",
                    "aws",
                    "az",
                    "git",
                    "heroku",
                    "fly",
                    "flyctl",
                    "gpg",
                    "gpg2",
                    "claude",
                    "security",
                    "secret-tool",
                    "kwallet-query",
                    "keyring",
                    "kubectl",
                    "oc",
                    "k3s",
                    "microk8s",
                    "minikube",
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
                "security" if shows_a_password(&c[1..]) => "security",
                "secret-tool" if has("lookup") => "secret-tool lookup",
                "secret-tool" if has("search") => "secret-tool search",
                "kwallet-query" if short('r') || flag(&["--read-password"]) => "kwallet-query -r",
                "keyring" if has("get") => "keyring get",
                "kubectl" | "oc" if gets_secrets(&c[1..]) => "kubectl get secret",
                "k3s" | "microk8s" | "minikube"
                    if c.get(1).is_some_and(|w| w == "kubectl") && gets_secrets(&c[2..]) =>
                {
                    "kubectl get secret"
                }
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

/// What a command of [`prints_a_token`]'s prints, for the person.
pub fn printed(command: &str) -> &'static str {
    match command.split(' ').next().unwrap_or("") {
        "env" | "printenv" | "get-childitem" => "the environment, and any token in it",
        "security" | "secret-tool" | "kwallet-query" | "keyring" => "a password from a keychain",
        "kubectl" => "a cluster's secrets",
        _ => "a sign-in token",
    }
}

/// Whether macOS's `security` prints a password (security(1)): `-w` or `-g`
/// of the two that find one, `-d` of `dump-keychain`. In a cluster what stands
/// after an option with a value is that value (`-swift`).
fn shows_a_password(args: &[String]) -> bool {
    const FINDS: &[&str] = &["find-generic-password", "find-internet-password"];
    let verb = |v: &str| args.iter().position(|a| a == v);
    let has = |from: usize, letters: &str, valued: &str| {
        let short = args[from..].iter().filter_map(|a| a.strip_prefix('-'));
        short.into_iter().any(|a| {
            let own = a.split(|c| valued.contains(c)).next().unwrap_or("");
            own.contains(|c| letters.contains(c))
        })
    };
    FINDS
        .iter()
        .find_map(|v| verb(v))
        .is_some_and(|i| has(i, "wg", "acdjlprst"))
        || verb("dump-keychain").is_some_and(|i| has(i, "d", ""))
}

/// Whether `kubectl` with `args` gets secrets: `get secret x`, `get
/// pods,secrets`, `get secret/x`. An option's value is no kind of thing
/// (kubectl's `get.go` and `config_flags.go`).
fn gets_secrets(args: &[String]) -> bool {
    const VALUED: &[&str] = &[
        "-n",
        "--namespace",
        "--context",
        "--cluster",
        "--user",
        "--kubeconfig",
        "--cache-dir",
        "--certificate-authority",
        "--client-certificate",
        "--client-key",
        "--as",
        "--as-uid",
        "--as-group",
        "--as-user-extra",
        "--token",
        "--username",
        "--password",
        "--tls-server-name",
        "-s",
        "--server",
        "--request-timeout",
        "--proxy-url",
        "-l",
        "--selector",
        "--label-columns",
        "--field-selector",
        "-f",
        "--filename",
        "-k",
        "--kustomize",
        "--sort-by",
        "-o",
        "--output",
        "--template",
        "--chunk-size",
        "--subresource",
        "--raw",
        "-v",
    ];
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return false;
    }
    let mut plain = args
        .iter()
        .enumerate()
        .filter(|(i, a)| !a.starts_with('-') && !(*i > 0 && VALUED.contains(&args[i - 1].as_str())))
        .map(|(_, a)| a.as_str());
    let secret = |k: &str| {
        let kind = k.split(['/', '.']).next();
        matches!(kind, Some("secret" | "secrets"))
    };
    plain.next() == Some("get")
        && (plain.next().is_some_and(|t| t.split(',').any(secret))
            || plain.any(|t| t.contains('/') && secret(t)))
}

/// The program on a line that prints the variables it is started with:
/// `printenv`, and `env` that runs nothing. A here-document no shell reads is
/// data (`docker build - <<E`, whose `ENV` is no command).
fn prints_variables(text: &str) -> Option<String> {
    if !text.contains("env") {
        return None;
    }
    let text = shell::without_data(text);
    crate::command::head_commands(&text, &["env", "printenv"])
        .into_iter()
        .find(|c| match c[0].as_str() {
            "env" => runs_nothing(&c[1..]),
            _ => !c[1..].iter().any(|a| a == "--help" || a == "--version"),
        })
        .map(|c| c[0].clone())
}

/// Whether `env` with `args` runs no command and so prints what it was
/// started with (env(1), GNU's and macOS's). `-i` and a `-` start with
/// nothing, `-S` holds a command, and `-u`, `-C` and `-P` take a word.
fn runs_nothing(args: &[String]) -> bool {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        i += 1;
        match a.as_str() {
            "-" | "--ignore-environment" | "--help" | "--version" => return false,
            "--unset" | "--chdir" => i += 1,
            a if a.starts_with("--split-string") => return false,
            a if a.starts_with("--") => {}
            a if a.starts_with('-') => {
                let at = a.find(|c| "ucp".contains(c));
                if a[..at.unwrap_or(a.len())].contains(['i', 's']) {
                    return false;
                }
                i += usize::from(at.is_some_and(|n| n + 1 == a.len()));
            }
            a if is_assignment(a) => {}
            _ => return false,
        }
    }
    true
}

/// Whether PowerShell text lists the variables (`Get-ChildItem Env:`,
/// about_Environment_Provider).
pub fn lists_variables(folded: &str) -> bool {
    let apart = |c: char| "\n;|{}()&".contains(c);
    folded.split(apart).any(|part| {
        let mut w = part.split_whitespace();
        let lists = ["get-childitem", "gci", "ls", "dir", "get-item", "gi"];
        w.next().is_some_and(|h| lists.contains(&h))
            && w.any(|a| {
                matches!(
                    a.trim_matches(['"', '\'']),
                    "env:" | "env:\\" | "env:/" | "env:*" | "env:\\*" | "env:/*"
                )
            })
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
    fn a_public_file_of_sshs_is_known_by_its_path() {
        for t in [
            "~/.ssh/config",
            "$home/.ssh/known_hosts",
            "/home/u/.ssh/id_rsa.pub",
            "~/.ssh/*.pub",
            "keys/deploy.pub",
        ] {
            assert!(public(t), "{t}");
        }
        for t in [
            "~/.ssh/id_rsa",
            "~/.ssh/config.d/x",
            "~/.ssh/authorized_keys",
            "~/.ssh/*",
            "~/.ssh/id_rsa{,.pub}",
            "~/.ssh/$k.pub",
            "~/.ssh/x.pub/../id_rsa",
            "~/.aws/x.pub",
            "~/.aws/config",
            "app/config",
            ".pub",
        ] {
            assert!(!public(t), "{t}");
        }
    }

    /// What the line opens, with `.env.new` not there yet.
    fn opens(text: &str) -> bool {
        let ctx = OpenCtx {
            fresh: [".env.new".to_string()].into(),
            ..OpenCtx::default()
        };
        let read = super::super::shell::read(text);
        in_shell(&readings(text), &read, &ctx, &|_| false).is_some()
    }

    #[test]
    fn making_an_environment_file_and_adding_to_one_open_none() {
        for t in [
            "echo a >> .env",
            "echo a | tee -a .env",
            "sudo tee -a prod.env < x",
            "echo a > .env.new",
            "cp x .env.new",
            "cp -n x .env",
            "[ -f .env ] || cp x .env",
            "cd a && [ ! -e .env ] && mv x .env",
            "if [ ! -f .env ]; then cp x .env; fi",
        ] {
            assert!(!opens(t), "{t}");
        }
        for t in [
            "echo a > .env",
            "echo a | tee .env",
            "cp x .env",
            "cp .env.new x",
            "cp -t .env.new x",
            "cat .env.new",
            "echo a >> .envrc",
            "echo a >> ~/.aws/.env",
            "cd a && [ -f .env ] || cp x .env",
            "[ -f b ] || cp x .env",
            "[ ! -f .env ]; cp x .env",
            "echo a >> .env 'b",
        ] {
            assert!(opens(t), "{t}");
        }
    }

    fn prints(text: &str) -> bool {
        prints_a_token(text, &super::super::shell::read(text)).is_some()
    }

    #[test]
    fn a_print_of_passwords_secrets_or_variables_is_known() {
        for t in [
            "env",
            "env -u a -c b",
            "sudo env a=1 | sort",
            "echo \"$(printenv a)\"",
            "bash <<e\nenv\ne",
            "docker exec -it web env",
            "ssh h env",
            "security find-generic-password -wa me",
            "security dump-keychain -rd",
            "kubectl -n x get -o yaml secrets,pods",
            "oc get pod/a secret/b",
        ] {
            assert!(prints(t), "{t}");
        }
        for t in [
            "env a=1 ls",
            "env -i a=1",
            "env -s 'ls -l'",
            "env --help",
            "docker build - <<e\nenv a=1\ne",
            "docker exec env ls",
            "ssh h env a=1 ls",
            "security find-generic-password -swift",
            "security dump-keychain",
            "kubectl get pods -n secret",
            "kubectl get secretstores",
            "kubectl describe secret x",
            "kubectl get",
        ] {
            assert!(!prints(t), "{t}");
        }
        assert!(lists_variables("gci env:\\ | sort name") && !lists_variables("$env:path"));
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
