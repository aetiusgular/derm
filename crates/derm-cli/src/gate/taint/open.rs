//! Row 2 of the open mode: after the chat read a secret, a host it has not
//! reached asks, and so does a network program whose host cannot be read.
//! Every other taint rule is recorded. A host on this machine never asks.
//!
//! The mark is made when a call that reads a secret runs, or is asked about.
//! Pi's plugin tells the gate what the person answered at Pi's own card
//! ([`tells_the_answer`]), so there an ask marks on a yes only
//! ([`answered`]); elsewhere derm does not see the answer and the ask marks.
//!
//! The light tier's state file is written on the chat's first call. After
//! that a file that is missing, empty or cannot be read has lost what it
//! held, and counts as a secret read; so does a daemon that gives no answer.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use derm_core::open::shell;
use derm_core::policy::{
    decode_escapes, fold_text, names_control_path, permission_of, Action, Step,
};
use derm_tap::results::state::{Mark, State};
use derm_tap::results::verdict::{From, Verdict};
use derm_tap::results::{fingerprint, hosts};

use super::super::core::{is_shell_tool, GateAnswer, GateCall};
use super::super::daemon::{self, Env};
use super::super::open::{reads_a_secret, shell_text, Recorded};
use super::facts::{self, Facts};
use super::shell::{local_host, net_values};
use super::{light_verdict, mark_event, mark_id, review_event, rules, shown, Hit, Review};
use super::{paths, state};
use super::{Store, DAEMON_TIER};

/// The harnesses whose plugin records the person's answer to every ask with
/// the gate (`contracts/gate-serve.md`, `record`).
pub fn tells_the_answer(harness: &str) -> bool {
    matches!(harness, "pi" | "oh-my-pi")
}

/// What one call does that row 2 looks at.
struct Reach {
    /// What the other presets' rules read.
    today: Facts,
    secret: bool,
    /// Hosts off this machine it reaches, or may.
    hosts: Vec<String>,
    /// Those a program or a tool's own field names: only these are known
    /// afterwards. One in a text is not reached.
    known: Vec<String>,
    /// A network program whose host the line does not show.
    unread: bool,
}

impl Reach {
    fn of(call: &GateCall, normalized: &str, env: &Env, cwd: &Path) -> Reach {
        let today = facts::of_each(normalized, &call.tool_input, cwd, &env.homes());
        let mut hosts = today.hosts.clone();
        let mut known = Vec::new();
        let mut unread = false;
        if is_shell_tool(normalized) {
            let raw = decode_escapes(&shell_text(normalized, &call.tool_input));
            let raw = shell::without_carried(&raw);
            (known, unread) = reached(&raw);
            let read = shell::read(&raw);
            if read.sure {
                let mut judged = String::new();
                for c in read.cmds.iter().filter(|c| !c.comment) {
                    let words = c.words.iter().zip(&c.text_only).filter(|(_, t)| !**t);
                    for w in words.map(|(w, _)| w).chain(&c.outs).chain(&c.ins) {
                        judged.push_str(w);
                        judged.push(' ');
                    }
                }
                let named = hosts::url_hosts(&judged);
                let printed = hosts::url_hosts(&raw);
                hosts.retain(|h| named.contains(h) || !printed.contains(h));
            }
        } else if facts::WRITERS.contains(&normalized) {
            hosts.clear();
        } else {
            known = named_hosts(&call.tool_input);
        }
        hosts.extend(known.iter().cloned());
        let tidy = |v: &mut Vec<String>| {
            v.retain(|h| !local_host(h));
            v.sort();
            v.dedup();
        };
        tidy(&mut hosts);
        tidy(&mut known);
        Reach {
            today,
            secret: reads_a_secret(call, normalized, env) || derm_core::bound::is_hit(),
            hosts,
            known,
            unread,
        }
    }

    fn is_empty(&self) -> bool {
        self.today.is_empty() && !self.secret && self.hosts.is_empty() && !self.unread
    }
}

/// Programs that reach a host their operands name.
const NET: &[&str] = &[
    "curl",
    "wget",
    "wget2",
    "aria2c",
    "http",
    "https",
    "httpie",
    "xh",
    "lynx",
    "w3m",
    "links",
    "elinks",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
    "ftp",
    "lftp",
    "tftp",
    "ssh",
    "autossh",
    "scp",
    "sftp",
    "rsync",
    "dig",
    "nslookup",
    "host",
    "openssl",
    "psql",
    "pg_dump",
    "pg_restore",
    "mysql",
    "mysqldump",
    "mariadb",
    "redis-cli",
    "mongosh",
    "mongo",
    "docker",
    "podman",
    "aws",
    "gcloud",
    "gsutil",
    "az",
    "gh",
    "glab",
    "npm",
    "pnpm",
    "yarn",
    "twine",
    "cargo",
    "mail",
    "mailx",
    "mutt",
    "sendmail",
    "msmtp",
    "swaks",
    "rclone",
    "git",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
    "ssh-copy-id",
    "mosh",
    "grpcurl",
    "ping",
    "ping6",
    "nmap",
    "sqlcmd",
    "clickhouse-client",
    "heroku",
    "vercel",
    "vc",
    "fly",
    "flyctl",
    "netlify",
    "wrangler",
    "firebase",
    "supabase",
    "kubectl",
    "helm",
    "terraform",
    "tofu",
    "terragrunt",
    "bq",
    "pulumi",
    "cdk",
    "serverless",
    "sls",
    "doctl",
    "hcloud",
    "linode-cli",
    "railway",
    "gem",
];

/// Tools whose host is their provider's, or their own setting's: one host by
/// the tool's name, asked about once in a chat.
fn provider(head: &str) -> Option<&'static str> {
    Some(match head {
        "heroku" => "heroku.com",
        "vercel" | "vc" => "vercel.com",
        "fly" | "flyctl" => "fly.io",
        "netlify" => "netlify.com",
        "wrangler" => "cloudflare.com",
        "firebase" => "firebase.google.com",
        "supabase" => "supabase.com",
        "kubectl" | "helm" => "the cluster kubectl is set to",
        "bq" => "googleapis.com",
        "cdk" | "serverless" | "sls" => "amazonaws.com",
        "pulumi" => "pulumi.com",
        "doctl" => "digitalocean.com",
        "hcloud" => "hetzner.cloud",
        "linode-cli" => "linode.com",
        "railway" => "railway.com",
        "terraform" | "tofu" | "terragrunt" => "the providers terraform is set to",
        _ => return None,
    })
}

/// A field of a tool that names the host it reaches.
fn named_hosts(input: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    crate::gate::open::each(input, &mut |k, v| {
        let k = k.to_ascii_lowercase();
        let url = ["url", "uri", "href", "link"].iter().any(|w| k.contains(w));
        let host = ["host", "server", "domain", "endpoint", "address", "remote"]
            .iter()
            .any(|w| k.contains(w));
        if url || host {
            out.extend(hosts::url_hosts(v));
        }
        if host && !v.contains("://") {
            out.extend(hosts::host_word(v));
        }
    });
    out
}

/// A program whose host is no plain operand: its hosts, whether one is not
/// shown, or `None` when it is read as the others are.
fn by_its_own_words(c: &[String]) -> Option<(Vec<String>, bool)> {
    let low: Vec<String> = c.iter().map(|w| fold_text(w)).collect();
    let plain: Vec<&str> = low[1..]
        .iter()
        .map(String::as_str)
        .filter(|w| !w.starts_with('-'))
        .collect();
    let has = |w: &str| plain.contains(&w);
    let first = plain.first().copied().unwrap_or("");
    let nothing = Some((Vec::new(), false));
    let at = |h: &str| Some((vec![h.to_string()], false));
    // One named place: a host, or text that only holds it when it runs.
    let place = |w: &str| {
        let after = w.split_once("://").map_or(w, |(_, r)| r);
        let after = after.split(['/', '?']).next().unwrap_or(after);
        let after = after.rsplit('@').next().unwrap_or(after);
        if after.contains(['$', '`']) || after.is_empty() {
            return Some((Vec::new(), true));
        }
        let found = hosts::url_hosts(&format!("http://{after}"));
        let dark = found.is_empty();
        Some((found, dark))
    };
    // The value of an option, apart, after `=` or written against it.
    let value = |names: &[&str]| {
        low.iter().enumerate().skip(1).find_map(|(i, w)| {
            names.iter().find_map(|n| {
                if w == n {
                    return low.get(i + 1).cloned();
                }
                let rest = w.strip_prefix(n)?;
                match rest.strip_prefix('=') {
                    Some(v) => Some(v.to_string()),
                    None => (!n.starts_with("--")).then(|| rest.to_string()),
                }
            })
        })
    };
    // Nothing but the program's own words is printed.
    let says = |w: &str| matches!(w, "--version" | "--help") || w == "-V";
    if c[1..].iter().any(|w| says(w)) || matches!(first, "version" | "help" | "completion") {
        return nothing;
    }
    match low[0].as_str() {
        "terraform" | "tofu" if matches!(first, "" | "fmt" | "validate" | "console" | "graph") => {
            nothing
        }
        "helm"
            if matches!(
                first,
                "" | "template" | "lint" | "package" | "create" | "env"
            ) =>
        {
            nothing
        }
        "kubectl" if matches!(first, "" | "config" | "kustomize") => nothing,
        "sqlcmd" => match value(&["-s", "--server"]) {
            Some(v) => place(v.trim_start_matches("tcp:").split(',').next().unwrap_or(&v)),
            None => nothing,
        },
        "clickhouse-client" => match value(&["--host", "-h"]) {
            Some(v) => place(&v),
            None => nothing,
        },
        "openssl" if !has("s_client") => nothing,
        "openssl" => match value(&["-connect", "-host"]) {
            Some(v) => place(&v),
            None => Some((Vec::new(), true)),
        },
        "psql" | "pg_dump" | "pg_restore" | "mysql" | "mysqldump" | "mariadb" | "redis-cli"
        | "mongosh" | "mongo" => {
            let named = value(&["--host", "-h", "-u"]).filter(|v| {
                low.iter()
                    .any(|w| w.starts_with("-h") || w.starts_with("--host") || v.contains("://"))
            });
            let url = plain
                .iter()
                .find(|w| w.contains("://") || w.contains("host="));
            // `psql "$DATABASE_URL"`: the first operand may be a whole address.
            let unknown = plain.first().filter(|w| w.starts_with('$'));
            match (named, url, unknown) {
                (Some(v), ..) => {
                    let host = value(&["--host", "-h"]).unwrap_or(v);
                    place(&host)
                }
                (_, Some(u), _) => match u.split_once("host=") {
                    Some((_, r)) => place(r.split([' ', '&']).next().unwrap_or(r)),
                    None => place(u),
                },
                (_, _, Some(_)) => Some((Vec::new(), true)),
                _ => nothing,
            }
        }
        "docker" | "podman" => {
            if !matches!(first, "push" | "pull" | "login" | "run" | "create") {
                return nothing;
            }
            // `docker run -e A=1 HOST/x`: the first word shaped as an image.
            let runs = matches!(first, "run" | "create");
            let image = match runs {
                true => plain[1..].iter().find(|w| {
                    w.starts_with('$')
                        || w.split('/').next().is_some_and(|h| h.contains('.'))
                            && w.contains('/')
                            && !w.starts_with(['/', '.', '~'])
                            && !w.contains('=')
                }),
                false => plain.get(1),
            };
            if runs && image.is_none() {
                return nothing;
            }
            match image {
                Some(i) if i.starts_with(['$', '`']) => Some((Vec::new(), true)),
                Some(i) => {
                    let head = i.split('/').next().unwrap_or(i);
                    let registry =
                        head.contains(['.', ':']) && (i.contains('/') || first == "login");
                    if registry {
                        place(head)
                    } else {
                        at("docker.io")
                    }
                }
                None => at("docker.io"),
            }
        }
        "aws" if matches!(first, "" | "configure" | "help") => nothing,
        "aws" => match value(&["--endpoint-url"]) {
            Some(v) => place(&v),
            None => at("amazonaws.com"),
        },
        "gcloud" if matches!(first, "" | "config" | "info" | "version") => nothing,
        "gcloud" | "gsutil" => at("googleapis.com"),
        "az" if matches!(first, "" | "config" | "version") => nothing,
        "az" => at("management.azure.com"),
        "gh" if matches!(
            first,
            "" | "config" | "help" | "alias" | "extension" | "completion"
        ) =>
        {
            nothing
        }
        "gh" => at("github.com"),
        "glab" if matches!(first, "" | "config" | "help") => nothing,
        "glab" => at("gitlab.com"),
        "npm" | "pnpm" | "yarn" if has("publish") => at("registry.npmjs.org"),
        "gem" if has("push") => at("rubygems.org"),
        "gem" => nothing,
        "twine" if has("upload") => at("upload.pypi.org"),
        "cargo" if has("publish") => at("crates.io"),
        "npm" | "pnpm" | "yarn" | "twine" | "cargo" => nothing,
        "mail" | "mailx" | "mutt" | "sendmail" | "msmtp" | "swaks" => Some((Vec::new(), true)),
        "rclone" if matches!(first, "" | "config" | "version" | "listremotes") => nothing,
        "rclone" => Some((Vec::new(), true)),
        "git" => {
            let reaches = ["clone", "fetch", "pull", "push", "ls-remote"];
            // `git push "$R"`: the remote is the first word after the verb.
            let verb = plain.iter().position(|w| reaches.contains(w));
            let remote = verb.and_then(|i| plain.get(i + 1));
            let dark = remote.is_some_and(|r| r.starts_with(['$', '`']));
            let urls = plain
                .iter()
                .skip(1)
                .filter(|w| w.contains(':') || w.contains('@'));
            let found =
                urls.flat_map(|w| hosts::host_word(w).into_iter().chain(hosts::url_hosts(w)));
            Some((
                if reaches.iter().any(|r| has(r)) {
                    found.collect()
                } else {
                    Vec::new()
                },
                dark,
            ))
        }
        head => provider(head).and_then(at),
    }
}

/// A program given a server's address in a variable before it
/// (`DATABASE_URL=postgres://host/x node a.js`, `PGHOST=host psql`).
fn in_assignments(cmds: &[shell::Simple]) -> (Vec<String>, bool) {
    let mut out = (Vec::new(), false);
    for c in cmds {
        let n = c.words.len() - shell::program_words(&c.words).len();
        if n == c.words.len() {
            continue;
        }
        for (name, v) in c.words[..n].iter().filter_map(|w| w.split_once('=')) {
            let host = name.ends_with("HOST") || name.ends_with("HOSTADDR");
            if !(host || v.contains("://")) || v.contains("file://") {
                continue;
            }
            let after = v.split_once("://").map_or(v, |(_, r)| r);
            let after = after.split(['/', '?', ',']).next().unwrap_or(after);
            let after = after.rsplit('@').next().unwrap_or(after);
            out.1 |= after.contains(['$', '`']);
            // A socket's folder is on this machine.
            if !after.is_empty() {
                out.0.extend(hosts::url_hosts(&format!("http://{after}")));
            }
        }
    }
    out
}

/// curl's options that take a value, by the letter as written (curl(1),
/// 8.5.0): the ones the folded list ([`net_values`]) cannot tell apart.
const CURL_VALUES: &str = "AbcCdDeEFhHKmoPQrtTuUwxXyYz";

/// The hosts the text's network programs name, and whether one's cannot be
/// read. Read before the fold: curl's `-K` (a file of URLs) and `-k` differ.
fn reached(raw: &str) -> (Vec<String>, bool) {
    let mut found = Vec::new();
    let mut unread = false;
    let read = shell::read(raw);
    // Text derm may split wrongly, with a network program's name in it.
    if !read.sure {
        let low = fold_text(raw);
        const PLAIN: &[&str] = &[
            "curl", "wget", "wget2", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp",
        ];
        unread = low
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .any(|w| PLAIN.contains(&w));
    }
    let (named, dark) = in_assignments(&read.cmds);
    found.extend(named);
    unread |= dark;
    // `npx wrangler deploy`: past what fetches the program.
    for c in &read.cmds {
        let w = shell::program_words(&c.words);
        if matches!(w.first().map(String::as_str), Some("npx" | "bunx" | "pnpx")) {
            let from = w[1..].iter().position(|x| !x.starts_with('-'));
            let run = from.map(|i| w[1 + i..].join(" ")).unwrap_or_default();
            for c in derm_core::command::head_commands(&run, NET) {
                let (hosts, dark) = by_its_own_words(&c).unwrap_or_else(|| of_command(&c));
                found.extend(hosts);
                unread |= dark;
            }
        }
    }
    for text in std::iter::once(raw).chain(read.nested.iter().map(String::as_str)) {
        let mut cmds = derm_core::command::head_commands(text, NET);
        // `pwsh -c "iwr ..."`: the words after `-c` are its text.
        for c in derm_core::command::head_commands(text, &["pwsh", "powershell"]) {
            let from = c.iter().position(|w| {
                let w = w.to_ascii_lowercase();
                w.len() > 1 && "-command".starts_with(w.as_str())
            });
            if let Some(i) = from {
                let inner = c[i + 1..].join(" ");
                cmds.extend(derm_core::command::head_commands(&inner, NET));
            }
        }
        for c in cmds {
            let (hosts, dark) = by_its_own_words(&c).unwrap_or_else(|| of_command(&c));
            found.extend(hosts);
            unread |= dark;
        }
        // bash's own network files (bash(1), REDIRECTION).
        let low = fold_text(text);
        for net in ["/dev/tcp/", "/dev/udp/"] {
            for (i, m) in low.match_indices(net) {
                let host = low[i + m.len()..].split('/').next().unwrap_or("");
                unread |= !local_host(host);
            }
        }
    }
    (found, unread)
}

/// One network command's hosts, and whether it may reach one its words do not
/// show.
fn of_command(c: &[String]) -> (Vec<String>, bool) {
    let head = c[0].as_str();
    let low: Vec<String> = c.iter().map(|w| fold_text(w)).collect();
    let mut operands: Vec<&str> = Vec::new();
    let mut elsewhere = false;
    let mut k = 1;
    while k < c.len() {
        let (w, l) = (c[k].as_str(), low[k].as_str());
        if !w.starts_with('-') || w == "-" {
            operands.push(w);
            k += 1;
            continue;
        }
        let long = l.split('=').next().unwrap_or(l);
        elsewhere |= match head {
            "curl" => {
                long == "--config" || (!w.starts_with("--") && w.contains('K')) || long == "--proto"
            }
            "wget" | "wget2" | "aria2c" => {
                long == "--input-file" || (!w.starts_with("--") && w.contains('i'))
            }
            _ => false,
        };
        // `--url <url>` and `--url=<url>`.
        if long == "--url" {
            match w.split_once('=') {
                Some((_, v)) => operands.push(v),
                None => operands.extend(c.get(k + 1).map(String::as_str)),
            }
            k += 2 - usize::from(w.contains('='));
            continue;
        }
        let valued = if head == "curl" && !w.starts_with("--") {
            // The last letter of a bundle takes the next word.
            w.chars().last().is_some_and(|x| CURL_VALUES.contains(x))
                && !w[1..w.len() - 1].contains(|x| CURL_VALUES.contains(x))
        } else {
            net_values(head).is_some_and(|v| v.contains(&l))
        };
        k += if valued && !w.contains('=') { 2 } else { 1 };
    }
    // rsync and scp between folders of this machine reach nothing.
    let dynamic = |w: &str| w.contains(['$', '`']);
    if matches!(head, "rsync" | "scp") && !operands.iter().any(|w| w.contains(':') || dynamic(w)) {
        return (Vec::new(), elsewhere);
    }
    let mut out = Vec::new();
    let mut any = false;
    let mut dark = elsewhere;
    for w in &operands {
        let after = w.split_once("://").map_or(*w, |(_, r)| r);
        let place = after.split(['/', '?', '#']).next().unwrap_or(after);
        if dynamic(place) {
            dark = true;
            continue;
        }
        let named = hosts::host_word(w).into_iter().chain(hosts::url_hosts(w));
        let mut hs: Vec<String> = named.collect();
        // A name with no dot, as `localhost:8080`: read as a URL's.
        if hs.is_empty() && !w.contains("://") {
            hs = hosts::url_hosts(&format!("http://{w}"))
                .into_iter()
                .filter(|h| local_host(h))
                .collect();
        }
        any |= !hs.is_empty();
        out.extend(hs);
    }
    (out, dark || !any)
}

/// The chat's state for one call, and where what the call adds is kept.
struct Held {
    st: State,
    verdict: Verdict,
    from: From,
    named: Vec<String>,
    store: Store,
    /// The light tier's file held nothing yet: this is the first call, or
    /// what it held is lost, and it is written now.
    write: bool,
}

/// Where the chat's state is, or `None` when the chat keeps none.
enum Place {
    Daemon,
    /// A `derm run` chat whose daemon cannot be asked, and why.
    Lost(String),
    File(PathBuf),
}

fn place(env: &Env, chat: &str, cwd: &Path) -> Option<Place> {
    if daemon::chat_token(env, cwd).is_some() {
        return DAEMON_TIER.then_some(Place::Daemon);
    }
    if env.get(crate::hook::RUN_CHAT).is_some() || daemon::token_named(env) {
        return Some(Place::Lost(
            "the hook has no chat token it can read".to_string(),
        ));
    }
    state::home(env).map(|h| Place::File(state::file_path(&h, chat)))
}

fn hold(place: Place, env: &Env, chat: &str, cwd: &Path, asked: &[String]) -> Held {
    let lost = |why: String| Held {
        st: State::unreadable(),
        verdict: Verdict::Deny,
        from: From::Default,
        named: Vec::new(),
        store: Store::None(why),
        write: false,
    };
    match place {
        Place::Lost(why) => lost(why),
        Place::Daemon => match state::daemon_ask(env, cwd, chat, asked) {
            Ok(d) => Held {
                st: d.state,
                verdict: d.verdict,
                from: d.from,
                named: d.named,
                store: Store::Daemon,
                write: false,
            },
            Err(why) => lost(format!("the daemon gave no answer ({why})")),
        },
        Place::File(path) => {
            let (verdict, from) = light_verdict(state::home(env).as_deref());
            let empty = is_empty(&path);
            let gone = empty && has_begun(env, chat);
            let (st, store) = match state::load(&path) {
                Ok(_) if gone => (State::unreadable(), Store::File(path)),
                // Not a state this derm writes.
                Ok(s) if s.v != 1 => (State::unreadable(), Store::File(path)),
                Ok(s) => (s, Store::File(path)),
                Err(why) => (State::unreadable(), Store::None(why)),
            };
            Held {
                st,
                verdict,
                from,
                named: Vec::new(),
                store,
                write: empty,
            }
        }
    }
}

/// No state file, or one that holds nothing.
fn is_empty(path: &Path) -> bool {
    std::fs::symlink_metadata(path).map_or(true, |m| m.is_file() && m.len() == 0)
}

/// Whether the light tier's log holds an earlier call of this chat.
fn has_begun(env: &Env, chat: &str) -> bool {
    state::home(env).is_some_and(|h| {
        std::fs::symlink_metadata(super::super::locallog::log_path(&h, chat)).is_ok()
    })
}

fn here() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
}

/// Row 2 for the answer so far; what it only records goes to `recorded`.
/// `in_time`: whether the answer is still waited for; asked once, before
/// anything is kept.
pub fn adjust(
    mut answer: GateAnswer,
    call: &GateCall,
    env: &Env,
    recorded: &Recorded,
    in_time: &dyn Fn() -> bool,
) -> GateAnswer {
    let cwd = here();
    let reach = Reach::of(call, &answer.normalized_tool, env, &cwd);
    if derm_core::bound::is_hit() && answer.action == Action::Allow {
        answer.action = Action::Ask;
        answer.name_reason(
            permission_of(Step::SecretPath),
            derm_core::open::PAST.into(),
        );
    }
    if !in_time() {
        return answer;
    }
    let Some(chat) = call.chat.as_deref().filter(|c| !c.is_empty()) else {
        return answer;
    };
    let Some(place) = place(env, chat, &cwd) else {
        return answer;
    };
    if reach.is_empty() {
        // Only the chat's first call leaves something: its state file.
        if let Place::File(path) = &place {
            if is_empty(path) && !has_begun(env, chat) {
                let _ = state::save(path, &State::default());
            }
        }
        return answer;
    }
    let held = hold(place, env, chat, &cwd, &reach.today.hosts);
    let st = &held.st;

    let after_secret = st.unreadable || st.marks.iter().any(|m| m.reason == "secret-read");
    let new: Vec<String> = reach
        .hosts
        .iter()
        .filter(|h| st.hosts_full || !st.hosts.contains(&fingerprint(h)))
        .cloned()
        .collect();
    let since = if st.unreadable {
        "with a taint state that could not be read"
    } else {
        "after a secret read"
    };
    let mut hits: Vec<Hit> = Vec::new();
    if after_secret && !new.is_empty() {
        hits.push(Hit {
            rule: "new-host",
            why: format!("reaches {} for the first time {since}", shown(&new)),
            paths: Vec::new(),
        });
    } else if after_secret && reach.unread {
        hits.push(Hit {
            rule: "new-host",
            why: format!("reaches a host derm cannot read {since}"),
            paths: Vec::new(),
        });
    }
    // A deny the person set (`derm run --taint`, the setting) holds for every
    // rule, as it does beside the other presets.
    let theirs = held.verdict == Verdict::Deny && !matches!(held.from, From::Default);
    for h in rules(&reach.today, st, &held.named) {
        if theirs {
            hits.push(h);
        } else if !hits.iter().any(|k| k.rule == h.rule) {
            recorded.add(&format!("taint: {}", h.why));
        }
    }

    if answer.action == Action::Allow {
        if let Some(file) = runs_what_names_derm(&reach.today, st, call, env) {
            answer.action = Action::Ask;
            answer.name_reason(
                permission_of(Step::ControlPath(".derm/")),
                format!("runs a file this chat wrote that names a control file (.derm/): {file}"),
            );
        }
    }

    let mut out = answer.clone();
    let mut review = None;
    if !hits.is_empty() {
        let raised = match held.verdict {
            Verdict::Deny if answer.action != Action::Deny => Some(Action::Deny),
            Verdict::Ask if answer.action == Action::Allow => Some(Action::Ask),
            _ => None,
        };
        let why = hits
            .iter()
            .map(|h| h.why.clone())
            .collect::<Vec<_>>()
            .join("; ");
        match raised {
            Some(a) => {
                out.action = a;
                if out.permission.is_none() {
                    out.permission = hits.iter().find_map(|h| permission_of(Step::Taint(h.rule)));
                }
                out.reason = format!(
                    "taint: {why} (the chat's verdict is {}, {}); {}",
                    held.verdict.as_str(),
                    held.from.as_str(),
                    answer.reason
                );
                out.updated_input = None;
            }
            None => recorded.add(&format!("taint: {why}")),
        }
        if raised.is_some() || (held.verdict == Verdict::Record && answer.action == Action::Allow) {
            review = Some(Review {
                hits: &hits,
                verdict: held.verdict,
                from: held.from,
                gave: out.action,
                marks: st.marks.iter().map(|m| m.id.clone()).collect(),
            });
        }
    }

    let runs = match out.action {
        Action::Allow => true,
        // Marked now, where the person's answer is not seen.
        Action::Ask => !tells_the_answer(&call.harness),
        Action::Deny => false,
    };
    let mut add = State {
        v: 1,
        ..State::default()
    };
    if runs {
        add.marks = marks(&reach, call, &out.normalized_tool, st);
        add.written = reach.today.writes.clone();
    }
    if out.action == Action::Allow {
        add.hosts = reach.known.iter().map(|h| fingerprint(h)).collect();
    }
    if matches!(held.store, Store::File(_)) {
        // A lost state stays lost.
        add.unreadable |= st.unreadable;
    }
    let secret = add.marks.iter().any(|m| m.reason == "secret-read");
    if held.write || !add.is_empty() {
        if let Err(why) = keep(&held.store, env, &cwd, chat, &add) {
            // A secret read whose mark cannot be kept is not run: a later
            // call would not know. Nothing else the state holds asks here.
            if secret && out.action != Action::Deny {
                out.action = Action::Deny;
                out.reason = format!(
                    "derm's taint state: {why}; a call that reads a secret is not run with its mark unkept (derm fails closed)"
                );
                out.updated_input = None;
            }
        }
    }
    for m in &add.marks {
        let _ = daemon::post_event_kept(&mark_event(m, chat, &call.harness), env, &cwd);
    }
    if let Some(mut r) = review {
        r.gave = out.action;
        let _ = daemon::post_event_kept(&review_event(&r, call, chat), env, &cwd);
    }
    out
}

/// A file the call runs, by its key, that this chat wrote and that names
/// derm's own folder: text that only mentions it runs, what acts on it does
/// not.
fn runs_what_names_derm(facts: &Facts, st: &State, call: &GateCall, env: &Env) -> Option<String> {
    use std::io::Read;
    /// Bytes of one file read, and files, at most.
    const MAX: u64 = 1 << 20;
    const MAX_FILES: usize = 64;
    let any = st.unreadable || st.written_full;
    let own = |raw: &str, key: &str| {
        let mut written = st.written.iter();
        any || written.any(|w| paths::same_file(raw, key, w))
    };
    let all = facts.runs.iter().filter(|(r, k)| own(r, k));
    let mut runs: HashMap<&str, &String> = all.map(|(r, k)| (r.as_str(), k)).collect();
    if runs.is_empty() {
        return None;
    }
    if runs.len() > MAX_FILES {
        return Some(format!("one of {} files", runs.len()));
    }
    let names = |p: &PathBuf| {
        let Some(m) = std::fs::metadata(p).ok().filter(|m| m.is_file()) else {
            return false;
        };
        let mut text = Vec::new();
        let read = std::fs::File::open(p).and_then(|f| f.take(MAX).read_to_end(&mut text));
        let text = fold_text(&String::from_utf8_lossy(&text));
        let texts = derm_core::open::readings(&text);
        read.is_err() || m.len() > MAX || texts.iter().any(|t| names_control_path(t, ".derm/"))
    };
    // The run's name as written, which the facts have folded, from every
    // folder the line may be in.
    let line = super::super::open::line_of(&call.tool_input)?;
    let mut base: Vec<PathBuf> = super::super::open::folder(call).into_iter().collect();
    let homes = env.homes();
    for c in shell::read(&line).cmds {
        for w in &c.words {
            // Each file once.
            let Some(key) = runs.remove(fold_text(w).as_str()) else {
                continue;
            };
            let places = super::super::open::places_of(w, &base, &homes);
            if places.iter().any(names) {
                return Some(key.clone());
            }
        }
        if let ["cd" | "pushd", to] = c.words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            base.extend(super::super::open::places_of(to, &base, &homes));
            base.truncate(MAX_FILES);
        }
    }
    None
}

/// The marks the call makes: its secret read, and, for the record, the
/// untrusted content it brings in.
fn marks(reach: &Reach, call: &GateCall, tool: &str, st: &State) -> Vec<Mark> {
    let id = mark_id(&call.harness, call.tool_use_id.as_deref());
    let mark = |id: String, reason: &str, kind: &str| Mark {
        id,
        reason: reason.into(),
        kind: kind.into(),
        tool: tool.to_string(),
        tool_use_id: call.tool_use_id.clone(),
    };
    let mut out = Vec::new();
    if reach.secret {
        out.push(mark(format!("{id}-secret"), "secret-read", "secret"));
    }
    if let Some(s) = reach.today.source.filter(|s| s.reason != "secret-read") {
        out.push(mark(id, s.reason, s.kind));
    }
    out.retain(|m| !st.marks.iter().any(|x| x.id == m.id));
    // Past the bound a mark is dropped; a secret read already held is enough.
    out
}

fn keep(store: &Store, env: &Env, cwd: &Path, chat: &str, add: &State) -> Result<(), String> {
    match store {
        Store::Daemon => state::daemon_add(env, cwd, chat, add),
        Store::File(p) => state::save(p, add),
        Store::None(why) => Err(format!("no taint state could be read ({why})")),
    }
}

/// The person said yes to an ask, or may have: the call runs, so a secret it
/// reads marks the chat and the hosts it reaches are not new again. Nothing
/// when the open mode is off.
pub fn answered(call: &GateCall, env: &Env) {
    let cwd = here();
    let Some(chat) = call.chat.as_deref().filter(|c| !c.is_empty()) else {
        return;
    };
    let (policy, _) = super::super::policy::load_for_hook(env, &cwd);
    if !policy.open {
        return;
    }
    let normalized =
        derm_core::policy::normalize_tool_name_for(&call.tool, &policy.servers, &call.harness);
    let loaded = super::super::core::LoadedPolicy {
        policy,
        problem: None,
    };
    let (bare, _, past) = super::super::open::unwrapped(&loaded, call);
    let call = &bare;
    // Its limits are met again, for the mark.
    if past || super::super::open::past_a_limit(&loaded, call, env) {
        derm_core::bound::hit();
    }
    let reach = Reach::of(call, &normalized, env, &cwd);
    let Some(place) = place(env, chat, &cwd) else {
        return;
    };
    let held = hold(place, env, chat, &cwd, &[]);
    let add = State {
        v: 1,
        marks: marks(&reach, call, &normalized, &held.st),
        written: reach.today.writes.clone(),
        hosts: reach.known.iter().map(|h| fingerprint(h)).collect(),
        unreadable: held.write && held.st.unreadable,
        ..State::default()
    };
    if add.is_empty() {
        return;
    }
    // Lost here, the state is unreadable to the next call too, which then
    // counts as after a secret read; a daemon's is asked again.
    let _ = keep(&held.store, env, &cwd, chat, &add);
    for m in &add.marks {
        let _ = daemon::post_event_kept(&mark_event(m, chat, &call.harness), env, &cwd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_programs_host_is_read_or_said_to_be_unread() {
        for (text, host) in [
            ("curl https://a.test/x", "a.test"),
            ("curl -H \"X: $T\" a.test", "a.test"),
            ("echo \"$(curl a.test/$X)\"", "a.test"),
            ("scp x u@a.test:/y", "a.test"),
            ("nc a.test 80 < f", "a.test"),
            ("curl -k https://a.test", "a.test"),
        ] {
            let (hosts, dark) = reached(text);
            assert!(!dark && !hosts.is_empty(), "{text}: {hosts:?}");
            assert!(hosts.iter().all(|h| h == host), "{text}: {hosts:?}");
        }
        for text in [
            "curl \"$U\"",
            "curl https://$H/x",
            "curl -K cfg",
            "curl -sK cfg https://a.test",
            "curl --config cfg",
            "wget -i list",
            "cat f > /dev/tcp/a.test/80",
            "echo \"$(curl $U)\"",
            "ssh \"$H\"",
            "curl intranet/x",
            "rsync -a src/ \"$D\"",
        ] {
            assert!(reached(text).1, "{text}");
        }
        for text in [
            "curl http://localhost:8080/x",
            "curl localhost:3000",
            "curl http://[::1]:9/",
            "curl -o out http://127.0.0.1/",
            "rsync -a src/ dist/",
            "echo x > /dev/tcp/127.0.0.1/80",
            "ls",
        ] {
            let (hosts, dark) = reached(text);
            assert!(!dark && hosts.iter().all(|h| local_host(h)), "{text}");
        }
    }
}
