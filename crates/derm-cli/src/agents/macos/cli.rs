//! `derm agents add|list|login|status|logout` on macOS (lane B3, part 2;
//! contracts C3, C5, C10; `plans/parallel/acctB_B3.md`, "Part 2").
//!
//! Everything that touches the system goes through a [`Host`], which
//! integration wires (request R-4: `agents/mod.rs`'s `run` sends macOS here
//! instead of "Linux only for now"; the registry read on macOS,
//! `accounts.rs` being `cfg(linux)`; lane B1's `--plan` file; lane B2's
//! installer). The cloud tests drive it with a hand-written stand-in that
//! records every line (rules 9.12: no real tool's output is copied; each
//! such test says `handwritten` in its name).
//!
//! - `add` prints lane B2's installer line and its undo, and runs it on a
//!   yes through [`Host::install`].
//! - `list` names each account, its uid, label and home, and says when a
//!   home is not C3's.
//! - `login` runs the harness's own sign-in as the account through C5's
//!   root step ([`super::signin::login_argv`]): the helper makes the
//!   session, proves the locked keychain (B1's `keychain_verdict`), drops to
//!   the account and execs the harness, which prints its URL and takes the
//!   pasted code on this terminal (B0 R5); the sign-in reaches only its
//!   vendor's hosts, through derm's tunnel (`agents/tunnel.rs`), and lands
//!   in `<home>/signin/<harness>/` (C10). derm reads, copies and stores
//!   nothing it writes.
//! - `status` asks, as the account through the helper, whether each store's
//!   file is there (stat(2), never an open).
//! - `logout` runs the harness's own logout the same way as `login`, then
//!   keeps the record and says the line on the revoke that Linux's does
//!   ([`crate::agents::Logout`]; contracts/events.md 7.7).

use std::io::Write;

use super::signin::{self, LoginEnvSpec, LoginSpec};
use crate::agents::harness::{self, SignIn};
use crate::agents::registry::{self, Account};
use crate::agents::{tunnel, Logout, Presence, Record};
use crate::connect::write::Confirm;

pub(crate) const USAGE: &str = "usage: derm agents <add|list|login|status|logout> ... (macOS)
  derm agents add <slug> --subscription <label> [--print]
  derm agents list
  derm agents login <claude-code|codex> [--account <slug>]
  derm agents status [--account <slug>]
  derm agents logout <claude-code|codex> [--account <slug>]";

/// What the commands need from the system. Integration's real host reads
/// C1 at `agents_path(Os::MacOs)`, writes B1's plan file, runs lines with
/// the terminal's stdio and runs B2's installer.
pub(crate) trait Host {
    /// The registry's accounts (contract C1), or why not.
    fn accounts(&mut self) -> Result<Vec<Account>, String>;
    /// `agents.default` from the person's settings, if any.
    fn default_slug(&mut self) -> Option<String>;
    /// A harness program by its root-owned path under `/usr/local/lib/derm/`
    /// (contract C6), or the install line.
    fn harness_path(&self, program: &str) -> Result<String, String>;
    /// Writes the sign-in's environment to a new 0600 file of the person's
    /// (lane B1's `--plan`; `run/user/macos/launch.rs` `encode_plan` on
    /// `lane/acct-B1`) and gives its path.
    fn write_plan(&mut self, env: &[(String, String)]) -> Result<String, String>;
    /// Removes a plan file [`Host::write_plan`] wrote.
    fn remove_plan(&mut self, path: &str);
    /// Runs `argv` (the root step's line) with the terminal's stdio when
    /// `interactive`, else none; its exit code (`None`: killed).
    fn run(&mut self, argv: &[String], interactive: bool) -> Result<Option<i32>, String>;
    /// Before the person's yes: reads this derm's program and runs every
    /// check root's run needs; what to show the person, or why not.
    fn prepare_install(&mut self) -> Result<Option<String>, String>;
    /// Runs lane B2's installer as root for `slug` (on the person's yes);
    /// its exit code, or why it did not run.
    fn install(&mut self, slug: &str, label: &str) -> Result<i32, String>;
}

/// The command's context, besides its [`Host`].
pub(crate) struct Ctx<'a> {
    pub terminal: bool,
    /// Why this runs inside a chat (`agents::inside_a_chat`), if it does.
    pub in_chat: Option<String>,
    pub confirm: &'a mut dyn Confirm,
    /// The person's environment, for `TERM`, `LANG` and their proxy
    /// (`tunnel::upstream_from`).
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// Posts one record to the person's daemon, or says why it could not
    /// (`agents::Ctx::record`, the same one).
    pub record: Record,
    pub host: &'a mut dyn Host,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

pub(crate) fn run(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("add") => add(ctx, rest),
        Some("list") => list(ctx, rest),
        Some("login") => sign(ctx, rest, Sign::In),
        Some("logout") => sign(ctx, rest, Sign::Out),
        Some("status") => status(ctx, rest),
        _ => {
            let _ = writeln!(ctx.err, "{USAGE}");
            2
        }
    }
}

fn fail(ctx: &mut Ctx<'_>, code: u8, why: &str) -> u8 {
    let _ = writeln!(ctx.err, "derm agents: {why}");
    code
}

fn usage(ctx: &mut Ctx<'_>) -> u8 {
    let _ = writeln!(ctx.err, "{USAGE}");
    2
}

/// The value after `flag`, once; the other words.
fn take(args: &[String], flag: &str) -> Result<(Option<String>, Vec<String>), String> {
    let mut v = None;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let x = args.get(i + 1).ok_or(format!("{flag} needs a value"))?;
            if v.replace(x.clone()).is_some() {
                return Err(format!("{flag} given twice"));
            }
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    Ok((v, rest))
}

/// The accounts, or none with the reason said once.
fn accounts(ctx: &mut Ctx<'_>) -> Vec<Account> {
    match ctx.host.accounts() {
        Ok(a) => a,
        Err(why) => {
            let _ = writeln!(
                ctx.err,
                "derm agents: {why}; acting as if there are no accounts"
            );
            vec![]
        }
    }
}

/// One word quoted for a POSIX shell, so a printed line pastes as given.
fn quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@".contains(&b))
    {
        return s.into();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn add(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let (label, rest) = match take(args, "--subscription") {
        Ok(x) => x,
        Err(e) => return fail(ctx, 2, &e),
    };
    let print_only = rest.iter().any(|a| a == "--print");
    let words: Vec<&String> = rest.iter().filter(|a| *a != "--print").collect();
    let (Some(&slug), true, Some(label)) = (words.first(), words.len() == 1, label) else {
        return usage(ctx);
    };
    if !registry::slug_ok(slug) {
        return fail(
            ctx,
            2,
            &format!(
                "a slug is 1 to {} of a-z, 0-9 and -; agent, agents and agent-* are reserved",
                registry::SLUG_MAX
            ),
        );
    }
    if !registry::label_ok(&label) {
        return fail(
            ctx,
            2,
            &format!(
                "a subscription label is 1 to {} characters with no control or format characters and no space at either end",
                registry::LABEL_MAX
            ),
        );
    }
    if let Some(why) = ctx.in_chat.clone() {
        return fail(
            ctx,
            1,
            &format!("refused inside a chat ({why}); run it in your own terminal"),
        );
    }
    if accounts(ctx).iter().any(|a| &a.slug == slug) {
        return fail(
            ctx,
            1,
            &format!("derm-{slug} is set up already (`derm agents list`)"),
        );
    }
    let home =
        crate::agents::macos::install::agent_home(crate::agents::macos::install::Os::MacOs, slug);
    let _ = writeln!(
        ctx.out,
        "derm-{slug} for the subscription \"{}\": the installer, as root, makes the account in group {} (disabled, shell /usr/bin/false), its home {home} (0700) with signin/<harness>/ (0700), a locked keychain whose password nobody keeps, its cron and at deny lines, the pf anchor that keeps it to loopback, and your sudoers rule for derm's root helper {}",
        registry::shown(&label),
        registry::GROUP,
        signin::HELPER
    );
    let _ = writeln!(
        ctx.out,
        "  {}",
        crate::agents::macos::install::installer_line(
            &format!("--account {} --subscription {}", quote(slug), quote(&label)),
            false
        )
    );
    let _ = writeln!(
        ctx.out,
        "  undo: sudo /usr/local/lib/derm/agent-user/uninstall.sh --account {}",
        quote(slug)
    );
    if print_only {
        return 0;
    }
    if !ctx.terminal {
        let _ = writeln!(ctx.out, "no terminal: not run; run the line above yourself");
        return 0;
    }
    // Review 1 P4C-4: this derm read and every check run before the yes.
    match ctx.host.prepare_install() {
        Ok(Some(shown)) => {
            let _ = writeln!(ctx.out, "  {shown}");
        }
        Ok(None) => {}
        Err(e) => return fail(ctx, 1, &format!("{e}; not run")),
    }
    // P3A-R2: how the yes runs it (`agents::mac_host::ROOT_STEP`).
    let _ = writeln!(
        ctx.out,
        "  derm runs it as root from a root-owned copy of the installer and of this derm, each file checked by its sha256 there first; the installer asks once more before it changes anything"
    );
    match ctx.confirm.confirm("Run it now with sudo?") {
        Ok(true) => {}
        Ok(false) => {
            let _ = writeln!(ctx.out, "not run");
            return 1;
        }
        Err(e) => return fail(ctx, 1, &format!("{e}; not run")),
    }
    match ctx.host.install(slug, &label) {
        Ok(0) => {}
        Ok(n) => return fail(ctx, 1, &format!("the installer stopped (exit {n})")),
        Err(e) => return fail(ctx, 1, &format!("{e}; not run")),
    }
    if accounts(ctx).iter().any(|a| &a.slug == slug) {
        let _ = writeln!(
            ctx.out,
            "derm-{slug} is set up; sign a harness in with `derm agents login <harness> --account {slug}`"
        );
        0
    } else {
        fail(
            ctx,
            1,
            &format!("the installer finished but the registry does not hold derm-{slug}"),
        )
    }
}

fn list(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    if !args.is_empty() {
        return usage(ctx);
    }
    let all = accounts(ctx);
    let def = ctx.host.default_slug();
    if all.is_empty() {
        let _ = writeln!(
            ctx.out,
            "no agent accounts; `derm agents add <slug> --subscription <label>` makes one"
        );
        return 0;
    }
    for a in &all {
        let _ = writeln!(
            ctx.out,
            "{}{}  uid {}  subscription \"{}\"  home {}",
            a.name,
            if def.as_deref() == Some(a.slug.as_str()) {
                " (default)"
            } else {
                ""
            },
            a.uid,
            registry::shown(&a.subscription),
            registry::shown(&a.home)
        );
        if let Err(why) = signin::account_home(a) {
            let _ = writeln!(ctx.out, "  not usable: {why}");
        }
    }
    if let Some(d) = def.filter(|d| !all.iter().any(|a| &a.slug == d)) {
        let _ = writeln!(
            ctx.err,
            "derm agents: agents.default names {}, which is not set up",
            registry::shown(&d)
        );
    }
    0
}

fn pick_one(ctx: &mut Ctx<'_>, flag: Option<&str>) -> Result<Account, u8> {
    let all = accounts(ctx);
    let def = ctx.host.default_slug();
    match registry::pick(&all, flag, def.as_deref()) {
        Ok(a) => Ok(a.clone()),
        Err(why) => Err(fail(ctx, 1, &why)),
    }
}

/// Whether a store file is there, asked as the account through the helper.
fn present(ctx: &mut Ctx<'_>, a: &Account, rel: &str) -> Presence {
    let Ok(argv) = signin::present_argv(a, rel) else {
        return Presence::Unknown;
    };
    match ctx.host.run(&argv, false) {
        Ok(Some(0)) => Presence::Yes,
        Ok(Some(3)) => Presence::No,
        _ => Presence::Unknown,
    }
}

fn status(ctx: &mut Ctx<'_>, args: &[String]) -> u8 {
    let (flag, rest) = match take(args, "--account") {
        Ok(x) => x,
        Err(e) => return fail(ctx, 2, &e),
    };
    if !rest.is_empty() {
        return usage(ctx);
    }
    let all = match flag {
        Some(f) => match registry::pick(&accounts(ctx), Some(&f), None) {
            Ok(a) => vec![a.clone()],
            Err(why) => return fail(ctx, 1, &why),
        },
        None => accounts(ctx),
    };
    if all.is_empty() {
        let _ = writeln!(
            ctx.out,
            "no agent accounts; `derm agents add <slug> --subscription <label>` makes one"
        );
        return 0;
    }
    let mut unknown = false;
    let mut claude = false;
    for a in &all {
        if let Err(why) = signin::account_home(a) {
            unknown = true;
            let _ = writeln!(ctx.out, "{}: not usable: {why}", a.name);
            continue;
        }
        let mut parts = Vec::new();
        for h in derm_core::project::layout::SIGNIN_HARNESSES {
            let Some(rel) = signin::store_file(h) else {
                continue;
            };
            let p = present(ctx, a, &rel);
            claude |= *h == "claude-code" && p == Presence::Yes;
            unknown |= p == Presence::Unknown;
            parts.push(format!(
                "{h} {}",
                match p {
                    Presence::Yes => "sign-in file there",
                    Presence::No => "no sign-in file",
                    Presence::Unknown => "unknown",
                }
            ));
        }
        let _ = writeln!(
            ctx.out,
            "{} (\"{}\"): {}",
            a.name,
            registry::shown(&a.subscription),
            parts.join(", ")
        );
    }
    let _ = writeln!(
        ctx.out,
        "read by whether each store's file exists (~/signin/<harness>/...), as the account through derm's root helper; derm opened none of them, so a file there can hold a sign-in the harness cleared or the vendor ended"
    );
    if unknown {
        let _ = writeln!(
            ctx.out,
            "unknown: derm's root helper {} could not answer (not installed, no sudoers rule, or not built yet)",
            signin::HELPER
        );
    }
    if claude {
        let _ = writeln!(ctx.out, "note: {}", harness::INDIVIDUAL_USE);
    }
    0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sign {
    In,
    Out,
}

/// `login` and `logout`: the harness's own command as the account through
/// C5's root step and derm's tunnel to the vendor's sign-in hosts.
fn sign(ctx: &mut Ctx<'_>, args: &[String], which: Sign) -> u8 {
    let (flag, rest) = match take(args, "--account") {
        Ok(x) => x,
        Err(e) => return fail(ctx, 2, &e),
    };
    let (Some(id), 1) = (rest.first(), rest.len()) else {
        return usage(ctx);
    };
    let Some(h) = harness::find(id) else {
        return fail(
            ctx,
            2,
            &format!(
                "no sign-in known for {}; known: {}",
                registry::shown(id),
                harness::ALL
                    .iter()
                    .map(|h| h.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    };
    if let Some(why) = ctx.in_chat.clone() {
        return fail(
            ctx,
            1,
            &format!("refused inside a chat ({why}); run it in your own terminal"),
        );
    }
    if which == Sign::In && !ctx.terminal {
        return fail(ctx, 1, "a sign-in needs you at a terminal; not run");
    }
    let a = match pick_one(ctx, flag.as_deref()) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let home = match signin::account_home(&a) {
        Ok(h) => h,
        Err(why) => return fail(ctx, 1, &why),
    };
    let store = match signin::store_dir(&home, h.id) {
        Ok(s) => s,
        Err(why) => return fail(ctx, 1, &why),
    };
    let program = match h.argv.first().map(|p| ctx.host.harness_path(p)) {
        Some(Ok(p)) => p,
        Some(Err(why)) => return fail(ctx, 1, &why),
        None => return fail(ctx, 1, "no sign-in program"),
    };
    let upstream = match tunnel::upstream_from(ctx.env) {
        Ok(u) => u,
        Err(why) => {
            let _ = writeln!(ctx.err, "derm agents: {why}");
            None
        }
    };
    let t = match tunnel::Tunnel::start(h.hosts, upstream) {
        Ok(t) => t,
        Err(e) => return fail(ctx, 1, &format!("the sign-in's tunnel did not open: {e}")),
    };
    let words: Vec<&str> = match which {
        Sign::In => h.argv.iter().skip(1).copied().collect(),
        Sign::Out => h.logout.to_vec(),
    };
    let _ = writeln!(
        ctx.out,
        "{} {} as {} through {}'s own flow: `{} {}`, started by derm's root helper in a new security session with the account's locked keychain (contract C10); derm reads, copies and stores nothing it writes, and lets it reach only {} on 443, unread, through {}",
        match which {
            Sign::In => "signing",
            Sign::Out => "signing out",
        },
        h.id,
        a.name,
        h.vendor,
        h.argv.first().copied().unwrap_or(""),
        words.join(" "),
        h.hosts.join(", "),
        t.shown_url()
    );
    if which == Sign::In {
        let _ = writeln!(
            ctx.out,
            "it prints a URL: open it in your browser and paste the code it gives back here; the sign-in goes into {}'s store {store}, which every project's chats on {} share",
            a.name, a.name
        );
    }
    let url = t.url();
    let term = (ctx.env)("TERM");
    let lang = (ctx.env)("LANG");
    let env = match signin::login_env(&LoginEnvSpec {
        account: &a,
        harness: h.id,
        store: &store,
        proxy: Some(&url),
        term: term.as_deref(),
        lang: lang.as_deref(),
    }) {
        Ok(e) => e,
        Err(why) => return fail(ctx, 1, &why),
    };
    let file = signin::store_file(h.id);
    // The logout's record says whether the file was there before it.
    let had_file = match &file {
        Some(rel) if which == Sign::Out => present(ctx, &a, rel) == Presence::Yes,
        _ => false,
    };
    let plan = match ctx.host.write_plan(&env) {
        Ok(p) => p,
        Err(why) => return fail(ctx, 1, &format!("{why}; not run")),
    };
    let ran = run_signed(ctx, &a, h, &program, &words, &plan, which);
    let (Ok(code) | Err(code)) = ran;
    ctx.host.remove_plan(&plan);
    let failed = t.failed();
    report_tunnel(ctx, &t, &failed);
    let mut after = Presence::Unknown;
    if let Some(rel) = file {
        after = present(ctx, &a, &rel);
        let _ = match after {
            Presence::Yes => writeln!(ctx.out, "{} has {}'s sign-in file (~/{rel})", a.name, h.id),
            Presence::No => writeln!(ctx.out, "{} has no {} sign-in file (~/{rel})", a.name, h.id),
            Presence::Unknown => writeln!(
                ctx.out,
                "could not check {}'s sign-in file as {}",
                h.id, a.name
            ),
        };
    }
    if which == Sign::Out {
        let done = Logout {
            account: &a,
            harness: h,
            code,
            had_file,
            after,
            admitted: t.admitted(),
            failed,
        };
        if ran.is_ok() {
            done.record(&ctx.record, ctx.out);
        }
        let _ = writeln!(ctx.out, "{}", done.line());
    } else if h.id == "claude-code" {
        let _ = writeln!(ctx.out, "note: {}", harness::INDIVIDUAL_USE);
    }
    code
}

/// Runs the root step's line; derm's exit code, in `Err` where it did not
/// start (Linux's logout keeps no record of that either).
fn run_signed(
    ctx: &mut Ctx<'_>,
    a: &Account,
    h: &SignIn,
    program: &str,
    words: &[&str],
    plan: &str,
    which: Sign,
) -> Result<u8, u8> {
    let argv = match signin::login_argv(&LoginSpec {
        account: a,
        harness: h,
        program,
        words,
        plan,
    }) {
        Ok(v) => v,
        Err(why) => return Err(fail(ctx, 1, &why)),
    };
    match ctx.host.run(&argv, true) {
        Ok(Some(0)) => Ok(0),
        Ok(Some(n)) => Ok(fail(
            ctx,
            1,
            &format!(
                "the {} ended (exit {n})",
                if which == Sign::In {
                    "sign-in"
                } else {
                    "sign-out"
                }
            ),
        )),
        Ok(None) => Ok(fail(ctx, 1, "the harness was killed")),
        Err(why) => Err(fail(ctx, 1, &why)),
    }
}

fn report_tunnel(ctx: &mut Ctx<'_>, t: &tunnel::Tunnel, failed: &[String]) {
    let refused = t.refused();
    if !refused.is_empty() {
        let _ = writeln!(ctx.out, "the tunnel refused: {}", refused.join(", "));
    }
    for why in failed {
        let _ = writeln!(ctx.out, "the tunnel could not reach {why}");
    }
    if t.over_cap() > 0 {
        let _ = writeln!(
            ctx.out,
            "the tunnel turned away {} connection(s) over its cap of {}",
            t.over_cap(),
            tunnel::MAX_CONNECTIONS
        );
    }
}
