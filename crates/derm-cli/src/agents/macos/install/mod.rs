//! The macOS installer's parts that derm renders and checks (lane B2;
//! contracts C1, C2, C3, C4 and C10, and the uninstaller). Declared by the
//! B base. Compiled on every system, so the text is tested on Linux too.

/// The system a path or rule answers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Os {
    Linux,
    MacOs,
}

/// Where root keeps the agent accounts on `os` (contract C1). On macOS
/// `/etc` is a link into `/private` (rules case 111), and the reader refuses
/// a link anywhere from `/` (`run/user/anchor.rs:169-182`), so the macOS
/// path is the real one.
pub(crate) fn agents_path(os: Os) -> &'static str {
    match os {
        Os::Linux => crate::run::user::slug::AGENTS,
        Os::MacOs => "/private/etc/derm/agents.json",
    }
}

/// An agent account's home on `os` (contract C3; Tony's call C-2 (b),
/// `plans/parallel_build_accounts.md` 8.11): the Linux shape, by its real
/// path on macOS (`/var` is a link into `/private`, rules case 111). The
/// slug is checked by the caller (`run/user/slug.rs`, `plain_slug`).
pub(crate) fn agent_home(os: Os, slug: &str) -> String {
    match os {
        Os::Linux => format!("/var/lib/derm/agents/{slug}"),
        Os::MacOs => format!("/private/var/lib/derm/agents/{slug}"),
    }
}

/// The pf anchor derm loads its rules into (contract C4). The main ruleset
/// evaluates `anchor "com.apple/*"` (V by run, `acctB0_runs2.md` step 13).
pub(crate) const PF_ANCHOR: &str = "com.apple/derm-agents";
/// The anchor's file (contract C4): root's, 0644.
pub(crate) const PF_ANCHOR_FILE: &str = "/private/etc/derm/pf.anchor";
/// The LaunchDaemon that loads the anchor at boot (contract C4).
pub(crate) const PF_DAEMON_LABEL: &str = "io.github.aetiusgular.derm.agents-pf";
/// Its plist (launchd reads system daemons from `/Library/LaunchDaemons`).
pub(crate) const PF_DAEMON_PLIST: &str =
    "/Library/LaunchDaemons/io.github.aetiusgular.derm.agents-pf.plist";
/// Where the LaunchDaemon keeps what `pfctl -E` printed, the `-E` token among
/// it (contract C4): root's, 0600.
pub(crate) const PF_TOKEN_FILE: &str = "/private/var/db/derm/pf.token";

/// The lowest uid and gid the installer gives an agent account and the
/// agents' group (contract C2: "from 601 up"). Anything lower is a system
/// account or a person (macOS gives people 501 up), whose network an anchor
/// must never block.
const FIRST_ID: u32 = 601;

/// The pf anchor's text for these account uids and the agents' gid
/// (contract C4). Four rules, in this order: loopback passes for the uids
/// and for the gid, then `block return` for both, with no address family
/// on the blocks so IPv4 and IPv6 are both blocked. pf matches only the
/// socket creator's effective uid and gid on TCP and UDP (XNU 12377.121.6
/// `pf.c:4136-4231`), so a set-gid program sheds the group rule and the
/// user rule still holds. The text is the four lines B0 parsed and loaded
/// on the Mac (V by run, `acctB0_runs2.md` steps 12 and 13).
pub(crate) fn pf_anchor(uids: &[u32], gid: u32) -> Result<String, String> {
    if uids.is_empty() {
        return Err("pf anchor: no agent account uid".into());
    }
    for (i, u) in uids.iter().enumerate() {
        if *u < FIRST_ID {
            return Err(format!(
                "pf anchor: uid {u} is below {FIRST_ID}, not an agent account's (contract C2)"
            ));
        }
        if uids[..i].contains(u) {
            return Err(format!("pf anchor: uid {u} named twice"));
        }
    }
    if gid < FIRST_ID {
        return Err(format!(
            "pf anchor: gid {gid} is below {FIRST_ID}, not the agents' group (contract C2)"
        ));
    }
    let users = uids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let pass = "pass out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1 }";
    let block = "block return out quick proto { tcp, udp } from any to any";
    Ok(format!(
        "# derm agent accounts (contract C4): loopback only, by user and by group.\n\
         # Written by the derm installer; loaded into {PF_ANCHOR}.\n\
         {pass} user {{ {users} }}\n\
         {pass} group = {gid}\n\
         {block} user {{ {users} }}\n\
         {block} group = {gid}\n"
    ))
}

/// What the probes of `derm agents check` saw, run as the account (contract
/// C4). No chat's start runs them.
/// `true` means the probe got an answer.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Probes {
    /// TCP to a public IPv4 address, port 443.
    pub tcp4: bool,
    /// TCP to a public IPv6 address, port 443.
    pub tcp6: bool,
    /// UDP to a public address on a port other than 53.
    pub udp_other: bool,
    /// A DNS query over UDP to a public resolver (`@1.1.1.1`, port 53).
    pub dns_udp: bool,
    /// The same over TCP.
    pub dns_tcp: bool,
}

/// What the check makes of the probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Nothing answered that pf must block; the check prints each note. No
    /// start line and no record holds one.
    Start { notes: Vec<String> },
    /// The account's network is open; the reason names the probe.
    Refuse(String),
}

/// The note that ends every such verdict (contract C4): pf ties only
/// TCP and UDP to a user or group, so ICMP passes (V by run, B0 step 13),
/// and the system resolver answers for the account (V by run, M2).
pub(crate) const NOT_COVERED_NOTE: &str =
    "not covered by pf: ICMP, and DNS through the system resolver";

/// Tony's answer to CHK-3 (3 Dec 2026): (b). An answered DNS probe is
/// named as an open route and does not refuse; any other answered probe
/// does, naming each probe that got an answer.
pub(crate) fn probe_verdict(p: &Probes) -> Verdict {
    let mut open = Vec::new();
    if p.tcp4 {
        open.push("TCP to a public IPv4 address on port 443");
    }
    if p.tcp6 {
        open.push("TCP to a public IPv6 address on port 443");
    }
    if p.udp_other {
        open.push("UDP to a public address on a port other than 53");
    }
    if !open.is_empty() {
        return Verdict::Refuse(format!(
            "the account's network is not blocked: {} got an answer \
             (contract C4: is the pf anchor {PF_ANCHOR} loaded and pf enabled?)",
            open.join("; ")
        ));
    }
    let mut notes = Vec::new();
    let dns: Vec<&str> = [(p.dns_udp, "UDP"), (p.dns_tcp, "TCP")]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, n)| *n)
        .collect();
    if !dns.is_empty() {
        notes.push(format!(
            "DNS is open past pf: a public resolver answered over {} \
             (a network extension in front of pf may answer it)",
            dns.join(" and ")
        ));
    }
    notes.push(NOT_COVERED_NOTE.to_string());
    Verdict::Start { notes }
}

/// `security -i` reads at most this many bytes a line (`MAX_LINE_LEN`,
/// Security-61901.120.67 `SecurityTool/macOS/security.c:79`), newline
/// included.
const SECURITY_LINE_MAX: usize = 4096;

/// True when `path` is absolute and made only of characters that need no
/// quoting anywhere derm renders it: in a `security -i` line (split on
/// white space, with `\` and quotes taken as escapes, `security.c:906-990`),
/// in a `/bin/sh -c` line and in a plist's XML text.
fn plain_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path != "/"
        && !path.ends_with('/')
        && path
            .split('/')
            .skip(1)
            .all(|c| !c.is_empty() && c != "." && c != "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
}

/// The lines the installer feeds on stdin to `security -i`, as the account
/// in a `SessionCreate` session, to make store B′'s keychain (contract C10;
/// `acctB0.md` "What B base, go must take", R4c): `create-keychain -p
/// <random>`, `list-keychains -d user -s`, `default-keychain -d user -s`,
/// `lock-keychain`, each naming `keychain`. The password is 64 hex
/// characters from the OS random source (`derm_core::token::mint`), fresh
/// per call and kept nowhere; it never goes on argv. The installer then
/// sets the keychain file to 0600 (contract C10). Note: `security -i` goes
/// on to the next line after a command fails (`security.c:1190-1205`), so
/// the installer checks the result after the session, not its exit code.
pub(crate) fn keychain_recipe(keychain: &str) -> Result<Vec<String>, String> {
    if !plain_path(keychain) {
        return Err(format!(
            "keychain path {keychain:?}: not an absolute path of letters, digits, `/`, `.`, `_` and `-` \
             (`security -i` splits a line on white space and reads `\\` and quotes)"
        ));
    }
    let password = derm_core::token::mint()
        .map_err(|e| format!("keychain password: the OS random source: {e}"))?;
    let lines = vec![
        format!("create-keychain -p {password} {keychain}"),
        format!("list-keychains -d user -s {keychain}"),
        format!("default-keychain -d user -s {keychain}"),
        format!("lock-keychain {keychain}"),
    ];
    if let Some(long) = lines.iter().find(|l| l.len() + 1 > SECURITY_LINE_MAX) {
        return Err(format!(
            "a `security -i` line of {} bytes passes its {SECURITY_LINE_MAX}-byte limit",
            long.len() + 1
        ));
    }
    Ok(lines)
}

/// True when `name` is an agent account's name: `derm-` and a plain slug
/// (`run/user/slug.rs`).
fn account_name(name: &str) -> bool {
    use crate::run::user::slug::{plain_slug, PREFIX};
    name.strip_prefix(PREFIX).is_some_and(plain_slug)
}

/// `/usr/lib/cron/cron.deny` or `/usr/lib/cron/at.deny` with `accounts`
/// added (`add`) or taken out (`acctB0_runs2.md` steps 15 and 15b: a
/// disabled account installs a crontab and an `at` job unless named
/// there; one line per account stops both). Every other line is kept byte
/// for byte; an account already named on a line of its own is not added
/// again; removing takes out exactly the lines that are an account's name.
/// Only agent account names (`derm-<slug>`) are taken, so the undo never
/// removes a line the person wrote.
pub(crate) fn deny_file_text(
    existing: &str,
    accounts: &[&str],
    add: bool,
) -> Result<String, String> {
    if let Some(bad) = accounts.iter().find(|a| !account_name(a)) {
        return Err(format!(
            "{bad:?} is not an agent account's name (derm-<slug>, contract C2)"
        ));
    }
    let bare = |l: &str| l.strip_suffix('\n').unwrap_or(l).to_string();
    if add {
        let mut out = existing.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        for a in accounts {
            if !out.split_inclusive('\n').any(|l| bare(l) == *a) {
                out.push_str(a);
                out.push('\n');
            }
        }
        Ok(out)
    } else {
        Ok(existing
            .split_inclusive('\n')
            .filter(|l| !accounts.contains(&bare(l).as_str()))
            .collect())
    }
}

/// What the uninstaller removes (`acctB0.md` step 19 and Look out 7d;
/// Revise 3, RCHK2-3: the homes, the LaunchDaemon and its token, and derm's
/// root folders too).
pub(crate) struct UninstallSpec<'a> {
    /// Each agent account's name, uid and home by its real path (contract
    /// C3: `/private/var/lib/derm/agents/<slug>`, outside `/Users`, where
    /// `sysadminctl -deleteUser` removing it is not run, NF).
    pub accounts: &'a [(&'a str, u32, &'a str)],
    /// The agents' group (`derm-agents`).
    pub group: &'a str,
    /// The person's home, and the ACL entry the installer recorded on it
    /// (optional second layer, step 16).
    pub person_home: &'a str,
    pub home_acl: Option<&'a str>,
    /// `/private/etc/sudoers.d/derm-<person>` (contract C5).
    pub sudoers_file: &'a str,
    /// The pf anchor (contract C4).
    pub pf_anchor: &'a str,
    /// The LaunchDaemon that reloads the anchor at boot (contract C4):
    /// its label and its plist's path.
    pub launch_daemon: &'a str,
    pub launch_daemon_plist: &'a str,
    /// The `-E` token the LaunchDaemon keeps (contract C4), as the
    /// uninstaller read it from `pf_token_file`, when there is one.
    pub pf_token: Option<&'a str>,
    pub pf_token_file: &'a str,
    /// derm's root folders: `/usr/local/lib/derm` (C6),
    /// `/private/etc/derm` (C1, C4), `/private/var/lib/derm` (C3),
    /// `/private/var/db/derm` (C4).
    pub root_dirs: &'a [&'a str],
}

/// The tools the uninstaller runs, by absolute path (rules case 37).
const LAUNCHCTL: &str = "/bin/launchctl";
const SYSADMINCTL: &str = "/usr/sbin/sysadminctl";
const DSEDITGROUP: &str = "/usr/sbin/dseditgroup";
const CHMOD: &str = "/bin/chmod";
const PFCTL: &str = "/sbin/pfctl";
const RM: &str = "/bin/rm";
const TEST: &str = "/bin/test";

/// The registry's folder (contract C1), which holds what the undo checks
/// itself by too.
const REGISTRY_DIR: &str = "/private/etc/derm";

/// A path the uninstaller may remove: plain (as `plain_path`) and at least
/// three components deep, so no slip names `/`, `/private` or `/usr/local`.
fn removable(path: &str) -> bool {
    plain_path(path) && path.split('/').skip(1).count() >= 3
}

/// The uninstaller's commands, each an argv, in the parts
/// [`apply::run_uninstall`] runs them in (G2a line 2, M1-5).
///
/// **What is not here, and when it goes:** the accounts' crontabs, `at` jobs
/// and deny lines, and the SSH file (contract C9), between `accounts` and
/// `shared`. They are what macOS may refuse to change: the deny files are
/// written by derm's own program, which macOS names by its path, so that is
/// done while the program is there. A refusal then stops the undo with all
/// that a second run needs still in place.
pub(crate) struct UninstallParts {
    /// Per account: its launchd domain booted out, then `sysadminctl
    /// -deleteUser <name> -secure` (which kills its processes and removes a
    /// home under `/Users` and its Public share point, V by run, B0 step 19;
    /// never `dscl`), then its home under `/private/var/lib` removed.
    pub accounts: Vec<Vec<String>>,
    /// The group; the ACL entry; the LaunchDaemon booted out (so nothing
    /// loads the anchor again) and its plist removed; the pf anchor flushed,
    /// its `-E` reference released and the token file removed; the sudoers
    /// rule, before the folder it names.
    pub shared: Vec<Vec<String>>,
    /// derm's root folders, each with its commands: the registry's next to
    /// last and derm's own program's last, whatever order the spec names them
    /// in, since a second run needs both.
    pub roots: Vec<Vec<Vec<String>>>,
}

/// [`uninstall_parts`] in one list.
pub(crate) fn uninstall_steps(spec: &UninstallSpec<'_>) -> Result<Vec<Vec<String>>, String> {
    let mut p = uninstall_parts(spec)?;
    p.accounts.append(&mut p.shared);
    p.accounts.extend(p.roots.into_iter().flatten());
    Ok(p.accounts)
}

/// The uninstaller's commands for `spec`, or why it removes nothing. Every
/// removal is followed by a check that the path is gone (`test ! -e`, which
/// exits 1 while it is there). A `bootout` of a domain or job that is not
/// loaded fails ("No such process", B0 step 19's cleanup); the caller reads
/// that as gone, not as a failed uninstall.
pub(crate) fn uninstall_parts(spec: &UninstallSpec<'_>) -> Result<UninstallParts, String> {
    let argv = |a: &[&str]| -> Vec<String> { a.iter().map(|s| s.to_string()).collect() };
    let mut steps: Vec<Vec<String>> = Vec::new();
    let remove = |steps: &mut Vec<Vec<String>>, path: &str, dir: bool| {
        steps.push(argv(&[RM, if dir { "-rf" } else { "-f" }, path]));
        steps.push(argv(&[TEST, "!", "-e", path]));
    };

    for (name, uid, home) in spec.accounts {
        if !account_name(name) {
            return Err(format!("{name:?} is not an agent account's name"));
        }
        if *uid < FIRST_ID {
            return Err(format!("{name}: uid {uid} is below {FIRST_ID}"));
        }
        let slug = &name[crate::run::user::slug::PREFIX.len()..];
        if *home != agent_home(Os::MacOs, slug) {
            return Err(format!(
                "{name}: home {home:?} is not {} (contract C3)",
                agent_home(Os::MacOs, slug)
            ));
        }
    }
    if spec.group != crate::run::user::slug::GROUP {
        return Err(format!("group {:?} is not derm's", spec.group));
    }
    if !plain_path(spec.person_home) {
        return Err(format!(
            "person's home {:?}: not a plain path",
            spec.person_home
        ));
    }
    if let Some(acl) = spec.home_acl {
        if !acl.starts_with(&format!("group:{} deny ", spec.group)) || acl.contains('\n') {
            return Err(format!("home ACL entry {acl:?} is not derm's"));
        }
    }
    for (what, p) in [
        ("sudoers file", spec.sudoers_file),
        ("LaunchDaemon plist", spec.launch_daemon_plist),
        ("pf token file", spec.pf_token_file),
    ]
    .into_iter()
    .chain(spec.root_dirs.iter().map(|d| ("root folder", *d)))
    {
        if !removable(p) {
            return Err(format!("{what} {p:?}: not a path the uninstaller removes"));
        }
    }
    if !spec
        .sudoers_file
        .starts_with("/private/etc/sudoers.d/derm-")
    {
        return Err(format!(
            "sudoers file {:?} is not derm's",
            spec.sudoers_file
        ));
    }
    if !spec
        .launch_daemon
        .starts_with("io.github.aetiusgular.derm.")
        || !spec
            .launch_daemon
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || spec.launch_daemon_plist
            != format!("/Library/LaunchDaemons/{}.plist", spec.launch_daemon)
    {
        return Err(format!(
            "LaunchDaemon {:?} at {:?} is not derm's",
            spec.launch_daemon, spec.launch_daemon_plist
        ));
    }
    if !spec.pf_anchor.starts_with("com.apple/derm-")
        || !plain_path(&format!("/{}", spec.pf_anchor))
    {
        return Err(format!("pf anchor {:?} is not derm's", spec.pf_anchor));
    }
    if let Some(t) = spec.pf_token {
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("pf token {t:?}: not a number"));
        }
    }

    // The accounts: out of launchd, deleted, then their homes.
    for (name, uid, home) in spec.accounts {
        steps.push(argv(&[LAUNCHCTL, "bootout", &format!("user/{uid}")]));
        steps.push(argv(&[SYSADMINCTL, "-deleteUser", name, "-secure"]));
        remove(&mut steps, home, true);
    }
    let accounts = std::mem::take(&mut steps);
    // The group, after every account in it.
    steps.push(argv(&[DSEDITGROUP, "-o", "delete", spec.group]));
    // The second layer on the person's home, exactly the recorded entry.
    if let Some(acl) = spec.home_acl {
        steps.push(argv(&[CHMOD, "-a", acl, spec.person_home]));
    }
    // The LaunchDaemon first, so nothing loads the anchor again.
    steps.push(argv(&[
        LAUNCHCTL,
        "bootout",
        &format!("system/{}", spec.launch_daemon),
    ]));
    remove(&mut steps, spec.launch_daemon_plist, false);
    // pf: the anchor's rules flushed, then derm's `-E` reference released
    // (pf turns off when no reference is left), then the token.
    steps.push(argv(&[PFCTL, "-a", spec.pf_anchor, "-F", "all"]));
    if let Some(t) = spec.pf_token {
        steps.push(argv(&[PFCTL, "-X", t]));
    }
    remove(&mut steps, spec.pf_token_file, false);
    // The sudoers rule names the helper under /usr/local/lib/derm: it goes
    // before the folders.
    remove(&mut steps, spec.sudoers_file, false);
    let shared = std::mem::take(&mut steps);
    let last = [REGISTRY_DIR, apply::ROOT_LIB];
    let mut dirs = spec.root_dirs.to_vec();
    dirs.sort_by_key(|d| last.iter().position(|l| l == d).map_or(0, |i| i + 1));
    let roots = dirs
        .into_iter()
        .map(|d| {
            remove(&mut steps, d, true);
            std::mem::take(&mut steps)
        })
        .collect();
    Ok(UninstallParts {
        accounts,
        shared,
        roots,
    })
}

/// The LaunchDaemon's plist (contract C4): at load, as root, it loads
/// `anchor_file` into `anchor` and takes an `-E` reference on pf, keeping
/// what `pfctl -E` printed in `token_file` (made 0600 by the umask). The
/// keys are launchd.plist(5)'s `Label`, `ProgramArguments` and `RunAtLoad`
/// (launchd-842.92.1 `man/launchd.plist.5:86, 150, 210`). Every value is a
/// plain path or label, so neither the XML nor the shell line needs quoting.
/// That it runs at boot and keeps pf enabled is NF (B0 step 18 skipped;
/// M1 step 6).
pub(crate) fn pf_daemon_plist(
    label: &str,
    anchor: &str,
    anchor_file: &str,
    token_file: &str,
) -> Result<String, String> {
    if !label.starts_with("io.github.aetiusgular.derm.")
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("LaunchDaemon label {label:?} is not derm's"));
    }
    if !anchor.starts_with("com.apple/derm-") || !plain_path(&format!("/{anchor}")) {
        return Err(format!("pf anchor {anchor:?} is not derm's"));
    }
    for p in [anchor_file, token_file] {
        if !removable(p) {
            return Err(format!("{p:?}: not a plain path"));
        }
    }
    let script = format!(
        "umask 077; {PFCTL} -a {anchor} -f {anchor_file} && {PFCTL} -E > {token_file} 2>&1"
    );
    let script = xml_text(&script);
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{label}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         \t\t<string>/bin/sh</string>\n\
         \t\t<string>-c</string>\n\
         \t\t<string>{script}</string>\n\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         </dict>\n\
         </plist>\n"
    ))
}

/// `s` as XML character data: `&` and `<` (and `>`, for `]]>`) escaped.
fn xml_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The `-E` token in what `pfctl -E` printed: the digits after `Token : `
/// (V by run: "pf enabled", "Token : 8313395401379684833", B0 step 13).
/// `None` when no such line is there.
pub(crate) fn pf_token(printed: &str) -> Option<String> {
    printed.lines().find_map(|l| {
        let t = l
            .trim()
            .strip_prefix("Token")?
            .trim_start()
            .strip_prefix(':')?
            .trim();
        (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())).then(|| t.to_string())
    })
}

/// derm's own macOS installer folder as derm names it to the person: lane
/// B3's wording, never a path relative to the current folder (fix 1a,
/// review 1 M1: a stranger's checkout there would supply the script sudo
/// runs). It is `packaging/macos/agent-user/` of derm's own release or
/// checkout; once derm carries the package itself (request P3A-R2) this
/// becomes its absolute, root-owned path.
pub(crate) const INSTALLER_DIR: &str = "<derm's macOS installer folder>";

/// The installer's line for `args` (already quoted for a shell): `sudo`,
/// or with `dry_run` the `sh ... --dry-run` that changes nothing.
pub(crate) fn installer_line(args: &str, dry_run: bool) -> String {
    if dry_run {
        format!("sh {INSTALLER_DIR}/install.sh --dry-run {args}")
    } else {
        format!("sudo {INSTALLER_DIR}/install.sh {args}")
    }
}

pub(crate) mod apply;
pub(crate) mod cron;
pub(crate) mod probe;
pub(crate) mod root_cmd;
pub(crate) mod walls;

#[cfg(test)]
mod tests;

/// Test help (fix 1a, review 1 M1): each root command in `text` (`sudo `,
/// or `sh ` of a `.sh`, followed by a program word) whose program is
/// neither an absolute path nor under lane B3's placeholder for derm's own
/// installer folder. A path relative to the current folder would let a
/// stranger's checkout supply the script sudo runs.
#[cfg(test)]
pub(crate) fn relative_root_commands(text: &str) -> Vec<String> {
    const PLACEHOLDER: &str = "<derm's macOS installer folder>/";
    let mut bad = Vec::new();
    for line in text.lines() {
        let words: Vec<(usize, &str)> = line
            .split(' ')
            .scan(0usize, |at, w| {
                let start = *at;
                *at += w.len() + 1;
                Some((start, w))
            })
            .filter(|(_, w)| !w.is_empty())
            .collect();
        for (k, (_, w)) in words.iter().enumerate() {
            let w = w.trim_start_matches(['`', '(', '\'']);
            let Some(&(at, next)) = words.get(k + 1) else {
                continue;
            };
            let program = match w {
                "sudo" => next.contains('/') || next.ends_with(".sh") || next.starts_with('<'),
                "sh" => next.ends_with(".sh") || next.starts_with('<'),
                _ => false,
            };
            if program && !next.starts_with('/') && !line[at..].starts_with(PLACEHOLDER) {
                bad.push(line.trim().to_string());
            }
        }
    }
    bad
}
