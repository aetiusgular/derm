//! The walls around an agent account, read from the system and never
//! assumed (M1-1's review, R1 and R2): pf (contract C4) and the account
//! itself (C2). The installer reads pf before it makes an account; the root
//! helper reads both, as root, right before its drop, for every chat and
//! every sign-in. Each tool's words here are V by run on macOS 26.7.2 (CI
//! runs 47683178483 and 47678414012). Anything else printed, a tool that
//! fails or one that does not answer in time is a wall that is down.

use super::apply::{Ran, ACCOUNT_SHELL, DSCL};
use super::{PFCTL, PF_ANCHOR, PF_ANCHOR_FILE, PF_DAEMON_LABEL, PF_DAEMON_PLIST};

/// Runs a system tool by absolute path, as root.
pub(crate) type Run<'a> = &'a mut dyn FnMut(&[&str]) -> Ran;

const PWPOLICY: &str = "/usr/bin/pwpolicy";
const DSMEMBERUTIL: &str = "/usr/bin/dsmemberutil";
const ACCESS: &str = "com.apple.access_";
const DISABLED: &str = "com.apple.access_disabled";

fn read(run: &mut dyn FnMut(&[&str]) -> Ran, argv: &[&str]) -> Result<String, String> {
    let r = run(argv);
    if r.code != 0 {
        return Err(format!(
            "`{}` failed ({}): {}",
            argv.join(" "),
            r.code,
            r.out.trim()
        ));
    }
    Ok(r.out)
}

/// pf holds the account `uid` of the group `gid`: pf is enabled; the kernel
/// holds the `-E` reference whose token is in `token_file` (the LaunchDaemon's
/// file, its whole text: one of before a reboot or a `pfctl -d`, or a file a
/// failed pfctl left, is not held), so nobody else's release turns pf off;
/// the main ruleset reaches `com.apple/*` with nothing before it that could
/// let a packet out first ([`nothing_passes_first`]; a flush of the main
/// ruleset leaves derm's anchor loaded and unused);
/// and derm's anchor blocks the uid and the gid and passes loopback alone.
/// Not read: a `set skip` on an interface, another `com.apple/*` anchor that
/// passes first, and a `nat pass` or `rdr pass` inside an anchor; each
/// takes root to set.
pub(crate) fn pf_up(
    run: Run<'_>,
    token_file: Option<&str>,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    let again = format!(
        "start it again with: sudo launchctl kickstart -k system/{PF_DAEMON_LABEL} (it can take \
         20 s; if it finds no such service, allow derm's item in System Settings, Login Items, \
         then: sudo launchctl bootstrap system {PF_DAEMON_PLIST})"
    );
    let down = |why: &str, mend: &str| Err(format!("pf is not up for uid {uid}: {why}; {mend}"));
    let Some(token) = token_file.and_then(super::pf_token) else {
        return down("derm's LaunchDaemon has left no token", &again);
    };
    let mut get = |argv: &[&str]| {
        read(run, argv)
            .map_err(|e| format!("pf is not up for uid {uid}, as far as derm can read: {e}"))
    };
    if !get(&[PFCTL, "-s", "info"])?
        .lines()
        .any(|l| l.starts_with("Status: Enabled"))
    {
        return down("it is disabled", &again);
    }
    if !names_token(&get(&[PFCTL, "-s", "References"])?, &token) {
        return down("it does not hold derm's reference", &again);
    }
    let main = get(&[PFCTL, "-s", "rules"])?;
    let Some(at) = rule_lines(&main).position(|l| l == APPLE) else {
        return down(
            "pf's main ruleset does not name com.apple/*, so derm's rules are loaded and not \
             used: another program, such as a VPN, or a flush changed it",
            "quit that program or disconnect the VPN first, then start again; if this goes on, \
             with the VPN still disconnected: sudo pfctl -f /etc/pf.conf (it removes other \
             programs' rules)",
        );
    };
    let nat = get(&[PFCTL, "-s", "nat"])?;
    // M12-6: `nat pass`, `rdr pass` and `binat pass` skip every filter rule.
    let skips = rule_lines(&nat).find(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        w.contains(&"pass") && w.get(1..4) != Some(&["pass", "on", "lo0"])
    });
    let first = match skips {
        Some(l) => Err(format!("pf's main ruleset has the translation rule `{l}`")),
        None => nothing_passes_first(&mut get, rule_lines(&main).take(at)),
    };
    if let Err(why) = first {
        return down(
            &format!(
                "{why}. Those rules are read before derm's and could let the account out past \
                 them. Another program put them there; a VPN may have"
            ),
            "disconnect the VPN or quit that program, then start again (derm changes none of \
             its rules)",
        );
    }
    let rules = get(&[PFCTL, "-a", PF_ANCHOR, "-s", "rules"])?;
    if !anchor_holds(&rules, uid, gid) {
        return down(
            "derm's anchor does not hold its rules",
            &format!("load them again with: sudo pfctl -a {PF_ANCHOR} -f {PF_ANCHOR_FILE}"),
        );
    }
    Ok(())
}

/// Whether the references that pf holds, as `pfctl -s References` shows them,
/// name `token`.
pub(crate) fn names_token(shown: &str, token: &str) -> bool {
    shown
        .lines()
        .any(|l| l.split_whitespace().nth(2) == Some(token))
}

/// The main ruleset's line that reaches derm's anchor.
const APPLE: &str = "anchor \"com.apple/*\" all";

/// `pfctl -s rules`'s lines without pfctl's own two on stderr.
fn rule_lines(shown: &str) -> impl Iterator<Item = &str> {
    shown.lines().map(str::trim).filter(|l| {
        !l.is_empty()
            && *l != "No ALTQ support in kernel"
            && *l != "ALTQ related functions disabled"
    })
}

/// The words of one line of `pfctl -s rules`, taken off the front as they
/// are recognised. A line is known only when none is left.
struct Words<'a>(std::iter::Peekable<std::str::SplitWhitespace<'a>>);

impl<'a> Words<'a> {
    fn of(line: &'a str) -> Self {
        Self(line.split_whitespace().peekable())
    }
    /// Takes the next word when it is one of `any`.
    fn take(&mut self, any: &[&str]) -> bool {
        self.0.next_if(|w| any.contains(w)).is_some()
    }
    /// Takes the next word when every byte of it is a letter, a digit or in
    /// `more`.
    fn plain(&mut self, more: &[u8]) -> bool {
        self.0
            .next_if(|w| {
                w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
            })
            .is_some()
    }
    /// `first`, when it is next, and the plain word it needs after it. False
    /// only when that word is not there or not plain.
    fn pair(&mut self, first: &str, more: &[u8]) -> bool {
        !self.take(&[first]) || self.plain(more)
    }
    /// `all`, or `from <address> [port ...] to <address> [port ...]`.
    fn hosts(&mut self) -> bool {
        if self.take(&["all"]) {
            return true;
        }
        ["from", "to"].iter().all(|side| {
            self.take(&[side]) && self.plain(b".:/") && {
                if self.take(&["port"]) {
                    self.take(&["="]);
                    self.plain(b":")
                } else {
                    true
                }
            }
        })
    }
    fn end(&mut self) -> bool {
        self.0.peek().is_none()
    }
}

/// A rule derm knows word for word, that cannot let a packet out ahead of
/// its own: pf takes the last rule that matches, or the first `quick` one,
/// so a block, or a `pass` with no `quick`, leaves derm's `block ... quick`
/// the last word. A scrub rule passes nothing. An allowlist: one word derm
/// does not know and the rule is not harmless.
fn harmless(rule: &str) -> bool {
    let mut w = Words::of(rule);
    if w.take(&["scrub-anchor", "scrub"]) {
        if rule.starts_with("scrub-anchor") && !w.plain(b"\"./*_-") {
            return false;
        }
        w.take(&["in", "out"]);
        return w.pair("on", b"")
            && w.take(&["all"])
            && (!w.take(&["fragment"]) || w.take(&["reassemble"]))
            && w.end();
    }
    let block = w.take(&["block"]);
    if block {
        w.take(&["drop", "return"]);
    } else if !w.take(&["pass"]) {
        return false;
    }
    w.take(&["in", "out"]);
    if w.take(&["log"]) {
        w.take(&["(all)"]);
    }
    if block {
        w.take(&["quick"]);
    }
    if !w.pair("on", b"") {
        return false;
    }
    w.take(&["inet", "inet6"]);
    if !w.pair("proto", b"-") || !w.hosts() {
        return false;
    }
    for id in ["user", "group"] {
        if w.take(&[id]) && !(w.take(&["="]) && w.plain(b"")) {
            return false;
        }
    }
    if !w.pair("flags", b"/") {
        return false;
    }
    if w.take(&["keep", "no"]) && !w.take(&["state"]) {
        return false;
    }
    w.end()
}

/// The name in `anchor "<name>" [in|out] [on <interface>] all`, the one shape
/// of anchor line derm reads into. `None` for any other: a `quick` one (which
/// pfctl prints after the name, and which makes a plain pass inside it
/// final, M12-1b), a wildcard, one with no name or a path derm would not
/// read as pf does.
fn plain_anchor(line: &str) -> Option<&str> {
    let (name, rest) = line.strip_prefix("anchor \"")?.split_once('"')?;
    let ok = !name.is_empty()
        && !name.starts_with('/')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b));
    let mut w = Words::of(rest);
    w.take(&["in", "out"]);
    (ok && w.pair("on", b"") && w.take(&["all"]) && w.end()).then_some(name)
}

/// M12-1: a `quick` rule inside an anchor ends the whole evaluation, so each
/// anchor the main ruleset names before `com.apple/*` is read. A
/// [`plain_anchor`] whose own rules are all [`harmless`] is fine (a VPN's
/// that only blocks); one that holds another anchor or cannot be read, and
/// any other line, is not. `Err` names the line, and the rule in it.
fn nothing_passes_first<'a>(
    get: &mut dyn FnMut(&[&str]) -> Result<String, String>,
    before: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    for line in before.filter(|l| !harmless(l)) {
        let Some(name) = plain_anchor(line) else {
            return Err(format!("pf's main ruleset has `{line}` before com.apple/*"));
        };
        let inside = get(&[PFCTL, "-a", name, "-s", "rules"])
            .map_err(|e| format!("pf's main ruleset has `{line}` before com.apple/*, and {e}"))?;
        let bad = rule_lines(&inside).find(|l| !harmless(l));
        if let Some(rule) = bad {
            return Err(format!(
                "pf's main ruleset has `{line}` before com.apple/*, and the anchor {name} holds \
                 `{rule}`"
            ));
        }
    }
    Ok(())
}

/// derm's anchor as `pfctl -s rules` prints it: every rule passes loopback
/// or blocks, and the uid and the gid are blocked on TCP and UDP. pfctl's
/// stderr is in `shown` too; any line of it but its usual two refuses.
fn anchor_holds(shown: &str, uid: u32, gid: u32) -> bool {
    let rules: Vec<&str> = rule_lines(shown).collect();
    let known = |l: &str| {
        l.starts_with("block return out quick proto ")
            || ["tcp", "udp"].iter().any(|p| {
                l.starts_with(&format!(
                    "pass out quick inet proto {p} from any to 127.0.0.0/8 "
                )) || l.starts_with(&format!("pass out quick inet6 proto {p} from any to ::1 "))
            })
    };
    rules.iter().all(|l| known(l))
        && ["tcp", "udp"].iter().all(|p| {
            [format!("user = {uid}"), format!("group = {gid}")]
                .iter()
                .all(|who| {
                    let want = format!("block return out quick proto {p} all {who}");
                    rules.iter().any(|l| **l == want)
                })
        })
}

/// `pwpolicy -disableuser` holds for `name`, by the two reads that change
/// with it: `pwpolicy -authentication-allowed` (exit 0 either way; only its
/// own words are matched, not the system's reason after the colon, which may
/// be translated) and membership of `com.apple.access_disabled`.
/// `AuthenticationAuthority` gains no `DisabledUser`.
pub(crate) fn account_disabled(run: Run<'_>, name: &str) -> Result<(), String> {
    let auth = run(&[PWPOLICY, "-u", name, "-authentication-allowed"]);
    let member = run(&[DSMEMBERUTIL, "checkmembership", "-U", name, "-G", DISABLED]);
    let refused = format!("User <{name}> is not allowed to authenticate");
    if auth.code == 0
        && auth.out.lines().any(|l| l.starts_with(&refused))
        && member.code == 0
        && member.out.trim() == "user is a member of the group"
    {
        return Ok(());
    }
    Err(format!(
        "{name} is not disabled, as far as derm can read: \
         `pwpolicy -authentication-allowed` ({}): {}; {DISABLED} ({}): {}; \
         disable it with: sudo pwpolicy -u {name} -disableuser",
        auth.code,
        auth.out.trim(),
        member.code,
        member.out.trim()
    ))
}

/// C2's start check: the account is disabled, its shell is `/usr/bin/false`,
/// and it is in no `com.apple.access_*` group but `access_disabled` (each
/// asked of `dsmemberutil`, which reads nested groups, B0 R4).
pub(crate) fn account_closed(run: Run<'_>, name: &str) -> Result<(), String> {
    account_disabled(run, name)?;
    let shell = read(
        run,
        &[DSCL, ".", "-read", &format!("/Users/{name}"), "UserShell"],
    )?;
    if shell.trim() != format!("UserShell: {ACCOUNT_SHELL}") {
        return Err(format!(
            "{name}'s UserShell is not {ACCOUNT_SHELL}: {}; put it back with: \
             sudo dscl . -create /Users/{name} UserShell {ACCOUNT_SHELL}",
            shell.trim()
        ));
    }
    let groups = read(run, &[DSCL, ".", "-list", "/Groups"])?;
    let access: Vec<&str> = groups
        .lines()
        .map(str::trim)
        .filter(|g| g.starts_with(ACCESS))
        .collect();
    if !access.contains(&DISABLED) {
        return Err(format!("`dscl . -list /Groups` does not name {DISABLED}"));
    }
    for g in access.into_iter().filter(|g| *g != DISABLED) {
        let r = run(&[DSMEMBERUTIL, "checkmembership", "-U", name, "-G", g]);
        if r.code != 0 || r.out.trim() != "user is not a member of the group" {
            return Err(format!(
                "{name} is in {g}, which lets an account in, or derm cannot read that it is not \
                 ({}): {}; take it out with: sudo dseditgroup -o edit -d {name} -t user {g}",
                r.code,
                r.out.trim()
            ));
        }
    }
    Ok(())
}

/// How long one start waits for all of the reads together. They take about
/// 0.3 s (13 tools, 10 to 40 ms each, CI run 47683178483).
#[cfg(unix)]
const READS_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

/// Both walls, for the root helper, read from the real system within
/// [`READS_LIMIT`].
#[cfg(unix)]
pub(crate) fn both_up(name: &str, uid: u32, gid: u32) -> Result<(), String> {
    let until = std::time::Instant::now() + READS_LIMIT;
    let mut run = |argv: &[&str]| run_until(argv, until);
    let token = read_root_file(super::PF_TOKEN_FILE);
    pf_up(&mut run, token.as_deref(), uid, gid)?;
    account_closed(&mut run, name)?;
    // G2a item 5 (E5 (b)): the cron and `at` walls, read now, since an
    // upgrade or a hand edit can drop them, and a crontab or a job of the
    // account's runs outside any chat.
    super::cron::closed(&super::cron::System, name, uid)
}

/// A small file of root's, never through a link.
#[cfg(unix)]
fn read_root_file(path: &str) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.uid() != 0 {
        return None;
    }
    let mut s = String::new();
    f.take(64 * 1024).read_to_string(&mut s).ok()?;
    Some(s)
}

/// Runs `argv` with no environment but `PATH` and no stdin; one still
/// running at `until` is killed and answers -1. Two threads empty its
/// output, so a long answer cannot hold it, and both end with it.
#[cfg(unix)]
fn run_until(argv: &[&str], until: std::time::Instant) -> Ran {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let failed = |why: String| Ran { code: -1, out: why };
    let child = Command::new(argv[0])
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return failed(format!("{}: {e}", argv[0])),
    };
    fn drain(r: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut b);
            }
            b
        })
    }
    let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s.code().unwrap_or(-1)),
            Ok(None) if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("{} did not answer in time", argv[0]));
            }
            Err(e) => break Err(format!("{}: {e}", argv[0])),
        }
    };
    let mut text = out.join().unwrap_or_default();
    text.extend(err.join().unwrap_or_default());
    match code {
        Ok(code) => Ran {
            code,
            out: String::from_utf8_lossy(&text).into_owned(),
        },
        Err(why) => failed(why),
    }
}

#[cfg(test)]
mod tests {
    use super::super::apply::tests::pf_rules_shown;
    use super::*;
    use std::collections::BTreeMap;

    /// Tony's Mac, macOS 26.5.1, 6 Dec 2026, 10:38 PST (`sudo pfctl -s rules
    /// | grep -n anchor`; the VPN's state not stated); the runner's is the
    /// same. [`ALTQ`] is what that run printed on stderr.
    const MAIN: &str =
        "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
    /// `pfctl -s nat` with the stock `/etc/pf.conf` (CI run 47689725206,
    /// as are the `quick` anchors' and translation rules' lines below).
    const NAT: &str = "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n";
    const REFS: &str = "TOKENS:\nPID      Process Name                 TOKEN                    \
                        TIMESTAMP\n1236     pfctl                        9941715821290441041      \
                        0 days 00:00:01\n";
    const TOKEN: &str = "No ALTQ support in kernel\npf enabled\nToken : 9941715821290441041\n";

    /// The runner's answers with both walls up (CI run 47683178483).
    fn up() -> BTreeMap<String, (i32, String)> {
        let mut m = BTreeMap::new();
        let mut put = |k: &str, v: &str| m.insert(k.to_string(), (0, v.to_string()));
        put(
            "/sbin/pfctl -s info",
            "Status: Enabled for 0 days 00:00:01           Debug: Urgent\n",
        );
        put("/sbin/pfctl -s References", REFS);
        put("/sbin/pfctl -s rules", &format!("{MAIN}{ALTQ}"));
        put("/sbin/pfctl -s nat", &format!("{NAT}{ALTQ}"));
        put(
            "/sbin/pfctl -a com.apple/derm-agents -s rules",
            &format!(
                "{}No ALTQ support in kernel\nALTQ related functions disabled\n",
                pf_rules_shown(&[601, 602], 601)
            ),
        );
        put("/usr/bin/pwpolicy -u derm-max -authentication-allowed", "User <derm-max> is not allowed to authenticate: Credential verification failed because account is disabled.\n");
        put(
            "/usr/bin/dscl . -read /Users/derm-max UserShell",
            "UserShell: /usr/bin/false\n",
        );
        put("/usr/bin/dscl . -list /Groups", "admin\ncom.apple.access_disabled\ncom.apple.access_screensharing\ncom.apple.access_ssh\nwheel\n");
        for (g, not) in [("disabled", ""), ("screensharing", "not "), ("ssh", "not ")] {
            put(
                &format!(
                    "/usr/bin/dsmemberutil checkmembership -U derm-max -G com.apple.access_{g}"
                ),
                &format!("user is {not}a member of the group\n"),
            );
        }
        m
    }

    fn both(m: &BTreeMap<String, (i32, String)>, token: Option<&str>) -> Result<(), String> {
        let mut run = |argv: &[&str]| {
            let (code, out) = m[&argv.join(" ")].clone();
            Ran { code, out }
        };
        pf_up(&mut run, token, 601, 601)?;
        account_closed(&mut run, "derm-max")
    }

    #[test]
    fn m12_both_walls_up_as_the_runner_printed_them() {
        both(&up(), Some(TOKEN)).unwrap();
    }

    #[test]
    fn m12_no_token_is_a_wall_down() {
        for t in [
            None,
            Some(""),
            Some("pfctl: /dev/pf: busy\n"),
            Some("Token : \n"),
        ] {
            assert!(both(&up(), t).unwrap_err().contains("kickstart"), "{t:?}");
        }
        // Of before a reboot; a part of the one held.
        for t in ["Token : 1\n", "Token : 994171582129044104\n"] {
            assert!(both(&up(), Some(t)).unwrap_err().contains("reference"));
        }
    }

    /// Every read, failing, empty or saying the other thing, refuses.
    #[test]
    fn m12_each_read_alone_refuses() {
        for key in up().keys() {
            for (code, out) in [(1, up()[key].1.clone()), (0, String::new())] {
                // No translation rule at all is fine (a main ruleset with
                // none prints nothing, CI run 47689725206).
                if key.ends_with("-s nat") && code == 0 {
                    continue;
                }
                let mut m = up();
                m.insert(key.clone(), (code, out));
                assert!(both(&m, Some(TOKEN)).is_err(), "{key} ({code})");
            }
        }
        let rules = pf_rules_shown(&[601, 602], 601);
        let other = pf_rules_shown(&[602], 601);
        let anchor = "/sbin/pfctl -a com.apple/derm-agents -s rules";
        let quick = format!("pass out quick all flags S/SA keep state\n{MAIN}");
        let open = format!("pass out quick all flags S/SA keep state\n{rules}");
        let wide = rules.replacen("127.0.0.0/8", "any", 1);
        for (key, out) in [
            ("/sbin/pfctl -s info", "Status: Disabled for 0 days\n"),
            (
                "/sbin/pfctl -s References",
                "No pf starter references held\n",
            ),
            ("/sbin/pfctl -s rules", "anchor \"com.example/*\" all\n"),
            ("/sbin/pfctl -s rules", &quick),
            (anchor, &other),
            (anchor, &open),
            (anchor, &wide),
            (
                "/usr/bin/pwpolicy -u derm-max -authentication-allowed",
                "Policy allows user <derm-max> to authenticate\n",
            ),
            (
                "/usr/bin/dscl . -read /Users/derm-max UserShell",
                "UserShell: /bin/zsh\n",
            ),
            (
                "/usr/bin/dsmemberutil checkmembership -U derm-max -G com.apple.access_ssh",
                "user is a member of the group\n",
            ),
            ("/usr/bin/dscl . -list /Groups", "admin\nwheel\n"),
        ] {
            let mut m = up();
            m.insert(key.into(), (0, out.into()));
            assert!(both(&m, Some(TOKEN)).is_err(), "{key}: {out}");
        }
    }

    const CISCO: &str = "/sbin/pfctl -a cisco.anyconnect.vpn -s rules";
    /// pfctl's stderr, which follows what it prints (CI run 47683178483).
    const ALTQ: &str = "No ALTQ support in kernel\nALTQ related functions disabled\n";

    /// The main ruleset `first` then the stock line, and Cisco's anchor
    /// holding `inside`.
    fn behind(first: &str, inside: (i32, &str)) -> Result<(), String> {
        let mut m = up();
        m.insert(
            "/sbin/pfctl -s rules".into(),
            (0, format!("{first}\n{MAIN}{ALTQ}")),
        );
        m.insert(CISCO.into(), (inside.0, format!("{}{ALTQ}", inside.1)));
        both(&m, Some(TOKEN))
    }

    /// M12-1: a `pass ... quick` in an anchor before `com.apple/*` ends the
    /// evaluation, so derm's anchor is loaded, unused and was read as up.
    /// The first two rulesets are the reviewer's.
    #[test]
    fn m12_1_an_earlier_anchor_that_may_pass_first_refuses_and_is_named() {
        let cisco = "anchor \"cisco.anyconnect.vpn\" all";
        for (first, inside) in [
            (cisco, (0, "pass out quick all flags S/SA keep state\n")),
            ("anchor quick \"vpn/*\" all", (0, "")),
            ("anchor \"vpn/*\" all", (0, "")),
            // M12-1b: pfctl prints `quick` after the name, and XNU stops at a
            // `quick` anchor that matched, so a plain pass inside it wins.
            (
                "anchor \"cisco.anyconnect.vpn\" quick all",
                (0, "pass out all flags S/SA keep state\n"),
            ),
            (
                "anchor \"cisco.anyconnect.vpn\" out quick on en0 all",
                (0, "pass out all flags S/SA keep state\n"),
            ),
            ("anchor \"cisco.anyconnect.vpn\" all fastroute", (0, "")),
            ("anchor \"../x\" all", (0, "")),
            ("anchor \"/x\" all", (0, "")),
            ("pass out all newword", (0, "")),
            ("pass out route-to (en0 10.0.0.1) all", (0, "")),
            ("block drop all newword", (0, "")),
            ("scrub-anchor \"x\" all newword", (0, "")),
            (cisco, (0, "pass out all flags S/SA keep state newword\n")),
            (cisco, (0, "pass\n")),
            ("anchor all {", (0, "")),
            (cisco, (0, "block drop all\nanchor \"sub\" all\n")),
            (cisco, (0, "pfctl: DIOCGETRULES: Invalid argument\n")),
            (cisco, (1, "")),
            ("match out all", (0, "")),
            ("pass out quick all", (0, "")),
        ] {
            let e = behind(first, inside).unwrap_err();
            assert!(e.contains("VPN"), "{first}: {e}");
            assert!(e.contains(first), "{first}: {e}");
            // The advice never removes the other program's rules.
            assert!(!e.contains("/etc/pf.conf"), "{first}: {e}");
        }
    }

    #[test]
    fn m12_1_a_harmless_earlier_anchor_or_rule_still_starts() {
        let cisco = "anchor \"cisco.anyconnect.vpn\" all";
        for (first, inside) in [
            (cisco, ""),
            (
                cisco,
                "block drop in quick all\npass out all flags S/SA keep state\n",
            ),
            (
                "anchor \"cisco.anyconnect.vpn\" on utun4 all",
                "block drop all\n",
            ),
            (
                cisco,
                "block drop in log (all) quick on en0 inet proto udp from 10.0.0.0/8 port = 53 to any\n\
                 pass out on utun4 inet6 proto tcp from any to fe80::/10 port 1:99 user = 501 flags S/SA keep state\n\
                 pass out proto icmp all no state\n",
            ),
            ("block drop in quick proto tcp from any to any port = 9", ""),
            ("pass out all flags S/SA keep state", ""),
            ("scrub in all fragment reassemble", ""),
            ("scrub-anchor \"cisco.anyconnect.vpn\" all fragment reassemble", ""),
        ] {
            behind(first, (0, inside)).unwrap_or_else(|e| panic!("{first}: {e}"));
        }
    }

    /// M12-6: a translation rule with `pass` skips every filter rule.
    #[test]
    fn m12_6_a_nat_rule_that_passes_refuses_and_one_on_loopback_does_not() {
        let with = |rule: &str| {
            let mut m = up();
            m.insert(
                "/sbin/pfctl -s nat".into(),
                (0, format!("{rule}\n{NAT}{ALTQ}")),
            );
            both(&m, Some(TOKEN))
        };
        for rule in [
            "nat pass on en0 inet all -> (en0) round-robin",
            "rdr pass on en0 inet proto tcp from any to any port = 80 -> 127.0.0.1 port 8080",
            "rdr pass inet proto tcp from any to any port = 80 -> 127.0.0.1 port 8080",
            "binat pass on lo01 inet from 10.0.0.1 to any -> 10.0.0.2",
        ] {
            let e = with(rule).unwrap_err();
            assert!(
                e.contains(rule) && e.contains("VPN") && !e.contains("pf.conf"),
                "{e}"
            );
        }
        for rule in [
            "rdr pass on lo0 inet proto tcp from any to any port = 80 -> 127.0.0.1 port 8080",
            "nat on en0 inet all -> (en0) round-robin",
        ] {
            with(rule).unwrap();
        }
    }

    /// M12-2 to M12-4: what each refusal tells the person to do.
    #[test]
    fn m12_2_the_repairs_warn_and_take_no_reference_they_need_not() {
        let with = |key: &str, out: &str| {
            let mut m = up();
            m.insert(key.into(), (0, out.into()));
            both(&m, Some(TOKEN)).unwrap_err()
        };
        let flushed = with("/sbin/pfctl -s rules", "");
        assert!(flushed.contains("VPN") && flushed.contains("removes other programs' rules"));
        assert!(flushed.find("quit").unwrap() < flushed.find("pfctl -f /etc/pf.conf").unwrap());
        let anchor = with("/sbin/pfctl -a com.apple/derm-agents -s rules", "");
        assert!(
            anchor.contains("sudo pfctl -a com.apple/derm-agents -f /private/etc/derm/pf.anchor")
        );
        assert!(!anchor.contains("kickstart"), "{anchor}");
        let off = with("/sbin/pfctl -s info", "Status: Disabled\n");
        for words in [
            "20 s",
            "Login Items",
            "launchctl bootstrap system /Library/",
        ] {
            assert!(off.contains(words), "{words}: {off}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn m12_a_tool_that_hangs_is_killed_and_a_long_answer_is_read_whole() {
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(200);
        let t0 = std::time::Instant::now();
        let r = run_until(&["/bin/sleep", "30"], soon);
        assert!(r.code == -1 && r.out.contains("in time"), "{r:?}");
        assert!(t0.elapsed() < std::time::Duration::from_secs(10));
        let late = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let r = run_until(&["/bin/dd", "if=/dev/zero", "bs=1024", "count=512"], late);
        assert!(r.code == 0 && r.out.len() >= 512 * 1024, "{}", r.code);
    }
}
